package wallet

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/script/interpreter/scriptflag"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/feepolicy"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/mint"

	"github.com/kryptokrates/nektar-core/core"

)

// chronicleVerifyInput executes the post-Chronicle Bitcoin Script VM on tx input vin against prevOut.
func chronicleVerifyInput(tx *transaction.Transaction, vin int, prevOut *transaction.TransactionOutput) error {
	if tx == nil || vin < 0 || vin >= len(tx.Inputs) || prevOut == nil || prevOut.LockingScript == nil {
		return errors.New("wallet: invalid script verification arguments")
	}
	flags := scriptflag.EnableSighashForkID |
		scriptflag.UTXOAfterGenesis |
		scriptflag.UTXOAfterChronicle |
		scriptflag.Genesis |
		scriptflag.Chronicle |
		scriptflag.VerifyStrictEncoding |
		scriptflag.VerifyDERSignatures |
		scriptflag.VerifyLowS |
		scriptflag.VerifyMinimalData |
		scriptflag.VerifySigPushOnly |
		scriptflag.VerifyNullFail |
		scriptflag.Bip16 |
		scriptflag.VerifyCleanStack
	return interpreter.NewEngine().Execute(
		interpreter.WithTx(tx, vin, prevOut),
		interpreter.WithFlags(flags),
		interpreter.WithAfterChronicle(),
	)
}

func chronicleVerifyAllInputs(tx *transaction.Transaction) error {
	if tx == nil {
		return errors.New("wallet: nil transaction")
	}
	for i, in := range tx.Inputs {
		if in == nil {
			return fmt.Errorf("wallet: nil input %d", i)
		}
		prevOut := in.SourceTxOutput()
		if prevOut == nil {
			return fmt.Errorf("wallet: input %d missing source output", i)
		}
		if err := chronicleVerifyInput(tx, i, prevOut); err != nil {
			return fmt.Errorf("wallet: input %d script verify failed: %w", i, err)
		}
	}
	return nil
}

// Engine is Nektar's embedded pure-Go BRC-100 wallet engine built directly on
// lightwebinc/bcommon (bwallet, purse, mint, funding, feepolicy, chainview) + go-sdk ProtoWallet +
// pure-Go modernc.org/sqlite WAL (zero CGO, zero GORM, zero go-wallet-toolbox).
type Engine struct {
	*sdkwallet.ProtoWallet

	cfg        Config
	profile    FuelProfile
	fuelDenom  uint64
	fanoutMax  uint64
	rootKey    *ec.PrivateKey
	fundKey    *ec.PrivateKey
	idPub      *ec.PublicKey
	idPubHex   string
	fundPub    *ec.PublicKey
	fundScript *script.Script
	fundAddr   string
	fastCrypto *fastCryptoState
	signer     *bwallet.Signer

	sqlDB   *sql.DB
	readDB  *sql.DB
	txCache *txLRU
	svc     *chainSync
	fuel    *FuelKeeper
	monitor *Monitor
	txPipe  *txPipeBatcher

	utxoMu       sync.Mutex
	keyMu        sync.RWMutex
	pool         spendablePool
	closeMu      sync.Mutex
	bgCancel     context.CancelFunc
	bgWG         sync.WaitGroup
	closed       bool
	sweepErrors  atomic.Uint64
	extWalletMu  sync.RWMutex
	extWalletURL string
	gateMu       sync.Mutex
	gateHandler  http.Handler
	gateCloser   io.Closer
}

// SweepErrorsTotal returns the monotonic count of failed wallet sweep and dust-consolidation operations.
func (e *Engine) SweepErrorsTotal() uint64 {
	if e == nil {
		return 0
	}
	return e.sweepErrors.Load()
}

func (e *Engine) recordSweepError() {
	if e != nil {
		e.sweepErrors.Add(1)
	}
}

var _ sdkwallet.Interface = (*Engine)(nil)

// Open initializes identity.json, pure-Go modernc.org/sqlite WAL, and LightBSV bwallet.Signer.
func Open(cfg Config) (*Engine, error) {
	return OpenContext(context.Background(), cfg)
}

// OpenContext is like Open but honors ctx during SQLite and fee initialization.
func OpenContext(ctx context.Context, cfg Config) (*Engine, error) {
	InstallFastSecpVerify()
	normalizeEngineConfig(&cfg)

	rootKey, err := LoadOrCreateIdentityForNetwork(cfg.Dir, cfg.Mainnet)
	if err != nil {
		return nil, err
	}
	// Clone rootKey for the embedded sdkwallet.ProtoWallet so Engine.CloseContext zeroing
	// e.rootKey can never data-race with in-flight BRC-104 / AuthFetch VerifyHMAC calls.
	rawRoot := rootKey.Serialize()
	protoKey, _ := ec.PrivateKeyFromBytes(rawRoot)
	clear(rawRoot)
	pw, err := sdkwallet.NewProtoWallet(sdkwallet.ProtoWalletArgs{
		Type:       sdkwallet.ProtoWalletArgsTypePrivateKey,
		PrivateKey: protoKey,
	})
	if err != nil {
		zeroECKey(protoKey)
		zeroECKey(rootKey)
		return nil, fmt.Errorf("wallet: init ProtoWallet: %w", err)
	}
	fundKey, fundScript, fundAddr, err := deriveStaticFundingIdentity(rootKey, cfg.Profile, cfg.Mainnet)
	if err != nil {
		zeroECKey(rootKey)
		return nil, err
	}
	fastCrypto, err := newFastCryptoState(rootKey, fundKey)
	if err != nil {
		zeroECKey(rootKey)
		zeroECKey(fundKey)
		return nil, err
	}

	var dbPath string
	if cfg.Dir != "" && !cfg.InMemoryStore {
		dbPath = filepath.Join(cfg.Dir, "wallet.sqlite")
	}
	sqlDB, readDB, err := openPureGoSQLite(ctx, dbPath, cfg.InMemoryStore || dbPath == "")
	if err != nil {
		fastCrypto.zero()
		zeroECKey(rootKey)
		zeroECKey(fundKey)
		return nil, err
	}

	prof := resolveFuelProfile(cfg.FuelProfile)
	// Paper 005/007: zero blocking network I/O during wallet.Open; start with DefaultNetworkFees
	// (100 sat/kB) and resolve live FeeSource policy lazily on first tx build.
	feeRate := initialFeeRateLocal(cfg.FeeSource)
	minFloor := (148*feeRate + 999) / 1000
	denom := prof.FuelSats
	if denom <= minFloor {
		denom = minFloor + 1000
	}
	fanoutMax := uint64(prof.MaxFanOutOutputs)
	if fanoutMax == 0 {
		fanoutMax = 64
	}

	cache := newTxLRU(cfg.TxCacheSize)
	svc := newChainSync(cfg, cache)

	idPub := rootKey.PubKey()
	idPubHex := hex.EncodeToString(idPub.Compressed())
	fundPub := fundKey.PubKey()

	e := &Engine{
		ProtoWallet: pw,
		cfg:         cfg,
		profile:     prof,
		fuelDenom:   denom,
		fanoutMax:   fanoutMax,
		rootKey:     rootKey,
		fundKey:     fundKey,
		idPub:       idPub,
		idPubHex:    idPubHex,
		fundPub:     fundPub,
		fundScript:  fundScript,
		fundAddr:    fundAddr,
		fastCrypto:  fastCrypto,
		sqlDB:       sqlDB,
		readDB:      readDB,
		txCache:     cache,
		svc:         svc,
	}
	svc.loadTxFromDB = e.loadTxFromStorage
	svc.loadBeefFromDB = e.loadBeefFromStorage

	e.signer = &bwallet.Signer{
		Interface:  e,
		Identity:   rootKey.PubKey(),
		Originator: cfg.Originator,
		Mainnet:    cfg.Mainnet,
		Profile:    cfg.Profile,
	}
	e.fuel = newFuelKeeper(e)
	e.monitor = newMonitor(e)
	e.initTxPipe()

	if cfg.Dir != "" && !cfg.InMemoryStore {
		if n, mErr := e.migrateLegacyWalletJSON(ctx, cfg.Dir, cfg.Profile); mErr != nil {
			e.logf("wallet: legacy pool migration warning: %v", mErr)
		} else if n > 0 {
			e.logf("wallet: migrated %d UTXOs from bwallet pool into wallet.sqlite", n)
		}
	}

	return e, nil
}

func normalizeEngineConfig(cfg *Config) {
	if cfg.Originator == "" {
		cfg.Originator = "nektar"
	}
	if cfg.Profile.FundProtocol.Protocol == "" {
		cfg.Profile = bwallet.Profile{
			FundProtocol:   sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty, Protocol: "nektar fund"},
			FundKeyID:      "nektar-fund",
			FundBasket:     BasketFunding,
			Version:        WalletVersion,
			LegacyPoolFile: "nektar-pool.json",
		}
	}
	if cfg.MaxUnprovenDepth <= 0 {
		cfg.MaxUnprovenDepth = DefaultMaxUnprovenDepth
	}
	if cfg.ReservationTTL <= 0 {
		cfg.ReservationTTL = DefaultReservationTTL
	}
	if cfg.TxCacheSize <= 0 {
		cfg.TxCacheSize = DefaultTxCacheSize
	}
}

func resolveFuelProfile(p *FuelProfile) FuelProfile {
	if p != nil {
		return *p
	}
	return StandardFuelProfile()
}

func deriveStaticFundingIdentity(rootKey *ec.PrivateKey, prof bwallet.Profile, mainnet bool) (*ec.PrivateKey, *script.Script, string, error) {
	kd := sdkwallet.NewKeyDeriver(rootKey)
	fundPriv, err := kd.DerivePrivateKey(prof.FundProtocol, prof.FundKeyID, sdkwallet.Counterparty{
		Type: sdkwallet.CounterpartyTypeSelf,
	})
	if err != nil {
		return nil, nil, "", fmt.Errorf("wallet: derive BRC-43 fund key: %w", err)
	}
	addr, err := script.NewAddressFromPublicKey(fundPriv.PubKey(), mainnet)
	if err != nil {
		zeroECKey(fundPriv)
		return nil, nil, "", fmt.Errorf("wallet: derive fund address: %w", err)
	}
	lockScript, err := p2pkh.Lock(addr)
	if err != nil {
		zeroECKey(fundPriv)
		return nil, nil, "", fmt.Errorf("wallet: derive fund script: %w", err)
	}
	return fundPriv, lockScript, addr.AddressString, nil
}

func (e *Engine) migrateLegacyWalletJSON(ctx context.Context, dir string, prof bwallet.Profile) (int, error) {
	for _, name := range []string{"wallet.json", prof.LegacyPoolFile} {
		if name == "" {
			continue
		}
		pPath := filepath.Join(dir, name)
		if _, err := os.Stat(pPath); err != nil {
			continue
		}
		pool, err := bwallet.LoadPool(pPath)
		if err != nil {
			return 0, err
		}
		outs := pool.Outputs()
		migrated := 0
		for _, o := range outs {
			if o.TxID == "" || o.Satoshis == 0 || o.Raw == "" {
				continue
			}
			tx, rErr := funding.Rebuild(o.Raw, o.Bump, "")
			if rErr != nil || tx == nil {
				continue
			}
			if int(o.Vout) >= len(tx.Outputs) {
				continue
			}
			if err := e.importPoolOutput(ctx, o, tx); err == nil {
				migrated++
			}
		}
		_ = os.Rename(pPath, filepath.Join(dir, "wallet.json.migrated"))
		return migrated, nil
	}
	return 0, nil
}

func (e *Engine) activeFees(ctx context.Context) mint.Fees {
	if e.cfg.FeeSource != nil {
		fCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if f, err := e.cfg.FeeSource.Fees(fCtx); err == nil && (!f.Rate.IsZero() || f.SatPerByte > 0) {
			if f.Dust == 0 {
				f.Dust = DefaultNetworkFees.Dust
			}
			if f.Floor == 0 {
				f.Floor = DefaultNetworkFees.Floor
			}
			return f
		}
	}
	return DefaultNetworkFees
}

func initialFeeRateLocal(src feepolicy.Source) uint64 {
	if src == nil {
		return 100
	}
	if _, isARC := src.(*feepolicy.ARC); isARC {
		// Never block wallet.Open on remote HTTP /policy; activeFees refreshes lazily on first tx.
		return 100
	}
	f, err := src.Fees(context.Background())
	if err == nil && !f.Rate.IsZero() && f.Rate.Bytes > 0 {
		rate := (f.Rate.Sats*1000 + f.Rate.Bytes - 1) / f.Rate.Bytes
		if rate >= 1 {
			return rate
		}
	}
	return 100
}

// MarketSigner returns a MarketSigner backed by an isolated clone of this Engine's BRC-100 root identity key
// without exposing raw *ec.PrivateKey outside internal/wallet.
func (e *Engine) MarketSigner() *MarketSigner {
	if e == nil {
		return nil
	}
	e.keyMu.RLock()
	defer e.keyMu.RUnlock()
	if e.rootKey == nil || e.rootKey.D == nil || e.rootKey.D.Sign() == 0 {
		return nil
	}
	return NewMarketSigner(e.rootKey)
}

// StartBackground launches the FuelKeeper and Monitor loops until ctx is canceled or Close is called.
func (e *Engine) StartBackground(ctx context.Context) {
	e.closeMu.Lock()
	if e.closed || e.bgCancel != nil {
		e.closeMu.Unlock()
		return
	}
	bgCtx, cancel := context.WithCancel(ctx)
	e.bgCancel = cancel
	e.closeMu.Unlock()

	e.bgWG.Add(2)
	go func() {
		defer e.bgWG.Done()
		e.fuel.run(bgCtx)
	}()
	go func() {
		defer e.bgWG.Done()
		e.monitor.run(bgCtx)
	}()
}

// Close stops background workers, checkpoints WAL, zeroes private keys, and closes SQLite.
func (e *Engine) Close() error {
	return e.CloseContext(context.Background())
}

// CloseContext is like Close but propagates ctx into shutdown cleanup.
func (e *Engine) CloseContext(ctx context.Context) error {
	e.closeMu.Lock()
	if e.closed {
		e.closeMu.Unlock()
		return nil
	}
	e.closed = true
	cancel := e.bgCancel
	e.closeMu.Unlock()

	if cancel != nil {
		cancel()
	}
	e.bgWG.Wait()

	stopCtx, stopCancel := context.WithTimeout(ctx, 3*time.Second)
	defer stopCancel()
	e.gateMu.Lock()
	if e.gateCloser != nil {
		_ = e.gateCloser.Close()
		e.gateCloser = nil
		e.gateHandler = nil
	}
	e.gateMu.Unlock()
	if e.txPipe != nil {
		e.txPipe.Close(stopCtx)
	}
	if e.readDB != nil && e.readDB != e.sqlDB {
		_ = e.readDB.Close()
	}
	if e.sqlDB != nil {
		_, _ = e.sqlDB.ExecContext(stopCtx, `PRAGMA wal_checkpoint(TRUNCATE)`)
		err := e.sqlDB.Close()
		e.keyMu.Lock()
		e.fastCrypto.zero()
		zeroECKey(e.rootKey)
		zeroECKey(e.fundKey)
		e.keyMu.Unlock()
		return err
	}
	e.keyMu.Lock()
	e.fastCrypto.zero()
	zeroECKey(e.rootKey)
	zeroECKey(e.fundKey)
	e.keyMu.Unlock()
	return nil
}

func (e *Engine) logf(format string, args ...any) {
	if e.cfg.Logger != nil {
		e.cfg.Logger(format, args...)
	}
}

// Public accessors.
func (e *Engine) Tracker() chaintracker.ChainTracker { return e.cfg.Tracker }
func (e *Engine) IdentityKey() *ec.PublicKey         { return e.idPub }
func (e *Engine) IdentityPubHex() string             { return e.idPubHex }
func (e *Engine) FundPubKey() *ec.PublicKey          { return e.fundPub }
func (e *Engine) FundAddress() string                { return e.fundAddr }
func (e *Engine) FundScript() *script.Script         { return e.fundScript }
func (e *Engine) Signer() *bwallet.Signer            { return e.signer }
func (e *Engine) FuelKeeper() *FuelKeeper            { return e.fuel }
func (e *Engine) Monitor() *Monitor                  { return e.monitor }
func (e *Engine) FuelDenom() uint64                  { return e.fuelDenom }

// SignIdentityHash signs a 32-byte digest with the embedded wallet's root identity key
// without ever exposing raw private key bytes outside internal/wallet.
func (e *Engine) SignIdentityHash(digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("wallet: SignIdentityHash requires 32-byte digest")
	}
	e.keyMu.RLock()
	defer e.keyMu.RUnlock()
	if e.rootKey == nil || e.rootKey.D == nil || e.rootKey.D.Sign() == 0 {
		return nil, errors.New("wallet: engine closed")
	}
	if e.fastCrypto != nil && e.fastCrypto.rootPriv != nil {
		return core.FastSignWithPriv(e.fastCrypto.rootPriv, digest)
	}
	sig, err := e.rootKey.Sign(digest)
	if err != nil {
		return nil, err
	}
	return sig.Serialize(), nil
}

// SignFundHash signs a 32-byte digest with the embedded wallet's BRC-43 funding key
// without ever exposing raw private key bytes outside internal/wallet.
func (e *Engine) SignFundHash(digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("wallet: SignFundHash requires 32-byte digest")
	}
	e.keyMu.RLock()
	defer e.keyMu.RUnlock()
	if e.fundKey == nil || e.fundKey.D == nil || e.fundKey.D.Sign() == 0 {
		return nil, errors.New("wallet: engine closed")
	}
	if e.fastCrypto != nil && e.fastCrypto.fundPriv != nil {
		return core.FastSignWithPriv(e.fastCrypto.fundPriv, digest)
	}
	sig, err := e.fundKey.Sign(digest)
	if err != nil {
		return nil, err
	}
	return sig.Serialize(), nil
}

// SignBRC29PayeeDigest derives the seller's BRC-29 output private key for a payment received from
// senderPubHex with (prefix, suffix), signs digest32 without exposing private key bytes, and returns
// the 33-byte compressed derived payee public key hex and low-S DER signature hex.
func (e *Engine) SignBRC29PayeeDigest(senderPubHex, prefix, suffix string, digest32 []byte) (string, string, error) {
	if e == nil || len(digest32) != 32 {
		return "", "", errors.New("wallet: SignBRC29PayeeDigest requires non-nil engine and 32-byte digest")
	}
	e.keyMu.RLock()
	defer e.keyMu.RUnlock()
	if e.fastCrypto == nil || e.fastCrypto.rootPriv == nil {
		return "", "", errors.New("wallet: fast crypto root key unavailable")
	}
	childPriv, err := core.FastDeriveBRC29PrivKey(e.fastCrypto.rootPriv, senderPubHex, prefix, suffix)
	if err != nil {
		return "", "", err
	}
	defer childPriv.Zero()
	sigDER, err := core.FastSignWithPriv(childPriv, digest32)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(childPriv.PubKey().SerializeCompressed()), hex.EncodeToString(sigDER), nil
}

// ProveBRC29PaymentOwnership generates a Chaum-Pedersen DLEQ proof that this wallet (buyer)
// derived the BRC-29 ECDH point for sellerPubHex + (prefix, suffix) without revealing any private key.
func (e *Engine) ProveBRC29PaymentOwnership(sellerPubHex, prefix, suffix string) (core.BRC29DLEQProof, error) {
	if e == nil {
		return core.BRC29DLEQProof{}, errors.New("wallet: nil engine")
	}
	e.keyMu.RLock()
	defer e.keyMu.RUnlock()
	if e.fastCrypto == nil || e.fastCrypto.rootPriv == nil {
		return core.BRC29DLEQProof{}, errors.New("wallet: fast crypto root key unavailable")
	}
	return core.ProveBRC29DLEQ(e.fastCrypto.rootPriv, sellerPubHex, prefix, suffix)
}

// FeeRateSatPerKB returns the live Arcade /v1/policy sat/kB rate (or static fallback).
func (e *Engine) FeeRateSatPerKB(ctx context.Context) uint64 {
	if e.cfg.FeeSource != nil {
		fCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if f, err := e.cfg.FeeSource.Fees(fCtx); err == nil && !f.Rate.IsZero() && f.Rate.Bytes > 0 {
			return (f.Rate.Sats*1000 + f.Rate.Bytes - 1) / f.Rate.Bytes
		}
	}
	return 100
}

// SnapshotTo writes an atomic, WAL-safe point-in-time snapshot of wallet.sqlite to dstPath
// using SQLite VACUUM INTO without ever exposing raw private keys.
func (e *Engine) SnapshotTo(ctx context.Context, dstPath string) error {
	if e == nil {
		return errors.New("wallet: nil engine")
	}
	if dstPath == "" {
		return errors.New("wallet: snapshot destination path required")
	}
	e.closeMu.Lock()
	closed := e.closed
	db := e.sqlDB
	e.closeMu.Unlock()
	if closed || db == nil {
		return errors.New("wallet: database closed")
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return err
	}
	_ = os.Remove(dstPath)
	if !e.cfg.InMemoryStore && e.cfg.Dir != "" {
		if e.tryFastCheckpointSnapshot(ctx, db, filepath.Join(e.cfg.Dir, "wallet.sqlite"), dstPath) {
			return hardenFileACL(dstPath)
		}
	}
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, dstPath); err != nil {
		return fmt.Errorf("wallet: vacuum into %s: %w", dstPath, err)
	}
	return hardenFileACL(dstPath)
}

func (e *Engine) tryFastCheckpointSnapshot(ctx context.Context, db *sql.DB, srcPath, dstPath string) bool {
	e.utxoMu.Lock()
	defer e.utxoMu.Unlock()

	var busy, logFrames, checkpointed int
	if err := db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		return false
	}
	if busy != 0 || (logFrames != 0 && logFrames != checkpointed) {
		return false
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return false
	}
	defer in.Close()
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return false
	}
	buf := make([]byte, 256<<10)
	_, cpErr := io.CopyBuffer(out, in, buf)
	clErr := out.Close()
	if cpErr != nil || clErr != nil {
		_ = os.Remove(dstPath)
		return false
	}
	return true
}
