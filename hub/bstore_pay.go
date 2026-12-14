package hub

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/guard"
	oespv "github.com/lightwebinc/overlay-bridge/pkg/spv"

	"github.com/kryptokrates/nektar-core/bstack"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

type bstoreBRC105Payment struct {
	DerivationPrefix string `json:"derivationPrefix"`
	DerivationSuffix string `json:"derivationSuffix"`
	Transaction      string `json:"transaction"`
}

func resolveBstorePricePerMiBSats(cfg Config, getenv func(string) string) uint64 {
	if cfg.BstorePricePerMiBSats > 0 {
		return cfg.BstorePricePerMiBSats
	}
	if getenv != nil {
		if raw := strings.TrimSpace(getenv("OVERLAY_BSTORE_PRICE_PER_MIB_SATS")); raw != "" {
			v, err := strconv.ParseUint(raw, 10, 64)
			if err == nil {
				return v // allows explicit "0" to opt out even on a paid relay Hub
			}
		}
	}
	// Default ON for monetized Hubs (any Hub with MinRelayFeeSats > 0 or OVERLAY_MIN_RELAY_FEE_SATS > 0).
	minRelay := cfg.MinRelayFeeSats
	if minRelay == 0 && getenv != nil {
		if raw := strings.TrimSpace(getenv("OVERLAY_MIN_RELAY_FEE_SATS")); raw != "" {
			if v, err := strconv.ParseUint(raw, 10, 64); err == nil {
				minRelay = v
			}
		}
	}
	if minRelay > 0 {
		return bstack.DefaultBstorePricePerMiBSats
	}
	return 0
}

// configureChirpPayments wires default-on volumetric BRC-105 payment gating onto ChirpHost
// whenever this Hub is monetized and backed by a receiving BRC-100 wallet.
func (n *Node) configureChirpPayments(cfg Config, getenv func(string) string) {
	if n == nil || n.chirpHost == nil || n.hostWallet == nil {
		return
	}
	if _, isProtoOnly := n.hostWallet.(*sdkwallet.CompletedProtoWallet); isProtoOnly {
		return
	}
	pricePerMiB := resolveBstorePricePerMiBSats(cfg, getenv)
	if pricePerMiB == 0 {
		return
	}
	q := n.chirpHost.QuotaConfig()
	q.EnforcePaidAboveFree = true
	if q.FreeTierMaxBytes == 0 {
		q.FreeTierMaxBytes = bstack.DefaultBstoreFreeTierBytes
	}
	q.PricePerMiBSats = pricePerMiB
	n.chirpHost.SetQuotaConfig(q)
	n.chirpHost.SetPaymentVerifier(n.verifyBstoreBRC105Payment)
}

// BstoreRevenueStats snapshots cumulative volumetric bstore BRC-105 payment counters on this Hub.
func (n *Node) BstoreRevenueStats() bstack.ChirpRevenueStats {
	if n == nil || n.chirpHost == nil {
		return bstack.ChirpRevenueStats{}
	}
	return n.chirpHost.RevenueStats()
}

func (n *Node) verifyBstoreBRC105Payment(
	ctx context.Context,
	callerPubHex string,
	requiredSats uint64,
	paymentHeader string,
	consumePrefix func(prefix string) (uint64, bool),
) error {
	if len(paymentHeader) > 256<<10 {
		return errors.New("X-BSV-Payment header exceeds 256 KiB cap")
	}
	var pay bstoreBRC105Payment
	if err := json.Unmarshal([]byte(paymentHeader), &pay); err != nil {
		return fmt.Errorf("malformed X-BSV-Payment JSON: %w", err)
	}
	if pay.DerivationPrefix == "" || pay.DerivationSuffix == "" || pay.Transaction == "" {
		return errors.New("X-BSV-Payment requires derivationPrefix, derivationSuffix, and transaction")
	}
	if consumePrefix != nil {
		issuedSats, ok := consumePrefix(pay.DerivationPrefix)
		if !ok {
			return errors.New("unknown, expired, or replayed derivationPrefix")
		}
		if issuedSats > requiredSats {
			requiredSats = issuedSats
		}
	}
	preRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pay.DerivationPrefix))
	if err != nil || len(preRaw) == 0 {
		return errors.New("invalid base64 derivationPrefix")
	}
	sufRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pay.DerivationSuffix))
	if err != nil || len(sufRaw) == 0 {
		return errors.New("invalid base64 derivationSuffix")
	}
	rawBeef, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pay.Transaction))
	if err != nil || len(rawBeef) == 0 {
		return errors.New("invalid base64 AtomicBEEF transaction")
	}
	parsedBeef, tx, _, err := guard.ParseBEEF(rawBeef, guard.DefaultBound)
	if err != nil || tx == nil || parsedBeef == nil {
		return fmt.Errorf("parse AtomicBEEF: %w", err)
	}
	if n.spvVerifier != nil && n.tracker != nil && n.net != "memory" {
		if vd := n.spvVerifier.Verify(ctx, rawBeef); vd.Result != oespv.ResultOK {
			return fmt.Errorf("SPV verification failed (%s): %w", vd.Reason, vd.Err)
		}
	}
	senderPub, err := guard.ParsePubKeyHex(callerPubHex)
	if err != nil {
		return fmt.Errorf("invalid BRC-104 caller identity key: %w", err)
	}
	forSelf := true
	pubRes, err := n.hostWallet.GetPublicKey(ctx, sdkwallet.GetPublicKeyArgs{
		EncryptionArgs: sdkwallet.EncryptionArgs{
			ProtocolID: sdkwallet.Protocol{
				SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty,
				Protocol:      "3241645161d8",
			},
			KeyID:        pay.DerivationPrefix + " " + pay.DerivationSuffix,
			Counterparty: sdkwallet.Counterparty{Type: sdkwallet.CounterpartyTypeOther, Counterparty: senderPub},
		},
		ForSelf: &forSelf,
	}, "nektar-hub")
	if err != nil || pubRes == nil || pubRes.PublicKey == nil {
		return fmt.Errorf("derive BRC-29 receiver key: %w", err)
	}
	addr, err := script.NewAddressFromPublicKey(pubRes.PublicKey, n.net == "main")
	if err != nil {
		return fmt.Errorf("derive BRC-29 receiver address: %w", err)
	}
	wantScript, err := p2pkh.Lock(addr)
	if err != nil {
		return fmt.Errorf("derive BRC-29 locking script: %w", err)
	}
	matchedIdx := -1
	var paidSats uint64
	for i, out := range tx.Outputs {
		if out == nil || out.LockingScript == nil {
			continue
		}
		if bytes.Equal(*out.LockingScript, *wantScript) && out.Satoshis >= requiredSats {
			matchedIdx = i
			paidSats = out.Satoshis
			break
		}
	}
	if matchedIdx < 0 {
		return fmt.Errorf("no BRC-29 output matching derived receiver script with >= %d sats", requiredSats)
	}
	intCtx := nwallet.WithIncomingInternalize(nwallet.WithPreverifiedTx(ctx, tx))
	res, err := n.hostWallet.InternalizeAction(intCtx, sdkwallet.InternalizeActionArgs{
		Tx:          rawBeef,
		Description: fmt.Sprintf("Hub bstore volumetric BRC-105 payment (%d sats)", paidSats),
		Labels:      []string{"brc105", "bstore-upload"},
		Outputs: []sdkwallet.InternalizeOutput{{
			OutputIndex: uint32(matchedIdx), //nolint:gosec // bounded by tx.Outputs length
			Protocol:    sdkwallet.InternalizeProtocolWalletPayment,
			PaymentRemittance: &sdkwallet.Payment{
				DerivationPrefix:  preRaw,
				DerivationSuffix:  sufRaw,
				SenderIdentityKey: senderPub,
			},
		}},
	}, "nektar-hub")
	if err != nil {
		return fmt.Errorf("internalize BRC-29 bstore payment: %w", err)
	}
	if res == nil || !res.Accepted {
		return errors.New("hub wallet rejected BRC-29 bstore payment")
	}
	return nil
}
