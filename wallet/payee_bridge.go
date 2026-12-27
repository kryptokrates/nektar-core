package wallet

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"sync"

	"github.com/bsv-blockchain/go-sdk/spv"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/payee"
	"github.com/lightwebinc/bcommon/payeecmd"
	"github.com/lightwebinc/bcommon/purse"
)

// PayeeBookFileName is the settled-payment record stored in the Nektar home directory (`payee-settled.json`).
const PayeeBookFileName = "payee-settled.json"

type enginePayeePayer struct {
	eng      *Engine
	mu       sync.Mutex
	argsByTx map[string]sdkwallet.InternalizeActionArgs
}

type enginePayeePool struct {
	eng *Engine
}

func (p enginePayeePool) Count() int {
	if p.eng == nil {
		return 0
	}
	bal, err := p.eng.Balance(context.Background())
	if err != nil {
		return 0
	}
	return bal.SpendableCount
}

func (p enginePayeePool) Balance() uint64 {
	if p.eng == nil {
		return 0
	}
	bal, err := p.eng.Balance(context.Background())
	if err != nil {
		return 0
	}
	return bal.SpendableSats
}

func newEnginePayeePayer(eng *Engine) (*enginePayeePayer, error) {
	if eng == nil || eng.signer == nil {
		return nil, errors.New("wallet: embedded signer unavailable for payee settlement")
	}
	return &enginePayeePayer{
		eng:      eng,
		argsByTx: make(map[string]sdkwallet.InternalizeActionArgs),
	}, nil
}

func (p *enginePayeePayer) Check(ctx context.Context, args sdkwallet.InternalizeActionArgs) (*purse.Incoming, error) {
	if len(args.Outputs) == 0 {
		return nil, fmt.Errorf("%w: nothing to internalize", purse.ErrRefusedAction)
	}
	_, tx, txid, err := guard.ParseBEEF(args.Tx, guard.DefaultBound)
	if err != nil {
		return nil, fmt.Errorf("payee: invalid BEEF: %w", err)
	}
	if tx == nil {
		return nil, errors.New("payee: invalid BEEF: nil transaction")
	}
	me := p.eng.signer.IdentityHex()
	for _, o := range args.Outputs {
		if o.Protocol != sdkwallet.InternalizeProtocolWalletPayment || o.PaymentRemittance == nil {
			return nil, fmt.Errorf("%w: output %d is not a wallet payment", purse.ErrRefusedAction, o.OutputIndex)
		}
		if uint64(o.OutputIndex) >= uint64(len(tx.Outputs)) {
			return nil, fmt.Errorf("payee: output %d out of range (%d)", o.OutputIndex, len(tx.Outputs))
		}
		r := o.PaymentRemittance
		if r.SenderIdentityKey == nil {
			return nil, errors.New("payee: remittance missing senderIdentityKey")
		}
		d := &bwallet.Derivation{
			SecurityLevel:   int(bwallet.PaymentProtocol.SecurityLevel),
			Protocol:        bwallet.PaymentProtocol.Protocol,
			KeyID:           bwallet.PaymentKeyID(base64.StdEncoding.EncodeToString(r.DerivationPrefix), base64.StdEncoding.EncodeToString(r.DerivationSuffix)),
			CounterpartyHex: hex.EncodeToString(r.SenderIdentityKey.Compressed()),
			OwnerHex:        me,
		}
		want, dErr := p.eng.signer.DerivedScript(ctx, d)
		if dErr != nil {
			return nil, dErr
		}
		out := tx.Outputs[o.OutputIndex]
		if out.LockingScript == nil || !bytes.Equal(*out.LockingScript, *want) {
			return nil, fmt.Errorf("payee: output %d script mismatch for derived BRC-29 key", o.OutputIndex)
		}
	}
	if tracker := p.eng.Tracker(); tracker != nil {
		ok, vErr := spv.Verify(ctx, tx, tracker, nil)
		if vErr != nil {
			return nil, fmt.Errorf("payee: SPV verification failed: %w", vErr)
		}
		if !ok {
			return nil, errors.New("payee: SPV verification failed")
		}
	}
	txidStr := txid.String()
	p.mu.Lock()
	p.argsByTx[txidStr] = args
	p.mu.Unlock()
	return &purse.Incoming{Tx: tx, Txid: txidStr}, nil
}

func (p *enginePayeePayer) Broadcast(ctx context.Context, in *purse.Incoming) error {
	if in == nil || in.Tx == nil {
		return errors.New("payee: nil incoming transaction")
	}
	if in.Tx.MerklePath != nil || !p.eng.svc.hasBroadcaster() {
		return nil
	}
	_, _, err := p.eng.broadcastGuarded(WithIncomingInternalize(ctx), in.Tx, 0, 0)
	return err
}

func (p *enginePayeePayer) Await(ctx context.Context, in *purse.Incoming) error {
	if in == nil || in.Tx == nil {
		return errors.New("payee: nil incoming transaction")
	}
	if in.Tx.MerklePath != nil {
		return nil
	}
	if p.eng.cfg.ProofLookup != nil {
		if mp, _, ok, pErr := p.eng.cfg.ProofLookup(ctx, in.Txid); pErr == nil && ok && mp != nil {
			in.Tx.MerklePath = mp
		}
	}
	return nil
}

func (p *enginePayeePayer) Take(in *purse.Incoming) error {
	if in == nil {
		return errors.New("payee: nil incoming transaction")
	}
	p.mu.Lock()
	args, ok := p.argsByTx[in.Txid]
	delete(p.argsByTx, in.Txid)
	p.mu.Unlock()
	if !ok {
		return fmt.Errorf("payee: missing checked InternalizeActionArgs for %s", in.Txid)
	}
	_, err := p.eng.InternalizeAction(context.Background(), args, p.eng.originator())
	return err
}

// RunPayeeCLI executes LightBSV's canonical `payeecmd` verbs (`payee key -out FILE` and
// `payee settle <payments.jsonl>... [-in-flight N]`) backed by Nektar's embedded BRC-100 wallet.
func RunPayeeCLI( //nolint:revive // CLI adapter forwarding stdio writers, dirs, and engine opener
	ctx context.Context,
	appName, dataDir, walletDir string,
	stdout, stderr io.Writer,
	openEngine func(context.Context) (*Engine, func(), error),
	args []string,
) error {
	if appName == "" {
		appName = "nektar"
	}
	cmd := &payeecmd.Command{
		App:    appName,
		KeyDir: walletDir,
		Stdout: stdout,
		Stderr: stderr,
		Open: func(oCtx context.Context) (*payeecmd.Session, error) {
			if openEngine == nil {
				return nil, errors.New("wallet payee: engine opener required")
			}
			eng, closeFn, err := openEngine(oCtx)
			if err != nil {
				return nil, err
			}
			payer, err := newEnginePayeePayer(eng)
			if err != nil {
				if closeFn != nil {
					closeFn()
				}
				return nil, err
			}
			book, err := payee.OpenBookFile(filepath.Join(dataDir, PayeeBookFileName))
			if err != nil {
				if closeFn != nil {
					closeFn()
				}
				return nil, err
			}
			return &payeecmd.Session{
				Payer:  payer,
				Record: book.Record(),
				Pool:   enginePayeePool{eng: eng},
				Close:  closeFn,
			}, nil
		},
	}
	fs := flag.NewFlagSet("payee", flag.ContinueOnError)
	fs.SetOutput(stderr)
	f := cmd.Bind(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	return cmd.Run(ctx, f, fs.Args())
}
