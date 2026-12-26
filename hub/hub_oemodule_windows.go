//go:build windows

package hub

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/guard"
	bmodule "github.com/lightwebinc/bcommon/module"
)

var errOECannotEvict = errors.New("module: the storage cannot forget an applied transaction")

func oeCatchPanic(stage string, errp *error) {
	if r := recover(); r != nil {
		*errp = fmt.Errorf("hub module panic (%s): %v", stage, r)
	}
}

func oeTopicManager(tm bmodule.TopicManager) engine.TopicManager {
	return &winTopicAdapter{tm: tm}
}

type winTopicAdapter struct {
	tm bmodule.TopicManager
}

func (a *winTopicAdapter) IdentifyAdmissibleOutputs(ctx context.Context, beef *transaction.Beef, txid *chainhash.Hash, previousCoins []uint32) (_ overlay.AdmittanceInstructions, err error) {
	defer oeCatchPanic("manager", &err)
	return a.tm.IdentifyAdmissibleOutputs(ctx, beef, txid, previousCoins)
}

func (a *winTopicAdapter) IdentifyNeededInputs(ctx context.Context, beef *transaction.Beef, txid *chainhash.Hash) (_ []*transaction.Outpoint, err error) {
	defer oeCatchPanic("manager", &err)
	if ii, ok := a.tm.(bmodule.InputIdentifier); ok {
		return ii.IdentifyNeededInputs(ctx, beef, txid)
	}
	return nil, nil
}

func (a *winTopicAdapter) GetDocumentation() string       { return a.tm.GetDocumentation() }
func (a *winTopicAdapter) GetMetaData() *overlay.MetaData { return a.tm.GetMetaData() }
func (a *winTopicAdapter) Contract() bmodule.TopicManager { return a.tm }

func oeLookupService(svc bmodule.LookupService) engine.LookupService {
	return &winLookupAdapter{svc: svc}
}

type winLookupAdapter struct {
	svc bmodule.LookupService
}

func winAtomicSubject(b []byte) (chainhash.Hash, error) {
	var h chainhash.Hash
	if len(b) < 4+chainhash.HashSize || binary.LittleEndian.Uint32(b[:4]) != transaction.ATOMIC_BEEF {
		return h, errors.New("no Atomic BEEF header")
	}
	copy(h[:], b[4:4+chainhash.HashSize])
	return h, nil
}

func (a *winLookupAdapter) OutputAdmittedByTopic(ctx context.Context, p *engine.OutputAdmittedByTopic) (err error) {
	defer oeCatchPanic("notify", &err)
	if p == nil {
		return errors.New("module: nil admission payload")
	}
	out := &bmodule.OutputAdmittedByTopic{
		Mode:           a.svc.AdmissionMode(),
		Topic:          p.Topic,
		OffChainValues: p.OffChainValues,
	}
	switch out.Mode {
	case bmodule.AdmitLockingScript:
		_, tx, txid, pErr := guard.ParseBEEF(p.AtomicBEEF, guard.DefaultBound)
		if pErr != nil || txid == nil {
			return fmt.Errorf("module: admission for %s is not Atomic BEEF: %w", p.Topic, pErr)
		}
		if tx == nil || int(p.OutputIndex) >= len(tx.Outputs) {
			return fmt.Errorf("module: admission %s.%d names an output the BEEF does not carry", txid, p.OutputIndex)
		}
		o := tx.Outputs[p.OutputIndex]
		out.Outpoint = transaction.Outpoint{Txid: *txid, Index: p.OutputIndex}
		out.Satoshis = o.Satoshis
		out.LockingScript = o.LockingScript
	default:
		txid, sErr := winAtomicSubject(p.AtomicBEEF)
		if sErr != nil {
			return fmt.Errorf("module: admission for %s is not Atomic BEEF: %w", p.Topic, sErr)
		}
		out.Mode = bmodule.AdmitWholeTx
		out.Outpoint = transaction.Outpoint{Txid: txid, Index: p.OutputIndex}
		out.AtomicBEEF = p.AtomicBEEF
	}
	return a.svc.OutputAdmittedByTopic(ctx, out)
}

func (a *winLookupAdapter) OutputSpent(ctx context.Context, p *engine.OutputSpent) (err error) {
	defer oeCatchPanic("notify", &err)
	sl, ok := a.svc.(bmodule.SpendListener)
	mode := a.svc.SpendNotificationMode()
	if !ok || mode == bmodule.SpendNone || mode == "" || p == nil || p.Outpoint == nil {
		return nil
	}
	out := &bmodule.OutputSpent{Mode: mode, Outpoint: *p.Outpoint, Topic: p.Topic, SpendingTxid: p.SpendingTxid}
	switch mode {
	case bmodule.SpendScript:
		out.InputIndex, out.UnlockingScript, out.SequenceNumber = p.InputIndex, p.UnlockingScript, p.SequenceNumber
	case bmodule.SpendWholeTx:
		out.SpendingAtomicBEEF = p.SpendingAtomicBEEF
	}
	return sl.OutputSpent(ctx, out)
}

func (a *winLookupAdapter) OutputNoLongerRetainedInHistory(ctx context.Context, outpoint *transaction.Outpoint, topic string) (err error) {
	defer oeCatchPanic("notify", &err)
	if rl, ok := a.svc.(bmodule.RetentionListener); ok {
		return rl.OutputNoLongerRetainedInHistory(ctx, outpoint, topic)
	}
	return nil
}

func (a *winLookupAdapter) OutputEvicted(ctx context.Context, outpoint *transaction.Outpoint) (err error) {
	defer oeCatchPanic("notify", &err)
	return a.svc.OutputEvicted(ctx, outpoint)
}

func (a *winLookupAdapter) OutputBlockHeightUpdated(context.Context, *chainhash.Hash, uint32, uint64) error {
	return nil
}

func (a *winLookupAdapter) Lookup(ctx context.Context, q *lookup.LookupQuestion) (_ *lookup.LookupAnswer, err error) {
	defer oeCatchPanic("lookup", &err)
	return a.svc.Lookup(ctx, q)
}

func (a *winLookupAdapter) GetDocumentation() string        { return a.svc.GetDocumentation() }
func (a *winLookupAdapter) GetMetaData() *overlay.MetaData  { return a.svc.GetMetaData() }
func (a *winLookupAdapter) Contract() bmodule.LookupService { return a.svc }

func oeConvertOutput(o *engine.Output) (*bmodule.Output, error) {
	if o == nil {
		return nil, errors.New("module: nil output")
	}
	row := &bmodule.Output{
		Outpoint: o.Outpoint, Topic: o.Topic, Spent: o.Spent,
		OutputsConsumed: o.OutputsConsumed, ConsumedBy: o.ConsumedBy,
		BlockHeight: o.BlockHeight, Score: o.Score,
	}
	if o.Beef != nil {
		b, err := o.Beef.AtomicBytes(&o.Outpoint.Txid)
		if err != nil {
			return nil, fmt.Errorf("module: output %s: %w", o.Outpoint.String(), err)
		}
		row.Beef = b
		if tx := o.Beef.FindTransactionByHash(&o.Outpoint.Txid); tx != nil && int(o.Outpoint.Index) < len(tx.Outputs) {
			row.Satoshis = tx.Outputs[o.Outpoint.Index].Satoshis
			row.OutputScript = tx.Outputs[o.Outpoint.Index].LockingScript
		}
	}
	return row, nil
}
