//go:build windows

package hub

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/lightwebinc/bcommon/carrier"
	bmodule "github.com/lightwebinc/bcommon/module"
)

func (n *Node) mountBsecretModule(_, _ string, defs persistedDefaultTopics, getenv func(string) string) error {
	env := withModuleDefaults(getenv, map[string]string{
		"BSECRET_CRYPTS": defs.BsecretCrypt,
	})
	var crypts []string
	seen := make(map[string]bool)
	for entry := range strings.SplitSeq(env("BSECRET_CRYPTS"), ",") {
		c := strings.TrimSpace(entry)
		if c == "" {
			continue
		}
		if name, _, ok := strings.Cut(c, "="); ok {
			c = strings.TrimSpace(name)
		}
		topic := bstack.BsecretTopicPrefix + c
		if err := bstack.CheckBRC87Topic(topic); err != nil {
			return fmt.Errorf("hub: bsecret crypt %q: %w", c, err)
		}
		if !seen[c] {
			seen[c] = true
			crypts = append(crypts, c)
		}
	}
	if len(crypts) == 0 {
		return errors.New("hub: bsecret config: at least one crypt is required")
	}
	ls := &winBsecretLookup{rows: make(map[transaction.Outpoint][]byte)}
	topics := make(map[string]bmodule.TopicManager, len(crypts))
	for _, c := range crypts {
		tp := bstack.BsecretTopicPrefix + c
		topics[tp] = &winBsecretTopicManager{topic: tp}
	}
	n.mountModule(bmodule.Module{
		Topics:  topics,
		Lookups: map[string]bmodule.LookupService{bstack.BsecretLookupService: ls},
	})
	n.defaultBsecretCrypt = crypts[0]
	n.host.Log("bsecret module mounted", map[string]any{
		"build":  "windows-compat",
		"lookup": bstack.BsecretLookupService,
		"topics": strings.Join(winBsecretTopicList(crypts), ","),
	})
	return nil
}

func winBsecretTopicList(crypts []string) []string {
	out := make([]string, 0, len(crypts))
	for _, c := range crypts {
		out = append(out, bstack.BsecretTopicPrefix+c)
	}
	return out
}

type winBsecretRefusal struct{ msg string }

func (e winBsecretRefusal) Error() string { return e.msg }
func (e winBsecretRefusal) Refused() bool { return true }

type winBsecretTopicManager struct {
	topic string
}

func (m *winBsecretTopicManager) IdentifyAdmissibleOutputs(_ context.Context, beef *transaction.Beef, txid *chainhash.Hash, previousCoins []uint32) (overlay.AdmittanceInstructions, error) {
	if beef == nil || txid == nil {
		return overlay.AdmittanceInstructions{}, winBsecretRefusal{msg: "bsecret: missing transaction"}
	}
	tx := beef.FindTransactionByHash(txid)
	if tx == nil {
		return overlay.AdmittanceInstructions{}, winBsecretRefusal{msg: "bsecret: transaction absent from BEEF"}
	}
	var admit []uint32
	for i, out := range tx.Outputs {
		if out == nil || out.LockingScript == nil {
			continue
		}
		if _, ok := carrier.DecodeFunding(out.LockingScript, bstack.BsecretTagFunding); ok {
			admit = append(admit, uint32(i)) //nolint:gosec // bounded by output slice
		}
	}
	c, cErr := carrier.Decode(tx, func(payload []byte) (bool, error) {
		if !bytes.HasPrefix(payload, bstack.BsecretMagicSecret) && !bytes.HasPrefix(payload, bstack.BsecretMagicVault) {
			return false, nil
		}
		rec, err := bstack.DecodeBsecretRecord(payload)
		if err != nil {
			return true, err
		}
		_ = rec
		return true, nil
	})
	if cErr == nil && c != nil {
		rec, rErr := bstack.DecodeBsecretRecord(c.Payload)
		if rErr != nil {
			return overlay.AdmittanceInstructions{}, winBsecretRefusal{msg: rErr.Error()}
		}
		if err := c.Validate(bstack.BsecretCarrierParams, rec.Org); err != nil {
			return overlay.AdmittanceInstructions{}, winBsecretRefusal{msg: err.Error()}
		}
		admit = append(admit, c.OutputIndex)
	}
	if len(admit) == 0 {
		return overlay.AdmittanceInstructions{}, winBsecretRefusal{msg: "bsecret: no admissible bsecret outputs"}
	}
	return overlay.AdmittanceInstructions{OutputsToAdmit: admit, CoinsToRetain: previousCoins}, nil
}

func (m *winBsecretTopicManager) GetDocumentation() string { return "bsecret topic manager" }
func (m *winBsecretTopicManager) GetMetaData() *overlay.MetaData {
	return &overlay.MetaData{Name: m.topic, Description: "LightBSV bsecret crypt topic"}
}

type winBsecretLookup struct {
	mu   sync.RWMutex
	rows map[transaction.Outpoint][]byte
}

func (s *winBsecretLookup) AdmissionMode() bmodule.AdmissionMode                 { return bmodule.AdmitWholeTx }
func (s *winBsecretLookup) SpendNotificationMode() bmodule.SpendNotificationMode { return bmodule.SpendNone }

func (s *winBsecretLookup) OutputAdmittedByTopic(_ context.Context, p *bmodule.OutputAdmittedByTopic) error {
	if p == nil || len(p.AtomicBEEF) == 0 {
		return nil
	}
	s.mu.Lock()
	s.rows[p.Outpoint] = append([]byte(nil), p.AtomicBEEF...)
	s.mu.Unlock()
	return nil
}

func (s *winBsecretLookup) OutputEvicted(_ context.Context, op *transaction.Outpoint) error {
	if op != nil {
		s.mu.Lock()
		delete(s.rows, *op)
		s.mu.Unlock()
	}
	return nil
}

func (s *winBsecretLookup) Restore(_ context.Context, rows []bmodule.Output, _ bmodule.RestoreStorage) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range rows {
		if !r.Spent && len(r.Beef) > 0 {
			s.rows[r.Outpoint] = append([]byte(nil), r.Beef...)
			n++
		}
	}
	return n, nil
}

func (s *winBsecretLookup) Lookup(_ context.Context, _ *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
	s.mu.RLock()
	out := make([][]byte, 0, len(s.rows))
	for _, b := range s.rows {
		out = append(out, append([]byte(nil), b...))
	}
	s.mu.RUnlock()
	return &lookup.LookupAnswer{Type: lookup.AnswerTypeFreeform, Result: out}, nil
}

func (s *winBsecretLookup) GetDocumentation() string { return "bsecret lookup service" }
func (s *winBsecretLookup) GetMetaData() *overlay.MetaData {
	return &overlay.MetaData{Name: bstack.BsecretLookupService, Description: "LightBSV bsecret lookup"}
}
