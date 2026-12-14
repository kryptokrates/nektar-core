package hub

import (
	"context"
	"strings"

	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"
)

// lookupTopicPrefix maps each LightBSV lookup service name that serves a fixed topic prefix
// to its topic filter. Services without an entry (such as ls_nektar, which also handles
// dynamic `<name>_<10letters>` market topics) pass through unfiltered.
var lookupTopicPrefix = map[string]string{
	"ls_bdns":    "tm_bdns_",
	"ls_bweb":    "tm_bweb_",
	"ls_finger":  "tm_finger",
	"ls_bbox":    "tm_bbox_",
	"ls_log":     "tm_log_",
	"ls_borg":    "tm_borg_",
	"ls_bsecret": "tm_bsecret_",
	"ls_bstore":  "tm_bstore_",
}

// topicScopedLookupService filters go-overlay-services Engine broadcast notifications
// (`OutputAdmittedByTopic`, `OutputSpent`, `OutputNoLongerRetainedInHistory`) so that
// lookup services with fixed topic prefixes (notably `ls_bdns` and `ls_bweb`) are never
// invoked with unrelated topics such as `tm_finger` or `tm_nektar_*`.
type topicScopedLookupService struct {
	inner  engine.LookupService
	prefix string
}

var _ engine.LookupService = (*topicScopedLookupService)(nil)

func wrapTopicScopedLookup(name string, inner engine.LookupService) engine.LookupService {
	if inner == nil {
		return nil
	}
	pfx, ok := lookupTopicPrefix[name]
	if !ok || pfx == "" {
		return inner
	}
	return &topicScopedLookupService{inner: inner, prefix: pfx}
}

func (w *topicScopedLookupService) matchesTopic(topic string) bool {
	if w.prefix == "tm_finger" {
		return topic == "tm_finger" || strings.HasPrefix(topic, "tm_finger_")
	}
	return strings.HasPrefix(topic, w.prefix)
}

func (w *topicScopedLookupService) OutputAdmittedByTopic(ctx context.Context, payload *engine.OutputAdmittedByTopic) error {
	if payload == nil || !w.matchesTopic(payload.Topic) {
		return nil
	}
	return w.inner.OutputAdmittedByTopic(ctx, payload)
}

func (w *topicScopedLookupService) OutputSpent(ctx context.Context, payload *engine.OutputSpent) error {
	if payload == nil || !w.matchesTopic(payload.Topic) {
		return nil
	}
	return w.inner.OutputSpent(ctx, payload)
}

func (w *topicScopedLookupService) OutputNoLongerRetainedInHistory(ctx context.Context, outpoint *transaction.Outpoint, topic string) error {
	if !w.matchesTopic(topic) {
		return nil
	}
	return w.inner.OutputNoLongerRetainedInHistory(ctx, outpoint, topic)
}

func (w *topicScopedLookupService) OutputEvicted(ctx context.Context, outpoint *transaction.Outpoint) error {
	return w.inner.OutputEvicted(ctx, outpoint)
}

func (w *topicScopedLookupService) OutputBlockHeightUpdated(ctx context.Context, txid *chainhash.Hash, blockHeight uint32, blockIndex uint64) error {
	return w.inner.OutputBlockHeightUpdated(ctx, txid, blockHeight, blockIndex)
}

func (w *topicScopedLookupService) Lookup(ctx context.Context, question *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
	return w.inner.Lookup(ctx, question)
}

func (w *topicScopedLookupService) GetDocumentation() string {
	return w.inner.GetDocumentation()
}

func (w *topicScopedLookupService) GetMetaData() *overlay.MetaData {
	return w.inner.GetMetaData()
}
