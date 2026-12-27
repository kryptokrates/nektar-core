package discovery

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lightwebinc/bcommon/engineask"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	// DefaultOverlayEngineAskID is the canonical dynamic-topic lease ID Nektar sends to a co-located overlay-engine.
	DefaultOverlayEngineAskID = "nektar"
)

// OverlayEngineAskSpec describes the Nektar, bbox, bstore, and borg topics a co-located
// LightBSV `overlay-engine` (`POST /admin/topics`) should carry on behalf of this node.
type OverlayEngineAskSpec struct {
	EngineAdminURL string
	AskID          string
	TTL            time.Duration
	Network        string
	Domains        []string
	BboxOffices    []string
	BstoreBuckets  []string
	BorgHalls      []string
	ExtraTopics    []string
	HTTPClient     *http.Client
	Logf           func(format string, args ...any)
	OnResult       func(ok bool)
}

// BuildOverlayEngineAskSettings constructs the `engineask.Asker.Settings` map (`OVERLAY_TOPICS`,
// `BBOX_OFFICES`, `BSTORE_BUCKETS`, `BORG_HALLS`) for a co-located LightBSV `overlay-engine`.
func BuildOverlayEngineAskSettings(spec OverlayEngineAskSpec) map[string][]string {
	netName := protocol.NormalizeNetworkDefault(spec.Network)
	topicSet := make(map[string]bool)
	addTopic := func(t string) {
		clean := strings.TrimSpace(t)
		if clean != "" {
			topicSet[clean] = true
		}
	}

	for _, t := range bstack.TopicsForMarketAd(netName, spec.Domains, "") {
		addTopic(t)
	}
	var offices []string
	for _, off := range spec.BboxOffices {
		norm := bstack.NormalizeBboxOffice(off)
		if norm != "" && !slices.Contains(offices, norm) {
			offices = append(offices, norm)
			addTopic("tm_bbox_" + norm)
		}
	}
	if len(offices) == 0 {
		defOff := bstack.NormalizeBboxOffice("nektar")
		offices = []string{defOff}
		addTopic("tm_bbox_" + defOff)
	}

	var buckets []string
	for _, b := range spec.BstoreBuckets {
		clean := strings.TrimSpace(b)
		if clean != "" && !slices.Contains(buckets, clean) {
			buckets = append(buckets, clean)
			addTopic("tm_bstore_" + clean)
		}
	}
	var halls []string
	for _, h := range spec.BorgHalls {
		clean := strings.TrimSpace(h)
		if clean != "" && !slices.Contains(halls, clean) {
			halls = append(halls, clean)
			addTopic("tm_borg_" + clean)
		}
	}
	for _, extra := range spec.ExtraTopics {
		addTopic(extra)
	}

	topics := make([]string, 0, len(topicSet))
	for t := range topicSet {
		topics = append(topics, t)
	}
	slices.Sort(topics)

	settings := map[string][]string{
		"OVERLAY_TOPICS": topics,
		"BBOX_OFFICES":   offices,
	}
	if len(buckets) > 0 {
		settings["BSTORE_BUCKETS"] = buckets
	}
	if len(halls) > 0 {
		settings["BORG_HALLS"] = halls
	}
	return settings
}

// NewOverlayEngineAsker validates and builds a `bcommon/engineask.Asker` restricted to loopback
// `overlay-engine` admin endpoints (preventing SSRF or remote admin-route exposure).
func NewOverlayEngineAsker(spec OverlayEngineAskSpec) (*engineask.Asker, error) {
	adminURL := strings.TrimSpace(spec.EngineAdminURL)
	if adminURL == "" {
		adminURL = strings.TrimSpace(os.Getenv("NEKTAR_OVERLAY_ENGINE_ADMIN_URL"))
	}
	if adminURL == "" {
		return nil, errors.New("discovery: overlay-engine admin URL is empty")
	}
	if !sysutil.IsLoopbackEndpointURL(adminURL) {
		return nil, fmt.Errorf("discovery: refusing non-loopback overlay-engine admin URL %q", adminURL)
	}
	askID := strings.TrimSpace(spec.AskID)
	if askID == "" {
		askID = DefaultOverlayEngineAskID
	}
	hc := spec.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	asker := &engineask.Asker{
		URL:      strings.TrimRight(adminURL, "/"),
		ID:       askID,
		TTL:      spec.TTL,
		Settings: BuildOverlayEngineAskSettings(spec),
		Client:   hc,
		Logf:     spec.Logf,
		OnResult: spec.OnResult,
	}
	if err := asker.Check(); err != nil {
		return nil, fmt.Errorf("discovery: invalid engineask config: %w", err)
	}
	return asker, nil
}

// StartOverlayEngineAsker launches `engineask.Keep` in the background when a co-located loopback
// `overlay-engine` admin URL is configured, returning a channel closed when the keep-alive loop exits.
func (s *Service) StartOverlayEngineAsker(ctx context.Context, spec OverlayEngineAskSpec, after <-chan struct{}) (<-chan struct{}, error) {
	if spec.Network == "" && s != nil && s.mem != nil && s.mem.Chain() != nil {
		spec.Network = s.mem.Chain().Network()
	}
	asker, err := NewOverlayEngineAsker(spec)
	if err != nil {
		return nil, err
	}
	return engineask.Keep(ctx, asker, after), nil
}
