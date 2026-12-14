package discovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lightwebinc/bcommon/unicast"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/fabric"
	nwallet "github.com/kryptokrates/nektar-core/wallet"
)

// TransportMode returns the active RFC-004 submission transport mode ("plane", "lan-relay", or "unicast").
// Defaults to "plane" (1BSV Paper 008 / RFC-004: single publication onto the plane, zero O(N) fan-out).
func TransportMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("NEKTAR_HUB_TRANSPORT"))) {
	case "unicast":
		return "unicast"
	case "lan-relay":
		return "lan-relay"
	default:
		return "plane"
	}
}

// BuildAndSubmitMarketAd builds a market artifact BEEF and publishes it according to RFC-004:
//   - plane (default): single submission to NEKTAR_BRIDGE_URL or the primary eligible Hub (Free at the Edge: 0 sats)
//   - lan-relay: single BRC-223 record publish to NEKTAR_FABRIC_PUBLISH_ADDR / manifest publishAddr (fallback primary Hub)
//   - unicast: explicit multi-host publication delegated to lightwebinc/bcommon/unicast.Set
func (s *Service) BuildAndSubmitMarketAd(
	ctx context.Context,
	signer *nwallet.MarketSigner,
	p bstack.MarketPayload,
	hosts []string,
	topics []string,
) (int, error) {
	if len(hosts) == 0 && strings.TrimSpace(os.Getenv("NEKTAR_BRIDGE_URL")) == "" && strings.TrimSpace(os.Getenv("NEKTAR_FABRIC_PUBLISH_ADDR")) == "" {
		return 0, nil
	}
	if len(topics) == 0 {
		return 0, errors.New("discovery: at least 1 topic required for BRC-22/BRC-149 submission")
	}
	if len(topics) > fabric.MaxSubmissionTopics {
		return 0, fmt.Errorf("discovery: too many topics (%d > %d)", len(topics), fabric.MaxSubmissionTopics)
	}
	if s.laneRouter != nil && len(hosts) > 1 {
		hosts = s.laneRouter.FilterHostsForTopics(ctx, s.httpClient, hosts, topics)
	}
	eligibleHosts := normalizeHosts(hosts)
	beef, fundingOutpoint, err := s.buildMarketAdCarrier(ctx, signer, p)
	if err != nil {
		return 0, err
	}
	if bstack.ExceedsSingleDatagramBudget(len(beef)) {
		s.singleDatagramOverBudget.Add(1)
	}
	submitted, subErr := s.SubmitTopicBEEF(ctx, "submit:"+string(p.Kind), eligibleHosts, beef, topics)
	if submitted == 0 && subErr != nil && isConsumedFundingOutpointErr(subErr) && fundingOutpoint != "" {
		// Self-heal after an ungraceful SIGKILL if the last <=100ms cursor update had not flushed yet.
		if tree := s.CarrierTree(signer); tree != nil && tree.AdvancePastOutpoint(fundingOutpoint) {
			if retryBEEF, _, rErr := s.buildMarketAdCarrier(ctx, signer, p); rErr == nil {
				return s.SubmitTopicBEEF(ctx, "submit:"+string(p.Kind), eligibleHosts, retryBEEF, topics)
			}
		}
	}
	return submitted, subErr
}

func isConsumedFundingOutpointErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "funding outpoint") &&
		(strings.Contains(low, "already consumed") || strings.Contains(low, "already claimed"))
}

// PlaneDoorTopicLimit returns the maximum number of routed topics per 1BSV object-plane
// submission (Paper 006 §4.1 & Paper 008 §5.1):
//   - 1 by default (open public 1BSV door routes ONLY topics[0])
//   - 3 when NEKTAR_BRIDGE_AUTH_DOOR=1|true (authenticated door routes up to 3 topics)
//   - explicit override via NEKTAR_PLANE_DOOR_TOPICS (clamped to 1..15)
func PlaneDoorTopicLimit() int {
	if raw := strings.TrimSpace(os.Getenv("NEKTAR_PLANE_DOOR_TOPICS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 {
			if n > fabric.MaxSubmissionTopics {
				return fabric.MaxSubmissionTopics
			}
			return n
		}
	}
	authDoor := strings.ToLower(strings.TrimSpace(os.Getenv("NEKTAR_BRIDGE_AUTH_DOOR")))
	if authDoor == "1" || authDoor == "true" {
		return 3
	}
	return 1
}

// orderAndFilterPlaneTopics deduplicates and trims topics in caller order, preserving index 0
// as the primary routed topic for 1-topic edge doors while keeping all static tm_nektar_<net>_<a..p> lanes intact.
func orderAndFilterPlaneTopics(topics []string) []string {
	seen := make(map[string]bool, len(topics))
	out := make([]string, 0, len(topics))
	for _, t := range topics {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

// chunkTopics splits topics into sequential batches of at most limit entries so every routed topic
// sits inside the 1BSV edge door's routed window (1 on open doors, 3 on authenticated doors).
func chunkTopics(topics []string, limit int) [][]string {
	if limit <= 0 || len(topics) <= limit {
		return [][]string{topics}
	}
	chunks := make([][]string, 0, (len(topics)+limit-1)/limit)
	for i := 0; i < len(topics); i += limit {
		end := i + limit
		if end > len(topics) {
			end = len(topics)
		}
		chunks = append(chunks, topics[i:end])
	}
	return chunks
}

// SubmitTopicBEEF publishes a pre-built AtomicBEEF carrier to topics according to RFC-004:
//   - plane (default): single submission per door-routed chunk to NEKTAR_BRIDGE_URL or the primary eligible Hub (Free at the Edge: 0 sats)
//   - lan-relay: single BRC-223 record publish per door-routed chunk to NEKTAR_FABRIC_PUBLISH_ADDR / manifest publishAddr (fallback primary Hub)
//   - unicast: explicit multi-host publication delegated to lightwebinc/bcommon/unicast.Set
func (s *Service) SubmitTopicBEEF(ctx context.Context, what string, hosts []string, beef []byte, topics []string) (int, error) {
	if len(topics) == 0 {
		return 0, errors.New("discovery: at least 1 topic required for BRC-22/BRC-149 submission")
	}
	if len(topics) > fabric.MaxSubmissionTopics {
		return 0, fmt.Errorf("discovery: too many topics (%d > %d)", len(topics), fabric.MaxSubmissionTopics)
	}
	topics = orderAndFilterPlaneTopics(topics)
	if len(topics) == 0 {
		return 0, errors.New("discovery: at least 1 non-empty topic required for BRC-22/BRC-149 submission")
	}
	eligibleHosts := normalizeHosts(hosts)
	if s.laneRouter != nil && len(eligibleHosts) > 1 {
		eligibleHosts = s.laneRouter.FilterHostsForTopics(ctx, s.httpClient, eligibleHosts, topics)
	}

	doorLimit := PlaneDoorTopicLimit()
	if len(extraSubmitHeadersFrom(ctx)) > 0 {
		if len(eligibleHosts) == 0 {
			return 0, nil
		}
		return s.submitSinglePrimary(ctx, eligibleHosts, beef, topics)
	}
	switch TransportMode() {
	case "unicast":
		if len(eligibleHosts) == 0 {
			return 0, nil
		}
		return s.submitViaUnicastSet(ctx, what, eligibleHosts, beef, topics)
	case "lan-relay":
		if pubAddr := s.resolveLanRelayPublishAddr(ctx, eligibleHosts); pubAddr != "" {
			allOK := true
			for _, chunk := range chunkTopics(topics, doorLimit) {
				if pErr := fabric.PublishRecordToAddr(ctx, pubAddr, chunk, beef); pErr != nil {
					allOK = false
					break
				}
			}
			if allOK {
				return 1, nil
			}
		}
		if len(eligibleHosts) == 0 {
			return 0, errors.New("discovery: no lan-relay publish target available")
		}
		return s.submitSinglePrimary(ctx, eligibleHosts, beef, topics)
	default: // "plane" — 1BSV Paper 008: publish ONCE per door-routed chunk; the plane replicates to all subscribers.
		if bridgeURL := normalizeHostURL(os.Getenv("NEKTAR_BRIDGE_URL")); bridgeURL != "" {
			allOK := true
			for _, chunk := range chunkTopics(topics, doorLimit) {
				if sErr := s.SubmitBEEF(ctx, bridgeURL, beef, chunk); sErr != nil {
					allOK = false
					break
				}
			}
			if allOK {
				return 1, nil
			}
		}
		if len(eligibleHosts) == 0 {
			return 0, nil
		}
		return s.submitSinglePrimary(ctx, eligibleHosts, beef, topics)
	}
}

func (s *Service) resolveLanRelayPublishAddr(ctx context.Context, hosts []string) string {
	if envAddr := strings.TrimSpace(os.Getenv("NEKTAR_FABRIC_PUBLISH_ADDR")); envAddr != "" {
		return envAddr
	}
	if s.laneRouter != nil && len(hosts) > 0 {
		_, pubAddrs := s.laneRouter.DiscoverFabricEndpoints(ctx, s.httpClient, hosts)
		if len(pubAddrs) > 0 {
			return pubAddrs[0]
		}
	}
	return ""
}

// OrderHostsRendezvous returns a deterministic copy of hosts sorted by descending Highest Random
// Weight (SHA-256(key || "|" || host)), giving minimal ~1/N churn on replica membership changes
// and consistent primary+failover ordering across publishers and readers (DEV-12).
func OrderHostsRendezvous(hosts []string, key string) []string {
	if len(hosts) <= 1 {
		return append([]string(nil), hosts...)
	}
	type weighted struct {
		host   string
		weight [32]byte
	}
	ws := make([]weighted, len(hosts))
	for i, h := range hosts {
		ws[i] = weighted{
			host:   h,
			weight: sha256.Sum256([]byte(key + "|" + h)),
		}
	}
	sort.Slice(ws, func(i, j int) bool {
		if c := bytes.Compare(ws[i].weight[:], ws[j].weight[:]); c != 0 {
			return c > 0
		}
		return ws[i].host < ws[j].host
	})
	out := make([]string, len(ws))
	for i, w := range ws {
		out[i] = w.host
	}
	return out
}

func isTransientHubSubmitError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, perm := range []string{"HTTP 400:", "HTTP 401:", "HTTP 402:", "HTTP 403:", "HTTP 404:", "HTTP 409:", "HTTP 422:"} {
		if strings.Contains(msg, perm) {
			return false
		}
	}
	return true
}

type extraSubmitHeadersKey struct{}

// WithExtraSubmitHeaders attaches custom HTTP headers (such as X-Nektar-Relay-Bounty) to POST /submit calls.
func WithExtraSubmitHeaders(ctx context.Context, hdrs map[string]string) context.Context {
	if len(hdrs) == 0 {
		return ctx
	}
	cp := make(map[string]string, len(hdrs))
	for k, v := range hdrs {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			cp[k] = v
		}
	}
	if len(cp) == 0 {
		return ctx
	}
	return context.WithValue(ctx, extraSubmitHeadersKey{}, cp)
}

func extraSubmitHeadersFrom(ctx context.Context) map[string]string {
	if ctx == nil {
		return nil
	}
	m, _ := ctx.Value(extraSubmitHeadersKey{}).(map[string]string)
	return m
}

// submitSinglePrimary emits at most ONE successful submission (trying secondary hosts immediately as failover
// if the primary fails, and retrying transient 429/5xx/transport blips with short backoff while failing fast on 4xx refusals).
// Primary selection uses Rendezvous Hashing (HRW) so equal-replica hubs share shard-lane load with minimal ~1/N churn.
func (s *Service) submitSinglePrimary(ctx context.Context, eligibleHosts []string, beef []byte, topics []string) (int, error) {
	if len(eligibleHosts) == 0 {
		return 0, nil
	}
	ordered := eligibleHosts
	if len(eligibleHosts) > 1 && len(topics) > 0 {
		ordered = OrderHostsRendezvous(eligibleHosts, topics[0])
	}
	backoffs := []time.Duration{0, 350 * time.Millisecond, 800 * time.Millisecond}
	var lastErr error
	for pass, wait := range backoffs {
		if pass > 0 {
			select {
			case <-ctx.Done():
				return 0, lastErr
			case <-time.After(wait):
			}
		}
		anyTransient := false
		for _, hu := range ordered {
			err := s.SubmitBEEF(ctx, hu, beef, topics)
			if err == nil {
				return 1, nil
			}
			lastErr = err
			if isTransientHubSubmitError(err) {
				anyTransient = true
			}
		}
		if !anyTransient || ctx.Err() != nil {
			break
		}
	}
	return 0, lastErr
}

// submitViaUnicastSet delegates explicit multi-host submission in unicast mode to
// Lightweb's github.com/lightwebinc/bcommon/unicast.Set (RFC-004 Phase 2, DEV-13).
func (s *Service) submitViaUnicastSet(ctx context.Context, what string, eligibleHosts []string, beef []byte, topics []string) (int, error) {
	set := &unicast.Set{
		Hosts: eligibleHosts,
		Need:  1,
		HTTP:  s.httpClient,
	}
	maxTaken := 0
	var lastErr error
	for _, topic := range topics {
		out := set.Send(ctx, what, topic, beef, 1, nil)
		taken := 0
		for _, r := range out.Results {
			if r.Took() {
				taken++
			} else if r.Err != nil {
				lastErr = r.Err
			}
		}
		if taken > maxTaken {
			maxTaken = taken
		}
		if taken == 0 {
			if lastErr == nil {
				lastErr = fmt.Errorf("discovery: unicast set submitted topic %q to 0/%d host(s)", topic, len(eligibleHosts))
			}
			return 0, lastErr
		}
	}
	return maxTaken, nil
}

func (s *Service) buildMarketAdCarrier(
	ctx context.Context,
	signer *nwallet.MarketSigner,
	p bstack.MarketPayload,
) ([]byte, string, error) {
	if s.mem == nil || s.mem.Chain() == nil {
		return nil, "", errors.New("discovery: chain port required to mint funded PushDrop carrier")
	}
	tree := s.CarrierTree(signer)
	beef, outpoint, _, err := tree.MintCarrier(ctx, p)
	return beef, outpoint, err
}

// SubmitBEEF posts an AtomicBEEF to an overlay host's bare-origin POST /submit endpoint for topics (Free at the Edge: 0 sats).
func (s *Service) SubmitBEEF(ctx context.Context, hubURL string, beef []byte, topics []string) error {
	if len(topics) == 0 {
		return errors.New("hub submit: X-Topics must contain 1..15 topics")
	}
	if len(topics) > fabric.MaxSubmissionTopics {
		return fmt.Errorf("hub submit: X-Topics exceeds max %d", fabric.MaxSubmissionTopics)
	}
	target := strings.TrimRight(hubURL, "/") + "/submit"
	tHdr, _ := json.Marshal(topics)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(beef))
	if err != nil {
		return err
	}
	req.Header.Set("X-Topics", string(tHdr))
	req.Header.Set("Content-Type", "application/octet-stream")
	for k, v := range extraSubmitHeadersFrom(ctx) {
		req.Header.Set(k, v)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("hub submit HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}
