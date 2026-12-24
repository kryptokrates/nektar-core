package hub

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	// RulebookCapabilityManifestSchema identifies signed pay-per-use Rules Capability Manifests on Hubs.
	RulebookCapabilityManifestSchema = "nektar-rulebook-capability/v1"
	maxHubOfferBodyBytes             = 64 << 10 // 64 KiB strict anti-DoS cap per offer manifest
	maxActiveOffersPerProvider       = 32
	maxOfferTTLSeconds               = 30 * 24 * 3600 // 30 days max TTL
)

// TagRulebookServiceOfferV1 domain-separates signed Pay-Per-Use Rules Service Offer manifests.
var TagRulebookServiceOfferV1 = []byte("nektar:rulebook-service-offer:v1")

var hubOfferIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// QueryCapability describes one Mangle predicate exposed by an external pay-per-use Rules oracle.
type QueryCapability struct {
	Predicate    string   `json:"predicate"`
	Arity        int      `json:"arity"`
	ArgNames     []string `json:"argNames,omitempty"`
	Kind         string   `json:"kind"` // "permission" | "prohibition" | "helper"
	Tier         int      `json:"tier"`
	PlainSummary string   `json:"plainSummary"`
}

// InputFactSpec declares one buyer-supplied ephemeral queryFact predicate deterministically extracted
// from public Rules AST clauses (positive input_*/req_*/case_* or shard-declared caller_input_pred).
type InputFactSpec struct {
	Predicate   string   `json:"predicate"`
	Arity       int      `json:"arity"`
	ArgNames    []string `json:"argNames,omitempty"`
	ArgTypes    []string `json:"argTypes,omitempty"` // "string" | "int64" | "any"
	ExampleAtom string   `json:"exampleAtom,omitempty"`
}

// ExpectedVerdictSpec declares one sample input -> expected verdict contract entry in a Capability Manifest.
type ExpectedVerdictSpec struct {
	Label                string `json:"label"`
	QueryAtom            string `json:"queryAtom"`
	ProhibitionQueryAtom string `json:"prohibitionQueryAtom,omitempty"`
	ExpectedVerdict      string `json:"expectedVerdict"` // "PROVEN" | "DENIED" | "UNPROVABLE"
	Note                 string `json:"note,omitempty"`
}

// RulebookServiceOffer is a signed Pay-Per-Use Rules Service Offer & Capability Manifest hosted on a Hub.
// Zero .zip bytes are uploaded or sold: the proprietary Rules stay private on the provider node, while
// buyers verify every paid verdict offline against RulesRoot/PolicyRoot (and ABoxRoot when aboxMode == "pinned").
type RulebookServiceOffer struct {
	Schema                  string                `json:"schema"` // "nektar-rulebook-capability/v1"
	ID                      string                `json:"id"`
	Title                   string                `json:"title"`
	Summary                 string                `json:"summary"`
	Category                string                `json:"category,omitempty"`
	Shard                   string                `json:"shard"`
	AdjudicateURL           string                `json:"adjudicateUrl"`
	TunnelMode              bool                  `json:"tunnelMode,omitempty"`
	ProviderPubHex          string                `json:"providerPubHex"`
	PublisherIdentityPubHex string                `json:"publisherIdentityPubHex,omitempty"` // optional BRC-100 root identity key when ProviderPubHex is a BRC-42 derived signing key
	ProviderHandle          string                `json:"providerHandle,omitempty"`
	PayeePubHex             string                `json:"payeePubHex"`
	BRC179Fingerprint       string                `json:"brc179Fingerprint,omitempty"` // self-declared operator profile (not hardware TEE)
	MaxPublicTier           int                   `json:"maxPublicTier"`
	VerdictPriceSats        uint64                `json:"verdictPriceSats"`
	PaymentProtocol         string                `json:"paymentProtocol"` // "BRC-105"
	RulesRoot               string                `json:"rulesRoot"`
	PolicyRoot              string                `json:"policyRoot,omitempty"`
	ABoxMode                string                `json:"aboxMode"` // "pinned" | "anchored_tip"
	ABoxRoot                string                `json:"aboxRoot,omitempty"`
	Version                 uint64                `json:"version"`
	Status                  string                `json:"status"` // "active" | "revoked"
	SupportedVerdicts       []string              `json:"supportedVerdicts"`
	QueryCapabilities       []QueryCapability     `json:"queryCapabilities"`
	RequiredInputs          []InputFactSpec       `json:"requiredInputs,omitempty"`
	ProhibitionPredicates   []string              `json:"prohibitionPredicates,omitempty"`
	ExpectedOutcomes        []ExpectedVerdictSpec `json:"expectedOutcomes,omitempty"`
	HonestyBoundary         string                `json:"honestyBoundary"`
	IssuedAt                int64                 `json:"issuedAt"`
	ExpiresAt               int64                 `json:"expiresAt"`
	ManifestHash            string                `json:"manifestHash"`
	ManifestSigHex          string                `json:"manifestSigHex"`
}

// ComputeOfferManifestHash computes the canonical 32-byte domain-separated digest and 64-hex hash
// over every signed field of o (excluding ManifestHash and ManifestSigHex).
func ComputeOfferManifestHash(o RulebookServiceOffer) (string, []byte, error) {
	cp := o
	cp.ManifestHash = ""
	cp.ManifestSigHex = ""
	raw, err := core.CanonicalJSON(cp)
	if err != nil {
		return "", nil, fmt.Errorf("hub: canonicalize offer manifest: %w", err)
	}
	digest := core.DSHA256(core.Concat(TagRulebookServiceOfferV1, raw))
	return hex.EncodeToString(digest), digest, nil
}

// VerifyOfferSignature verifies o's canonical ManifestHash and ECDSA signature against ProviderPubHex.
func VerifyOfferSignature(o RulebookServiceOffer) error {
	if strings.TrimSpace(o.ProviderPubHex) == "" {
		return errors.New("hub: offer missing providerPubHex")
	}
	pub, _, err := core.ParseStrictCompressedPubKey(strings.TrimSpace(o.ProviderPubHex))
	if err != nil {
		return fmt.Errorf("hub: invalid providerPubHex: %w", err)
	}
	wantHex, digest, err := ComputeOfferManifestHash(o)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(o.ManifestHash), wantHex) {
		return fmt.Errorf("hub: offer manifestHash mismatch (got %q, want %q)", o.ManifestHash, wantHex)
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(o.ManifestSigHex))
	if err != nil || len(sigBytes) == 0 {
		return errors.New("hub: invalid hex manifestSigHex")
	}
	sig, err := ec.ParseDERSignature(sigBytes)
	if err != nil {
		return fmt.Errorf("hub: parse offer ECDSA signature: %w", err)
	}
	if !sig.Verify(digest, pub) {
		return errors.New("hub: offer ECDSA signature verification failed")
	}
	return nil
}

// ValidateOfferEndpointURL enforces strict SSRF protection on adjudicateUrl based on network policy.
// Mainnet requires HTTPS and blocks all loopback/private/link-local/metadata IPs; memory/regtest
// (or explicit opt-in NEKTAR_ALLOW_LOCAL_OFFER_TEST=1 for local operator benchmarks) allow loopback.
func ValidateOfferEndpointURL(rawURL, network string) error {
	netNorm := strings.ToLower(strings.TrimSpace(network))
	isLocalTest := netNorm == "memory" || netNorm == "regtest" || netNorm == "local" ||
		strings.TrimSpace(os.Getenv("NEKTAR_ALLOW_LOCAL_OFFER_TEST")) == "1"
	opts := sysutil.SafeHTTPOpts{
		AllowPrivate: isLocalTest,
		RequireHTTPS: !isLocalTest && (netNorm == "" || netNorm == "main" || netNorm == "mainnet"),
	}
	u, err := sysutil.ValidateOutboundURL(strings.TrimSpace(rawURL), opts)
	if err != nil {
		return fmt.Errorf("hub: unsafe adjudicateUrl: %w", err)
	}
	if u.Host == "" {
		return errors.New("hub: adjudicateUrl missing host")
	}
	return nil
}

func (n *Node) initOffersFromDisk() {
	n.offersMu.Lock()
	defer n.offersMu.Unlock()
	if n.offers == nil {
		n.offers = make(map[string]RulebookServiceOffer)
	}
	n.initOfferFraudProofsLocked()
	if strings.TrimSpace(n.dataDir) == "" {
		return
	}
	dir := filepath.Join(n.dataDir, "offers")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rErr != nil {
			continue
		}
		var offer RulebookServiceOffer
		if jErr := json.Unmarshal(raw, &offer); jErr != nil || !hubOfferIDRe.MatchString(offer.ID) {
			continue
		}
		n.offers[offer.ID] = offer
	}
}

func (n *Node) saveOfferLocked(o RulebookServiceOffer) error {
	if n.offers == nil {
		n.offers = make(map[string]RulebookServiceOffer)
	}
	n.initOfferFraudProofsLocked()
	if strings.TrimSpace(n.dataDir) != "" {
		dir := filepath.Join(n.dataDir, "offers")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		raw, err := json.MarshalIndent(o, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, o.ID+".json"), raw, 0o600); err != nil {
			return err
		}
	}
	n.offers[o.ID] = o
	return nil
}

func (n *Node) offerCount() int {
	n.offersMu.RLock()
	defer n.offersMu.RUnlock()
	now := time.Now().Unix()
	count := 0
	for _, o := range n.offers {
		if o.Status == "active" && o.ExpiresAt > now {
			count++
		}
	}
	return count
}

func (n *Node) handleListOffers(w http.ResponseWriter, _ *http.Request) {
	now := time.Now().Unix()
	n.offersMu.RLock()
	out := make([]RulebookServiceOffer, 0, len(n.offers))
	for _, o := range n.offers {
		if o.Status != "active" || o.ExpiresAt <= now {
			continue
		}
		out = append(out, o)
	}
	n.offersMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"net":    n.net,
		"count":  len(out),
		"offers": out,
	})
}

func (n *Node) handleGetOfferManifest(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if !hubOfferIDRe.MatchString(id) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid offer id"})
		return
	}
	n.offersMu.RLock()
	offer, ok := n.offers[id]
	n.offersMu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "offer not found"})
		return
	}
	if offer.Status == "revoked" {
		writeJSON(w, http.StatusGone, map[string]any{"error": "offer revoked by provider", "status": "revoked", "id": id})
		return
	}
	if offer.ExpiresAt <= time.Now().Unix() {
		writeJSON(w, http.StatusGone, map[string]any{"error": "offer expired", "status": "expired", "id": id})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"manifest": offer,
	})
}

func (n *Node) handlePublishOffer(w http.ResponseWriter, r *http.Request) {
	isOp := n.isOperatorAuthorized(r)
	callerPub, hasBRC104 := n.BRC104Caller(r)
	if !isOp && !hasBRC104 {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "POST /v1/offers requires BRC-104 provider identity or loopback operator authorization",
		})
		return
	}

	var offer RulebookServiceOffer
	dec := json.NewDecoder(io.LimitReader(r.Body, maxHubOfferBodyBytes))
	if err := dec.Decode(&offer); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("decode offer manifest: %v", err)})
		return
	}
	offer.ID = strings.ToLower(strings.TrimSpace(offer.ID))
	offer.ProviderPubHex = strings.ToLower(strings.TrimSpace(offer.ProviderPubHex))
	offer.PublisherIdentityPubHex = strings.ToLower(strings.TrimSpace(offer.PublisherIdentityPubHex))
	offer.PayeePubHex = strings.ToLower(strings.TrimSpace(offer.PayeePubHex))
	if !hubOfferIDRe.MatchString(offer.ID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "offer.id must match ^[a-z0-9][a-z0-9_-]{0,63}$"})
		return
	}
	if offer.Schema != RulebookCapabilityManifestSchema {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "offer.schema must be " + RulebookCapabilityManifestSchema})
		return
	}
	if hasBRC104 && !isOp {
		if !strings.EqualFold(callerPub, offer.ProviderPubHex) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "BRC-104 caller pubkey must match offer.providerPubHex (impersonation rejected)",
			})
			return
		}
		if offer.PublisherIdentityPubHex != "" && !strings.EqualFold(callerPub, offer.PublisherIdentityPubHex) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "offer.publisherIdentityPubHex cannot differ from authenticated BRC-104 caller pubkey without dual signature",
			})
			return
		}
	}
	if offer.VerdictPriceSats == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "verdictPriceSats must be > 0 for pay-per-use offers"})
		return
	}
	if offer.PayeePubHex == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "payeePubHex is required"})
		return
	}
	if _, _, err := core.ParseStrictCompressedPubKey(offer.PayeePubHex); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid payeePubHex: %v", err)})
		return
	}
	if len(strings.TrimSpace(offer.RulesRoot)) != 64 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rulesRoot must be a 64-hex Merkle root"})
		return
	}
	if offer.ABoxMode != "pinned" && offer.ABoxMode != "anchored_tip" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": `aboxMode must be "pinned" or "anchored_tip"`})
		return
	}
	if offer.ABoxMode == "pinned" && len(strings.TrimSpace(offer.ABoxRoot)) != 64 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": `aboxRoot (64-hex) is required when aboxMode == "pinned"`})
		return
	}
	if offer.Status != "active" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": `new/updated offers must have status == "active" (use DELETE /v1/offers/{id} to revoke)`})
		return
	}
	now := time.Now().Unix()
	if offer.ExpiresAt <= now || offer.ExpiresAt > now+maxOfferTTLSeconds {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expiresAt is mandatory and must be in the future (<= 30 days)"})
		return
	}
	if err := ValidateOfferEndpointURL(offer.AdjudicateURL, n.net); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := VerifyOfferSignature(offer); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	n.offersMu.Lock()
	defer n.offersMu.Unlock()
	if slashReason, slashed := n.slashedProviders[offer.ProviderPubHex]; slashed {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": fmt.Sprintf("providerPubHex slashed by verified OracleFraudProof (%s)", slashReason),
		})
		return
	}
	if existing, exists := n.offers[offer.ID]; exists {
		if !strings.EqualFold(existing.ProviderPubHex, offer.ProviderPubHex) &&
			(!hasBRC104 || !offerMatchesCallerPub(existing, callerPub)) && !isOp {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "offer id is owned by a different providerPubHex"})
			return
		}
		if offer.Version <= existing.Version {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": fmt.Sprintf("offer version must strictly increase (got %d, existing %d)", offer.Version, existing.Version),
			})
			return
		}
	} else {
		activeForProv := 0
		for _, ex := range n.offers {
			if ex.Status == "active" && ex.ExpiresAt > now && strings.EqualFold(ex.ProviderPubHex, offer.ProviderPubHex) {
				activeForProv++
			}
		}
		if activeForProv >= maxActiveOffersPerProvider {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "provider active offer cap reached"})
			return
		}
	}

	if err := n.saveOfferLocked(offer); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("persist offer: %v", err)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"offer": offer,
	})
}

func (n *Node) handleRevokeOffer(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if !hubOfferIDRe.MatchString(id) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid offer id"})
		return
	}
	isOp := n.isOperatorAuthorized(r)
	callerPub, hasBRC104 := n.BRC104Caller(r)
	if !isOp && !hasBRC104 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "DELETE /v1/offers/{id} requires BRC-104 provider identity or operator auth"})
		return
	}

	n.offersMu.Lock()
	defer n.offersMu.Unlock()
	existing, ok := n.offers[id]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "offer not found"})
		return
	}
	if !isOp && !offerMatchesCallerPub(existing, callerPub) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the publishing provider or hub operator can revoke this offer"})
		return
	}
	existing.Status = "revoked"
	if err := n.saveOfferLocked(existing); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("persist revocation: %v", err)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"id":     id,
		"status": "revoked",
	})
}

func offerMatchesCallerPub(o RulebookServiceOffer, callerPub string) bool {
	c := strings.TrimSpace(callerPub)
	if c == "" {
		return false
	}
	return strings.EqualFold(c, strings.TrimSpace(o.ProviderPubHex))
}
