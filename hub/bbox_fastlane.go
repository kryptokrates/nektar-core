package hub

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lightwebinc/bbox/boxrec"

	"github.com/kryptokrates/nektar-core/bstack"

	"github.com/kryptokrates/nektar-core/protocol"
	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	maxFastlaneEnvelopeBytes  = 64 << 10 // 64 KiB max E2E-encrypted boxrec.Envelope CBOR
	maxFastlaneEnvelopesTotal = 4096
	maxFastlaneTTL            = 30 * time.Minute
	fastlaneFreePerSenderHour = 16
	fastlaneFreePoWBits       = 14 // ~16k hashes (<15ms on CPU), blocks unauthenticated flood on free Hubs
)

type fastlaneEnvelopeRecord struct {
	Office          string
	EnvCommit       [32]byte
	EnvCommitHex    string
	SenderPubHex    string
	RecipientPubHex string
	EnvCBOR         []byte
	Created         uint64
	StoredAt        time.Time
	ExpiresAt       time.Time
}

type hubBboxFastlane struct {
	mu           sync.Mutex
	itemsByID    map[string]*fastlaneEnvelopeRecord // envCommitHex -> record
	byRecipient  map[string][]string                // recipientPubHex -> []envCommitHex
	senderWindow map[string][]time.Time             // free-hub per-sender 1h sliding window
}

func newHubBboxFastlane() *hubBboxFastlane {
	return &hubBboxFastlane{
		itemsByID:    make(map[string]*fastlaneEnvelopeRecord),
		byRecipient:  make(map[string][]string),
		senderWindow: make(map[string][]time.Time),
	}
}

func (f *hubBboxFastlane) pruneLocked(now time.Time) {
	for id, rec := range f.itemsByID {
		if now.After(rec.ExpiresAt) {
			f.deleteLocked(id)
		}
	}
	cutoff := now.Add(-time.Hour)
	for sender, times := range f.senderWindow {
		kept := times[:0]
		for _, ts := range times {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(f.senderWindow, sender)
		} else {
			f.senderWindow[sender] = kept
		}
	}
}

func (f *hubBboxFastlane) deleteLocked(envCommitHex string) {
	rec, ok := f.itemsByID[envCommitHex]
	if !ok {
		return
	}
	delete(f.itemsByID, envCommitHex)
	list := f.byRecipient[rec.RecipientPubHex]
	if len(list) == 0 {
		return
	}
	kept := list[:0]
	for _, id := range list {
		if id != envCommitHex {
			kept = append(kept, id)
		}
	}
	if len(kept) == 0 {
		delete(f.byRecipient, rec.RecipientPubHex)
	} else {
		f.byRecipient[rec.RecipientPubHex] = kept
	}
}

func (f *hubBboxFastlane) allowFreeSenderLocked(senderPubHex string, now time.Time) bool {
	cutoff := now.Add(-time.Hour)
	times := f.senderWindow[senderPubHex]
	kept := times[:0]
	for _, ts := range times {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= fastlaneFreePerSenderHour {
		f.senderWindow[senderPubHex] = kept
		return false
	}
	f.senderWindow[senderPubHex] = append(kept, now)
	return true
}

func (f *hubBboxFastlane) put(rec *fastlaneEnvelopeRecord, checkFreeQuota bool, now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pruneLocked(now)
	if _, exists := f.itemsByID[rec.EnvCommitHex]; exists {
		return nil // idempotent re-submission
	}
	if checkFreeQuota && !f.allowFreeSenderLocked(rec.SenderPubHex, now) {
		return ErrRateLimited
	}
	if len(f.itemsByID) >= maxFastlaneEnvelopesTotal {
		return ErrRateLimited
	}
	f.itemsByID[rec.EnvCommitHex] = rec
	f.byRecipient[rec.RecipientPubHex] = append(f.byRecipient[rec.RecipientPubHex], rec.EnvCommitHex)
	return nil
}

func (f *hubBboxFastlane) listForRecipient(recipientPubHex, officeFilter string, now time.Time) []*fastlaneEnvelopeRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pruneLocked(now)
	ids := f.byRecipient[recipientPubHex]
	if len(ids) == 0 {
		return nil
	}
	out := make([]*fastlaneEnvelopeRecord, 0, len(ids))
	for _, id := range ids {
		rec := f.itemsByID[id]
		if rec == nil || now.After(rec.ExpiresAt) {
			continue
		}
		if officeFilter != "" && !strings.EqualFold(rec.Office, officeFilter) {
			continue
		}
		out = append(out, rec)
	}
	return out
}

func (f *hubBboxFastlane) ack(envCommitHex, callerPubHex string) (*fastlaneEnvelopeRecord, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.itemsByID[envCommitHex]
	if !ok || !strings.EqualFold(rec.RecipientPubHex, callerPubHex) {
		return nil, false
	}
	f.deleteLocked(envCommitHex)
	return rec, true
}

// handleBboxFastlaneSubmit admits an E2E-encrypted boxrec.Envelope at 0-conf for brand-new cold-start
// agents whose initial bb\x02 carrier funding tree is still awaiting its first block confirmation:
//   - Paid Hubs (`MinRelayFeeSats > 0`): require a real 0-conf SPV-verified `NektarRelayBounty`
//     (`X-Nektar-Relay-Bounty`, committed to `sha256(envCBOR)`), swept on-chain when the recipient ACKs.
//   - Free Hubs (`MinRelayFeeSats == 0`): require BRC-104 mutual auth matching `env.From`,
//     stateless Hashcash PoW, and a strict 16 msgs/hr per-sender cold-start rate limit.
func (n *Node) handleBboxFastlaneSubmit(w http.ResponseWriter, r *http.Request) {
	if n == nil || n.bboxFastlane == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "bbox fast-lane not enabled on this hub"})
		return
	}
	if n.submitLimiter != nil && !n.submitLimiter.AllowRequest(r) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": ErrRateLimited.Error()})
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxFastlaneEnvelopeBytes+128<<10))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read body: " + err.Error()})
		return
	}
	var req struct {
		Office      string `json:"office"`
		EnvCBORB64  string `json:"envCborB64"`
		PoW         string `json:"pow,omitempty"`
		RelayBounty string `json:"relayBounty,omitempty"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	envCBOR, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.EnvCBORB64))
	if err != nil || len(envCBOR) == 0 || len(envCBOR) > maxFastlaneEnvelopeBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid or oversized envCborB64"})
		return
	}
	env, err := boxrec.DecodeEnvelope(envCBOR)
	if err != nil || env == nil || len(env.From) != 33 || len(env.To) != 33 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid E2E boxrec.Envelope CBOR"})
		return
	}
	normOffice := bstack.NormalizeBboxOffice(env.Office)
	if req.Office != "" && bstack.NormalizeBboxOffice(req.Office) != normOffice {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "office mismatch with signed envelope"})
		return
	}
	topic, tErr := boxrec.Topic(normOffice)
	if tErr != nil || n.topics[topic] == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("office %q is not hosted on this hub", normOffice)})
		return
	}
	now := time.Now()
	if env.Expires > 0 && uint64(now.Unix()) > env.Expires {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "envelope already expired"})
		return
	}
	senderPubHex := strings.ToLower(hex.EncodeToString(env.From))
	recipientPubHex := strings.ToLower(hex.EncodeToString(env.To))
	envCommit := sha256.Sum256(envCBOR)
	envCommitHex := hex.EncodeToString(envCommit[:])

	callerPub, hasBRC104 := n.BRC104Caller(r)
	if n.denyList != nil {
		if reason, blocked := n.denyList.Check("pubkey", senderPubHex); blocked {
			writeJSON(w, http.StatusUnavailableForLegalReasons, map[string]string{"error": reason})
			return
		}
	}

	minFee := uint64(0)
	if n.relayMgr != nil {
		minFee = n.relayMgr.minFeeSats
	}
	checkFreeQuota := false
	if minFee > 0 {
		// Paid Hub: require a real 0-conf SPV-verified NektarRelayBounty committed to sha256(envCBOR).
		hdr := strings.TrimSpace(r.Header.Get(RelayBountyHeader))
		if hdr == "" {
			hdr = strings.TrimSpace(req.RelayBounty)
		}
		if hdr == "" {
			n.relayMgr.refused402.Add(1)
			n.writeRelay402Challenge(w)
			return
		}
		matched, _, vErr := n.verifyAndRecordHopBounty(r.Context(), envCommit, hdr, minFee)
		if vErr != nil || !matched {
			n.relayMgr.refused402.Add(1)
			n.writeRelay402Challenge(w)
			return
		}
	} else {
		// Free Hub: fail-closed BRC-104 caller match + stateless Hashcash PoW + 16/hr sender cap.
		if !hasBRC104 || !strings.EqualFold(callerPub, senderPubHex) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "BRC-104 authentication matching envelope sender required for free fast-lane"})
			return
		}
		powSol := strings.TrimSpace(r.Header.Get("X-Nektar-PoW"))
		if powSol == "" {
			powSol = strings.TrimSpace(req.PoW)
		}
		if pErr := protocol.VerifyPoWSolution(sysutil.ProcessHMACSalt(), "bbox-fastlane", fastlaneFreePoWBits, powSol, now); pErr != nil {
			chal := protocol.IssuePoWChallenge(sysutil.ProcessHMACSalt(), "bbox-fastlane", fastlaneFreePoWBits, now)
			w.Header().Set("X-Nektar-PoW-Challenge", chal)
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":        "pow_required",
				"powChallenge": chal,
			})
			return
		}
		checkFreeQuota = true
	}

	exp := now.Add(maxFastlaneTTL)
	if env.Expires > 0 {
		if envExp := time.Unix(int64(env.Expires), 0); envExp.Before(exp) {
			exp = envExp
		}
	}
	rec := &fastlaneEnvelopeRecord{
		Office:          normOffice,
		EnvCommit:       envCommit,
		EnvCommitHex:    envCommitHex,
		SenderPubHex:    senderPubHex,
		RecipientPubHex: recipientPubHex,
		EnvCBOR:         append([]byte(nil), envCBOR...),
		Created:         env.Created,
		StoredAt:        now,
		ExpiresAt:       exp,
	}
	if err := n.bboxFastlane.put(rec, checkFreeQuota, now); err != nil {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
		return
	}
	if n.sseTopics != nil {
		// Emit wakeup only (never publish raw CBOR Envelope bytes into event: carrier / "beef").
		n.sseTopics.PublishWakeup(SSEWakeupEvent{
			Key:    "bbox:" + recipientPubHex,
			Writer: senderPubHex,
			Hash:   envCommitHex,
			HubTS:  now.Unix(),
		})
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":           true,
		"fastlane":     true,
		"office":       normOffice,
		"envCommitHex": envCommitHex,
	})
}

func (n *Node) handleBboxFastlaneInbox(w http.ResponseWriter, r *http.Request) {
	if n == nil || n.bboxFastlane == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "bbox fast-lane not enabled on this hub"})
		return
	}
	callerPub, ok := n.BRC104Caller(r)
	if !ok || callerPub == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "BRC-104 authentication required to drain fast-lane inbox"})
		return
	}
	officeFilter := ""
	if raw := strings.TrimSpace(r.URL.Query().Get("office")); raw != "" {
		officeFilter = bstack.NormalizeBboxOffice(raw)
	}
	recs := n.bboxFastlane.listForRecipient(callerPub, officeFilter, time.Now())
	type inboxItem struct {
		Office       string `json:"office"`
		EnvCommitHex string `json:"envCommitHex"`
		EnvCBORB64   string `json:"envCborB64"`
		Created      uint64 `json:"created"`
	}
	items := make([]inboxItem, 0, len(recs))
	for _, rec := range recs {
		items = append(items, inboxItem{
			Office:       rec.Office,
			EnvCommitHex: rec.EnvCommitHex,
			EnvCBORB64:   base64.StdEncoding.EncodeToString(rec.EnvCBOR),
			Created:      rec.Created,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"items": items,
	})
}

func (n *Node) handleBboxFastlaneAck(w http.ResponseWriter, r *http.Request) {
	if n == nil || n.bboxFastlane == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "bbox fast-lane not enabled on this hub"})
		return
	}
	callerPub, ok := n.BRC104Caller(r)
	if !ok || callerPub == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "BRC-104 authentication required to acknowledge fast-lane delivery"})
		return
	}
	var req struct {
		EnvCommitHex      string `json:"envCommitHex"`
		DeliverySecretHex string `json:"deliverySecretHex,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	commitHex := strings.ToLower(strings.TrimSpace(req.EnvCommitHex))
	if len(commitHex) != 64 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid envCommitHex"})
		return
	}
	rec, found := n.bboxFastlane.ack(commitHex, callerPub)
	if !found {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "alreadyRetired": true})
		return
	}
	if sec, hasSec := bstack.DecodeRelaySecretHex(req.DeliverySecretHex); hasSec {
		n.sweepRelayBountiesForSecrets(r.Context(), map[[32]byte][32]byte{rec.EnvCommit: sec})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"envCommitHex": commitHex,
	})
}
