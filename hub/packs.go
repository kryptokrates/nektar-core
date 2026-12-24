package hub

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const maxHubPackBytes = 4 << 20 // 4 MiB cap per published default/expert Rules JSON snapshot

var hubPackIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// HubRulebookPack is a signed, verifiable Rules pack hosted on a Nektar Hub.
// Note: /v1/packs serves free Rules rulebook snapshots only; Memory fragments ride over CHIRP
// (ChirpHost), E2E-encrypted SyncRing (/v1/sync/*), and SPV-verified anchor_head freshness ads
// as canonical "nektar-memory-packet" payloads.
// Clients NEVER trust the Hub blindly: every downloaded JSON snapshot is independently verified
// offline via verifycore (signature, manifest roots, and Mangle stratification).
type HubRulebookPack struct {
	ID              string            `json:"id"`
	Title           string            `json:"title"`
	Summary         string            `json:"summary"`
	Category        string            `json:"category,omitempty"`
	Shard           string            `json:"shard"`
	PublisherPubHex string            `json:"publisherPubHex,omitempty"`
	SourceSHA256    string            `json:"sourceSha256,omitempty"`
	ABoxRoot        string            `json:"aboxRoot,omitempty"`
	RulesRoot       string            `json:"rulesRoot,omitempty"`
	PolicyRoot      string            `json:"policyRoot,omitempty"`
	BstoreHash      string            `json:"bstoreHash,omitempty"`
	ZipSHA256       string            `json:"zipSha256"`
	PriceSats       uint64            `json:"priceSats,omitempty"`
	DefaultParams   map[string]string `json:"defaultParams,omitempty"`
	ExplainedRules  []string          `json:"explainedRules,omitempty"`
	SigHex          string            `json:"sigHex,omitempty"`
	PublishedAt     int64             `json:"publishedAt"`
}

func (n *Node) initPacksFromDisk() {
	n.packsMu.Lock()
	defer n.packsMu.Unlock()
	if n.packs == nil {
		n.packs = make(map[string]HubRulebookPack)
	}
	if n.packZips == nil {
		n.packZips = make(map[string][]byte)
	}
	if strings.TrimSpace(n.dataDir) == "" {
		return
	}
	dir := filepath.Join(n.dataDir, "packs")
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
		var meta HubRulebookPack
		if jErr := json.Unmarshal(raw, &meta); jErr != nil || !hubPackIDRe.MatchString(meta.ID) {
			continue
		}
		packPath := filepath.Join(dir, meta.ID+".lawbook.json")
		if pb, pErr := os.ReadFile(packPath); pErr == nil && len(pb) > 0 {
			n.packZips[meta.ID] = pb
		}
		n.packs[meta.ID] = meta
	}
}

func (n *Node) savePack(meta HubRulebookPack, zipBytes []byte) error {
	n.packsMu.Lock()
	defer n.packsMu.Unlock()
	if n.packs == nil {
		n.packs = make(map[string]HubRulebookPack)
	}
	if n.packZips == nil {
		n.packZips = make(map[string][]byte)
	}
	if strings.TrimSpace(n.dataDir) != "" {
		dir := filepath.Join(n.dataDir, "packs")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		metaBytes, err := json.MarshalIndent(meta, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, meta.ID+".json"), metaBytes, 0o600); err != nil {
			return err
		}
		if len(zipBytes) > 0 {
			if err := os.WriteFile(filepath.Join(dir, meta.ID+".lawbook.json"), zipBytes, 0o600); err != nil {
				return err
			}
		}
	}
	n.packs[meta.ID] = meta
	if len(zipBytes) > 0 {
		cp := make([]byte, len(zipBytes))
		copy(cp, zipBytes)
		n.packZips[meta.ID] = cp
	}
	return nil
}

func (n *Node) handleListPacks(w http.ResponseWriter, _ *http.Request) {
	n.packsMu.RLock()
	out := make([]HubRulebookPack, 0, len(n.packs))
	for _, p := range n.packs {
		out = append(out, p)
	}
	n.packsMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"net":   n.net,
		"count": len(out),
		"packs": out,
	})
}

func (n *Node) handleGetPack(w http.ResponseWriter, r *http.Request) {
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if !hubPackIDRe.MatchString(id) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid pack id"})
		return
	}
	n.packsMu.RLock()
	meta, ok := n.packs[id]
	zb := n.packZips[id]
	n.packsMu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pack not found"})
		return
	}
	resp := map[string]any{
		"ok":   true,
		"pack": meta,
	}
	if meta.PriceSats == 0 && len(zb) > 0 {
		resp["zipBase64"] = base64.StdEncoding.EncodeToString(zb)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (n *Node) handlePublishPack(w http.ResponseWriter, r *http.Request) {
	if !n.isOperatorAuthorized(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "POST /v1/packs requires loopback or BRC-104 operator identity"})
		return
	}
	var req struct {
		Pack      HubRulebookPack `json:"pack"`
		ZipBase64 string          `json:"zipBase64"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxHubPackBytes*2)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("decode pack request: %v", err)})
		return
	}
	req.Pack.ID = strings.ToLower(strings.TrimSpace(req.Pack.ID))
	if !hubPackIDRe.MatchString(req.Pack.ID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pack.id must match ^[a-z0-9][a-z0-9_-]{0,63}$"})
		return
	}
	if req.Pack.PriceSats > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "commercial pack pricing is disabled; pack.priceSats must be 0"})
		return
	}
	if strings.TrimSpace(req.Pack.Title) == "" {
		req.Pack.Title = req.Pack.ID
	}
	if strings.TrimSpace(req.Pack.Shard) == "" {
		req.Pack.Shard = "pack/" + req.Pack.ID
	}
	var zipBytes []byte
	if strings.TrimSpace(req.ZipBase64) != "" {
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.ZipBase64))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid zipBase64: %v", err)})
			return
		}
		if len(dec) > maxHubPackBytes {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "pack payload exceeds 4 MiB limit"})
			return
		}
		zipBytes = dec
		sum := sha256.Sum256(zipBytes)
		gotHex := hex.EncodeToString(sum[:])
		if req.Pack.ZipSHA256 != "" && !strings.EqualFold(req.Pack.ZipSHA256, gotHex) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "zipSha256 mismatch"})
			return
		}
		req.Pack.ZipSHA256 = gotHex
	} else if req.Pack.ZipSHA256 == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "zipBase64 or zipSha256 is required"})
		return
	}
	if req.Pack.PublishedAt <= 0 {
		req.Pack.PublishedAt = time.Now().Unix()
	}
	if err := n.savePack(req.Pack, zipBytes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("persist pack: %v", err)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"pack": req.Pack,
	})
}
