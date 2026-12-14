package discovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/hostset"
	bclookup "github.com/lightwebinc/bcommon/lookup"
	"github.com/lightwebinc/bdns/zonerec"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
)

// DNS resource record type constants used by Nektar sovereign zone bindings.
const (
	DNSTypeA     uint16 = 1
	DNSTypeTXT   uint16 = 16
	DNSTypeAAAA  uint16 = 28
	DNSTypeSVCB  uint16 = 64
	DNSTypeHTTPS uint16 = 65
)

// PinnedZone binds a DNS domain apex (e.g. "nektar.run") to its Bitcoin-anchored bdns origin chain
// and genesis compressed secp256k1 identity key so cold-starts and handle/site lookups never rely on ICANN DNS.
type PinnedZone struct {
	Domain      string   `json:"domain"`
	OriginID    [32]byte `json:"-"`
	OriginHex   string   `json:"origin"`
	GenesisPub  []byte   `json:"-"`
	GenesisHex  string   `json:"key"`
	RecordSetID [32]byte `json:"-"`
	RecordSet   string   `json:"recordSet,omitempty"`
}

// ParsePinnedZone validates and constructs a PinnedZone from hex identifiers.
func ParsePinnedZone(domain, originHex, genesisPubHex, recordSetHex string) (PinnedZone, error) {
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if dom == "" || strings.ContainsAny(dom, " /:@") {
		return PinnedZone{}, fmt.Errorf("bdns: invalid zone domain %q", domain)
	}
	origBytes, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(originHex)))
	if err != nil || len(origBytes) != 32 {
		return PinnedZone{}, fmt.Errorf("bdns: origin for %s must be 64 hex chars", dom)
	}
	_, pubBytes, err := core.ParseStrictCompressedPubKey(strings.TrimSpace(genesisPubHex))
	if err != nil {
		return PinnedZone{}, fmt.Errorf("bdns: invalid genesis key for %s: %w", dom, err)
	}
	if err := zonerec.CheckKey(pubBytes); err != nil {
		return PinnedZone{}, fmt.Errorf("bdns: genesis key rejected by zonerec for %s: %w", dom, err)
	}
	pz := PinnedZone{
		Domain:     dom,
		OriginID:   [32]byte(origBytes),
		OriginHex:  hex.EncodeToString(origBytes),
		GenesisPub: pubBytes,
		GenesisHex: hex.EncodeToString(pubBytes),
	}
	if rs := strings.ToLower(strings.TrimSpace(recordSetHex)); rs != "" {
		rsBytes, rErr := hex.DecodeString(rs)
		if rErr != nil || len(rsBytes) != 32 {
			return PinnedZone{}, fmt.Errorf("bdns: recordSet for %s must be 64 hex chars", dom)
		}
		pz.RecordSetID = [32]byte(rsBytes)
		pz.RecordSet = hex.EncodeToString(rsBytes)
	}
	return pz, nil
}

// DefaultPinnedZones loads pinned bdns sovereign zones from environment overrides
// (NEKTAR_ROOT_BDNS_ORIGIN + NEKTAR_ROOT_BDNS_KEY [+ NEKTAR_ROOT_BDNS_RECORD_SET], and JSON array NEKTAR_BDNS_ZONES_JSON).
func DefaultPinnedZones(network string) map[string]PinnedZone {
	out := make(map[string]PinnedZone)
	rootDomain := "nektar.run"
	if network == "testnet" {
		rootDomain = "testnet.nektar.run"
	}
	if orig := strings.TrimSpace(os.Getenv("NEKTAR_ROOT_BDNS_ORIGIN")); orig != "" {
		if key := strings.TrimSpace(os.Getenv("NEKTAR_ROOT_BDNS_KEY")); key != "" {
			if pz, err := ParsePinnedZone(rootDomain, orig, key, os.Getenv("NEKTAR_ROOT_BDNS_RECORD_SET")); err == nil {
				out[pz.Domain] = pz
			}
		}
	}
	if rawJSON := strings.TrimSpace(os.Getenv("NEKTAR_BDNS_ZONES_JSON")); rawJSON != "" {
		var items []struct {
			Domain    string `json:"domain"`
			Origin    string `json:"origin"`
			Key       string `json:"key"`
			RecordSet string `json:"record_set"`
		}
		if json.Unmarshal([]byte(rawJSON), &items) == nil {
			for _, it := range items {
				if pz, err := ParsePinnedZone(it.Domain, it.Origin, it.Key, it.RecordSet); err == nil {
					out[pz.Domain] = pz
				}
			}
		}
	}
	return out
}

// PinZone registers or updates a pinned sovereign bdns zone on the discovery service.
func (s *Service) PinZone(pz PinnedZone) error {
	if s == nil {
		return errors.New("discovery: nil service")
	}
	validated, err := ParsePinnedZone(pz.Domain, pz.OriginHex, pz.GenesisHex, pz.RecordSet)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.bdnsPins == nil {
		s.bdnsPins = make(map[string]PinnedZone)
	}
	s.bdnsPins[validated.Domain] = validated
	s.mu.Unlock()
	return nil
}

// PinnedZones returns all currently pinned sovereign bdns zones.
func (s *Service) PinnedZones() []PinnedZone {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PinnedZone, 0, len(s.bdnsPins))
	for _, z := range s.bdnsPins {
		out = append(out, z)
	}
	return out
}

// MatchPinnedZone finds the longest matching pinned bdns zone for fqdn and returns the relative zonerec.Name labels.
func (s *Service) MatchPinnedZone(fqdn string) (PinnedZone, zonerec.Name, bool) {
	if s == nil {
		return PinnedZone{}, nil, false
	}
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	if clean == "" {
		return PinnedZone{}, nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var best PinnedZone
	found := false
	for dom, pz := range s.bdnsPins {
		if clean == dom || strings.HasSuffix(clean, "."+dom) {
			if !found || len(dom) > len(best.Domain) {
				best = pz
				found = true
			}
		}
	}
	if !found {
		return PinnedZone{}, nil, false
	}
	if clean == best.Domain {
		return best, zonerec.Name{}, true
	}
	prefix := strings.TrimSuffix(clean, "."+best.Domain)
	labels := strings.Split(prefix, ".")
	rel := zonerec.Name(labels)
	if err := rel.Check(); err != nil {
		return PinnedZone{}, nil, false
	}
	return best, rel, true
}

// VerifiedZoneState holds a cryptographically verified bdns state token from seq 0 through tip.
type VerifiedZoneState struct {
	ZoneID   [32]byte
	State    *zonerec.State
	Outpoint transaction.Outpoint
	Mined    bool
	Host     string
}

// VerifyZoneChain walks a bdns chain (origin or record-set) from seq 0 via ls_bdns across candidate hosts,
// verifying genesis key pinning, outpoint spend continuity, strict low-S field signatures, SPV Merkle proofs
// (or unmined lapse windows), and guard continuity — never trusting host-reported metadata.
func (s *Service) VerifyZoneChain(ctx context.Context, hosts []string, zoneID [32]byte, expectedGenesis []byte) (*VerifiedZoneState, error) {
	if s == nil {
		return nil, errors.New("bdns: nil discovery service")
	}
	if len(hosts) == 0 {
		hosts = s.ActiveHosts()
	}
	if len(hosts) == 0 {
		return nil, errors.New("bdns: no active overlay hosts")
	}
	var tracker chaintracker.ChainTracker
	if s.mem != nil && s.mem.Chain() != nil {
		tracker = s.mem.Chain().Tracker()
	}
	hs := &hostset.Client{
		HTTP:    s.httpClient,
		Timeout: 5 * time.Second,
		MaxBody: 8 << 20,
	}
	zoneHex := hex.EncodeToString(zoneID[:])
	nowUnix := uint64(time.Now().Unix())

	var lastErr error
	for _, h := range hosts {
		st, err := verifyZoneChainFromHost(ctx, hs, h, zoneID, zoneHex, expectedGenesis, tracker, nowUnix, s.network)
		if err == nil && st != nil {
			return st, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("bdns: zone %s not held on any active host", zoneHex[:16])
}

func verifyZoneChainFromHost(
	ctx context.Context,
	hs *hostset.Client,
	hostURL string,
	zoneID [32]byte,
	zoneHex string,
	expectedGenesis []byte,
	tracker chaintracker.ChainTracker,
	nowUnix uint64,
	network string,
) (*VerifiedZoneState, error) {
	var allOutputs []bclookup.Output
	fromSeq := uint64(0)
	for page := 0; page < 16; page++ {
		q := bclookup.Question{
			Service: zonerec.LookupService,
			Query: map[string]any{
				"kind":  "log",
				"zone":  zoneHex,
				"from":  fromSeq,
				"limit": 1000,
			},
		}
		answers, err := bclookup.Query(ctx, hs, hostURL, q)
		if err != nil {
			return nil, err
		}
		var pageOuts []bclookup.Output
		for _, a := range answers {
			pageOuts = append(pageOuts, a.Answer.Outputs...)
		}
		if len(pageOuts) == 0 {
			break
		}
		allOutputs = append(allOutputs, pageOuts...)
		if len(pageOuts) < 1000 {
			break
		}
		fromSeq += uint64(len(pageOuts))
	}
	if len(allOutputs) == 0 {
		return nil, fmt.Errorf("bdns: empty log for zone %s on %s", zoneHex[:12], hostURL)
	}

	var prevState *zonerec.State
	var prevOutpoint transaction.Outpoint
	var latest *VerifiedZoneState
	isLiveNet := network == "main" || network == "testnet"

	for idx, out := range allOutputs {
		_, tx, _, err := guard.ParseBEEF(out.Beef, zonerec.DefaultMaxBEEF)
		if err != nil {
			return nil, fmt.Errorf("bdns: seq %d invalid BEEF: %w", idx, err)
		}
		st, vout, err := zonerec.ReadState(tx)
		if err != nil {
			return nil, fmt.Errorf("bdns: seq %d invalid state token: %w", idx, err)
		}
		if st.ID() != zoneID {
			return nil, fmt.Errorf("bdns: seq %d zone ID mismatch", idx)
		}
		if st.Seq() != uint64(idx) {
			return nil, fmt.Errorf("bdns: expected seq %d, got %d", idx, st.Seq())
		}
		if len(expectedGenesis) > 0 && !bytes.Equal(st.Genesis(), expectedGenesis) {
			return nil, fmt.Errorf("bdns: genesis key mismatch on zone %s", zoneHex[:12])
		}
		if _, badCrit := st.UnknownCritical(func(uint64) bool { return false }); badCrit {
			return nil, fmt.Errorf("bdns: unknown critical extension at seq %d", idx)
		}

		var spent transaction.Outpoint
		if idx == 0 {
			spent = st.Anchor()
			if !txSpendsOutpoint(tx, spent) {
				return nil, fmt.Errorf("bdns: seq 0 token does not spend declared anchor")
			}
			if _, ok := zonerec.ChainOf(st.ID(), st.Genesis(), spent.Txid, spent.Index); !ok {
				return nil, fmt.Errorf("bdns: seq 0 zone identifier does not match genesis+anchor")
			}
		} else {
			if err := st.Follows(prevState); err != nil {
				return nil, fmt.Errorf("bdns: seq %d continuity failed: %w", idx, err)
			}
			spent = prevOutpoint
			if !txSpendsOutpoint(tx, spent) {
				return nil, fmt.Errorf("bdns: seq %d token does not spend seq %d outpoint", idx, idx-1)
			}
		}
		if !zonerec.SignedBy(tx, vout, st.Chain, st.Signer(prevState), spent) {
			return nil, fmt.Errorf("bdns: seq %d field signature invalid", idx)
		}

		mined := tx.MerklePath != nil
		if mined && tracker != nil {
			ok, vErr := tx.MerklePath.Verify(ctx, tx.TxID(), tracker)
			if vErr != nil || !ok {
				return nil, fmt.Errorf("bdns: seq %d merkle proof invalid against headers", idx)
			}
		} else if mined && isLiveNet && tracker == nil {
			return nil, errors.New("bdns: header ChainTracker required on live network")
		}

		curOutpoint := transaction.Outpoint{Txid: *tx.TxID(), Index: uint32(vout)}
		if !mined && nowUnix > st.Lapse() {
			// Spec §12.3: unmined state past lapse is passed over; latest believed remains previous state.
			break
		}

		prevState = st
		prevOutpoint = curOutpoint
		latest = &VerifiedZoneState{
			ZoneID:   zoneID,
			State:    st,
			Outpoint: curOutpoint,
			Mined:    mined,
			Host:     hostURL,
		}
	}
	if latest == nil {
		return nil, fmt.Errorf("bdns: all states lapsed for zone %s", zoneHex[:12])
	}
	return latest, nil
}

func txSpendsOutpoint(tx *transaction.Transaction, want transaction.Outpoint) bool {
	if tx == nil {
		return false
	}
	for _, in := range tx.Inputs {
		if in != nil && in.SourceTXID != nil && *in.SourceTXID == want.Txid && in.SourceTxOutIndex == want.Index {
			return true
		}
	}
	return false
}

// ProveZoneName queries ls_bdns for an RFC 6962 presence/absence proof at relName (and optional rrType / scope)
// and verifies the proof directly against a chain-verified state root & leaf count.
func (s *Service) ProveZoneName(
	ctx context.Context,
	hosts []string,
	zoneID [32]byte,
	expectedGenesis []byte,
	relName zonerec.Name,
	rrType uint16,
	scope []byte,
) (*zonerec.Proof, *VerifiedZoneState, error) {
	vst, err := s.VerifyZoneChain(ctx, hosts, zoneID, expectedGenesis)
	if err != nil {
		return nil, nil, err
	}
	// If this is an Origin chain and the leaf isn't in the Origin's own leaves, we also check its Base RecordSet!
	proof, pErr := s.fetchAndVerifyStateProof(ctx, vst.Host, vst.State, relName, rrType, scope)
	if pErr == nil && len(proof.Present) > 0 {
		return proof, vst, nil
	}
	if vst.State.Origin != nil {
		baseID := vst.State.Origin.Base
		baseVST, bErr := s.VerifyZoneChain(ctx, []string{vst.Host}, baseID, nil)
		if bErr == nil && baseVST != nil && baseVST.State.Set != nil {
			if !originAcceptedByRecordSet(vst.State.Origin, baseVST.State.Set) {
				return nil, nil, errors.New("bdns: record set does not accept origin commitment")
			}
			// Scoped leaf in record set wins over unscoped leaf (spec §6).
			if rrType > 0 {
				if sp, sErr := s.fetchAndVerifyStateProof(ctx, baseVST.Host, baseVST.State, relName, rrType, vst.ZoneID[:]); sErr == nil && len(sp.Present) > 0 {
					return sp, vst, nil
				}
			}
			if up, uErr := s.fetchAndVerifyStateProof(ctx, baseVST.Host, baseVST.State, relName, rrType, nil); uErr == nil {
				return up, vst, nil
			}
		}
	}
	if pErr != nil {
		return nil, nil, pErr
	}
	return proof, vst, nil
}

func originAcceptedByRecordSet(orig *zonerec.Origin, set *zonerec.RecordSet) bool {
	if orig == nil || set == nil {
		return false
	}
	h := sha256.New()
	h.Write([]byte("bdns origin commitment v1"))
	h.Write(orig.ID[:])
	h.Write(orig.Secret[:])
	want := [32]byte(h.Sum(nil))
	for _, acc := range set.Accepts {
		if acc == want {
			return true
		}
	}
	return false
}

func (s *Service) fetchAndVerifyStateProof(
	ctx context.Context,
	hostURL string,
	st *zonerec.State,
	relName zonerec.Name,
	rrType uint16,
	scope []byte,
) (*zonerec.Proof, error) {
	labels := make([]string, len(relName))
	copy(labels, relName)
	stID := st.ID()
	query := map[string]any{
		"kind": "proof",
		"zone": hex.EncodeToString(stID[:]),
		"name": labels,
	}
	if rrType > 0 {
		query["type"] = rrType
		if len(scope) == 32 {
			query["scope"] = hex.EncodeToString(scope)
		}
	}
	reqBody, err := json.Marshal(map[string]any{
		"service": zonerec.LookupService,
		"query":   query,
	})
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, strings.TrimRight(hostURL, "/")+"/lookup", bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bdns: proof lookup HTTP %d on %s", resp.StatusCode, hostURL)
	}
	var env struct {
		Type   string `json:"type"`
		Result struct {
			Seq        uint64 `json:"seq"`
			Renderable bool   `json:"renderable"`
			ProofB64   string `json:"proof"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rawBody, &env); err != nil {
		return nil, fmt.Errorf("bdns: decode proof answer: %w", err)
	}
	if !env.Result.Renderable || env.Result.ProofB64 == "" {
		return nil, errors.New("bdns: zone state not renderable or missing proof")
	}
	if env.Result.Seq != st.Seq() {
		return nil, fmt.Errorf("bdns: proof state seq %d != verified seq %d", env.Result.Seq, st.Seq())
	}
	proofBytes, err := base64.StdEncoding.DecodeString(env.Result.ProofB64)
	if err != nil {
		return nil, fmt.Errorf("bdns: invalid proof base64: %w", err)
	}
	proof, err := zonerec.DecodeProof(proofBytes)
	if err != nil {
		return nil, fmt.Errorf("bdns: invalid proof CBOR: %w", err)
	}
	// Hold proof strictly against our independently verified state Root & Count!
	if err := proof.Verify(st.Root(), st.Count()); err != nil {
		return nil, fmt.Errorf("bdns: proof failed Merkle verification: %w", err)
	}
	return proof, nil
}

// DecodeTXTLeafStrings extracts TXT character-strings from a verified DNS TXT leaf (type 16).
func DecodeTXTLeafStrings(leaf *zonerec.Leaf) []string {
	if leaf == nil || leaf.Type != DNSTypeTXT {
		return nil
	}
	var out []string
	for _, rec := range leaf.Data {
		var sb strings.Builder
		for _, part := range rec {
			raw := part.Bytes
			for len(raw) > 0 {
				n := int(raw[0])
				raw = raw[1:]
				if n > len(raw) {
					sb.Write(raw)
					break
				}
				sb.Write(raw[:n])
				raw = raw[n:]
			}
		}
		if s := strings.TrimSpace(sb.String()); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ResolveZoneBwebSite resolves `_bweb.<fqdn> TXT "v=bweb1 site=<64-hex>"` via cryptographic bdns proof.
func (s *Service) ResolveZoneBwebSite(ctx context.Context, fqdn string) ([32]byte, bool, error) {
	pz, rel, ok := s.MatchPinnedZone(fqdn)
	if !ok {
		return [32]byte{}, false, nil
	}
	bindName := append(zonerec.Name{zonerec.LabelBinding}, rel...)
	if err := bindName.Check(); err != nil {
		return [32]byte{}, false, err
	}
	proof, _, err := s.ProveZoneName(ctx, nil, pz.OriginID, pz.GenesisPub, bindName, DNSTypeTXT, nil)
	if err != nil || proof == nil || len(proof.Present) == 0 {
		return [32]byte{}, false, err
	}
	var matched [32]byte
	have := false
	for _, pr := range proof.Present {
		for _, txt := range DecodeTXTLeafStrings(pr.Leaf) {
			if siteID, ok := parseBwebBindingTXT(txt); ok {
				if have && siteID != matched {
					return [32]byte{}, false, errors.New("bdns: conflicting _bweb site bindings at name")
				}
				matched = siteID
				have = true
			}
		}
	}
	return matched, have, nil
}

func parseBwebBindingTXT(txt string) ([32]byte, bool) {
	fields := strings.Fields(strings.TrimSpace(txt))
	if len(fields) < 2 || fields[0] != "v=bweb1" {
		return [32]byte{}, false
	}
	for _, f := range fields[1:] {
		if after, ok := strings.CutPrefix(f, "site="); ok {
			b, err := hex.DecodeString(after)
			if err == nil && len(b) == 32 && strings.ToLower(after) == after {
				return [32]byte(b), true
			}
		}
	}
	return [32]byte{}, false
}

// ResolveHandleViaBdns resolves `<handle>@<domain>` from an owner-published bdns zone
// (`_handle.<handle>.<domain> TXT "v=nkt1 pub=<66-hex> [box=<office>] [hub=<url>]"`),
// verifying the full bdns chain + RFC 6962 proof + optional ls_finger live status + knownkeys TOFU pin.
func (s *Service) ResolveHandleViaBdns(ctx context.Context, handle, domain string) (PeerInfo, bool, error) {
	pz, rel, ok := s.MatchPinnedZone(domain)
	if !ok {
		return PeerInfo{}, false, nil
	}
	hLabel := strings.ToLower(strings.TrimSpace(handle))
	handleName := append(zonerec.Name{"_handle", hLabel}, rel...)
	if err := handleName.Check(); err != nil {
		return PeerInfo{}, false, err
	}
	proof, vst, err := s.ProveZoneName(ctx, nil, pz.OriginID, pz.GenesisPub, handleName, DNSTypeTXT, nil)
	if err != nil || proof == nil || len(proof.Present) == 0 {
		return PeerInfo{}, false, err
	}
	for _, pr := range proof.Present {
		for _, txt := range DecodeTXTLeafStrings(pr.Leaf) {
			pubHex, box, hubURL, ok := parseNektarHandleTXT(txt)
			if !ok {
				continue
			}
			if box == "" {
				box = bstack.NormalizeBboxOffice("nektar")
			}
			acctStr := hLabel + "@" + strings.ToLower(strings.TrimSpace(domain))
			if pinErr := s.VerifyOrPinHandle(acctStr, pubHex, box); pinErr != nil {
				return PeerInfo{}, false, pinErr
			}
			hosts := appendUnique(s.ActiveHosts(), vst.Host)
			if hubURL != "" {
				merged := []string{hubURL}
				for _, h := range hosts {
					merged = appendUnique(merged, h)
				}
				hosts = merged
			}
			p := PeerInfo{
				Pub:        pubHex,
				Handle:     acctStr,
				PublicURL:  hubURL,
				BboxOffice: box,
				Hosts:      hosts,
				Exp:        time.Now().Add(time.Duration(pr.Leaf.TTL+60) * time.Second).UnixMilli(),
			}
			s.enrichPeerFromFingerOverlay(ctx, &p)
			s.UpsertPeer(p)
			return p, true, nil
		}
	}
	return PeerInfo{}, false, nil
}

func parseNektarHandleTXT(txt string) (pubHex, box, hubURL string, ok bool) {
	fields := strings.Fields(strings.TrimSpace(txt))
	if len(fields) < 2 || fields[0] != "v=nkt1" {
		return "", "", "", false
	}
	for _, f := range fields[1:] {
		switch {
		case strings.HasPrefix(f, "pub="):
			cand := strings.ToLower(strings.TrimPrefix(f, "pub="))
			if _, _, err := core.ParseStrictCompressedPubKey(cand); err == nil {
				pubHex = cand
			}
		case strings.HasPrefix(f, "box="):
			box = bstack.NormalizeBboxOffice(strings.TrimPrefix(f, "box="))
		case strings.HasPrefix(f, "hub="):
			hubURL = normalizeHostURL(strings.TrimPrefix(f, "hub="))
		}
	}
	return pubHex, box, hubURL, pubHex != ""
}

// BuildGuardedStateTokenScript signs a bdns state transition with an optional 2-key hardware/desktop
// guard wallet (`zonerec.GuardSign`) before signing the owner's `zonerec.TokenLock`.
func BuildGuardedStateTokenScript(
	ctx context.Context,
	ownerWallet sdkwallet.Interface,
	guardWallet sdkwallet.Interface,
	originator string,
	beforeState *zonerec.State,
	beforeLeaves []*zonerec.Leaf,
	nextState *zonerec.State,
	nextLeaves []*zonerec.Leaf,
	spent transaction.Outpoint,
) (*script.Script, *zonerec.State, error) {
	if ownerWallet == nil || nextState == nil {
		return nil, nil, errors.New("bdns: ownerWallet and nextState are required")
	}
	orig := originator
	if orig == "" {
		orig = bstack.Originator
	}
	var beforeGuard []byte
	if beforeState != nil {
		beforeGuard = beforeState.Guard()
	}
	if len(beforeGuard) > 0 && zonerec.ChangesProtected(beforeGuard, beforeLeaves, nextState.Guard(), nextLeaves) {
		if guardWallet == nil {
			return nil, nil, zonerec.ErrGuard
		}
		gSig, err := zonerec.GuardSign(ctx, guardWallet, orig, nextState, spent)
		if err != nil {
			return nil, nil, fmt.Errorf("bdns: guard sign: %w", err)
		}
		if nextState.Origin != nil {
			cp := *nextState.Origin
			cp.GuardSig = gSig
			nextState, err = zonerec.NewState(nil, &cp)
		} else {
			cp := *nextState.Set
			cp.GuardSig = gSig
			nextState, err = zonerec.NewState(&cp, nil)
		}
		if err != nil {
			return nil, nil, err
		}
		if err := zonerec.CheckGuard(beforeState, nextState, beforeLeaves, nextLeaves, spent); err != nil {
			return nil, nil, err
		}
	}
	lockScript, err := zonerec.TokenLock(ctx, ownerWallet, orig, nextState, spent)
	if err != nil {
		return nil, nil, err
	}
	return lockScript, nextState, nil
}

// ResolveHostRecordEndpoints decodes and validates a LightBSV `bdns` `bdh\x01` Host carrier payload
// (`zonerec.DecodeHost`) into direct HTTPS IPv4/IPv6 base URLs so Nektar nodes can bootstrap and
// fail over to Hub replicas even when ICANN DNS (`nektar.run`) is completely unreachable.
func ResolveHostRecordEndpoints(rawHostRecord []byte, nowUnix uint64) ([]string, *zonerec.Host, error) {
	h, err := zonerec.DecodeHost(rawHostRecord)
	if err != nil {
		return nil, nil, fmt.Errorf("bdns host record: %w", err)
	}
	if nowUnix > 0 && h.Expiry > 0 && nowUnix > h.Expiry {
		return nil, nil, errors.New("bdns host record expired")
	}
	port := h.Port
	if port == 0 {
		port = 443
	}
	endpoints := make([]string, 0, len(h.Addresses))
	for _, rawAddr := range h.Addresses {
		addr, ok := netip.AddrFromSlice(rawAddr)
		if !ok {
			continue
		}
		ap := netip.AddrPortFrom(addr, port)
		if port == 443 {
			if addr.Is6() {
				endpoints = append(endpoints, "https://["+addr.String()+"]")
			} else {
				endpoints = append(endpoints, "https://"+addr.String())
			}
		} else {
			endpoints = append(endpoints, "https://"+ap.String())
		}
	}
	if len(endpoints) == 0 {
		return nil, nil, errors.New("bdns host record contains no usable IP endpoints")
	}
	return endpoints, h, nil
}
