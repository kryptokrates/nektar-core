package wallet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lightwebinc/bcommon/contextkey"
	"github.com/lightwebinc/bcommon/jsonwallet"
	"github.com/lightwebinc/bcommon/walletfund"
	"github.com/lightwebinc/bcommon/wirewallet"
)

const brc100ConnectionFile = "brc100-connection.json"

// BRC100PeerStatus describes a connected or probed external BRC-100 wallet
// (BSV Desktop via bcommon/jsonwallet, service wallet via bcommon/wirewallet, or remote gate via bcommon/walletgate).
type BRC100PeerStatus struct {
	Configured    bool   `json:"configured"`
	Reachable     bool   `json:"reachable"`
	Authenticated bool   `json:"authenticated"`
	Transport     string `json:"transport"` // jsonwallet | wirewallet | walletgate
	URL           string `json:"url"`
	Originator    string `json:"originator"`
	IdentityPub   string `json:"identityPub,omitempty"`
	Network       string `json:"network,omitempty"`
	NetworkMatch  bool   `json:"networkMatch"`
	Version       string `json:"version,omitempty"`
	Height        uint32 `json:"height,omitempty"`
	Error         string `json:"error,omitempty"`
}

// BRC100BridgeTransfer reports a coin top-up (walletfund.Pay) or withdrawal (walletfund.Remit)
// between Nektar's pool and an external BRC-100 wallet.
type BRC100BridgeTransfer struct {
	OK                bool   `json:"ok"`
	Pending           bool   `json:"pending,omitempty"`
	Direction         string `json:"direction"` // topup | withdraw
	Transport         string `json:"transport"`
	URL               string `json:"url"`
	PeerIdentityPub   string `json:"peerIdentityPub,omitempty"`
	TxID              string `json:"txid"`
	Satoshis          uint64 `json:"satoshis"`
	FeeSats           uint64 `json:"feeSats,omitempty"`
	Outputs           int    `json:"outputs,omitempty"`
	Mined             bool   `json:"mined,omitempty"`
	Height            uint32 `json:"height,omitempty"`
	Remitted          bool   `json:"remitted,omitempty"`
	RemitError        string `json:"remitError,omitempty"`
	BEEFHex           string `json:"beefHex,omitempty"`
	OutputIndex       uint32 `json:"outputIndex,omitempty"`
	DerivationPrefix  string `json:"derivationPrefix,omitempty"`
	DerivationSuffix  string `json:"derivationSuffix,omitempty"`
	SenderIdentityKey string `json:"senderIdentityKey,omitempty"`
	Note              string `json:"note,omitempty"`
}

// SpaceContextKeyInfo reports an unlinkable BRC-43 public key derived for a Space via bcommon/contextkey.
type SpaceContextKeyInfo struct {
	Space            string `json:"space"`
	Label            string `json:"label"`
	PublicKey        string `json:"publicKey"`
	Protocol         string `json:"protocol"`
	KeyID            string `json:"keyId"`
	BorgPrincipalPub string `json:"borgPrincipalPub,omitempty"`
}

// BRC100ProtocolBinding summarizes one LightBSV / BRC-43 protocol family wired into the wallet.
type BRC100ProtocolBinding struct {
	Name          string `json:"name"`
	SecurityLevel int    `json:"securityLevel"`
	Protocol      string `json:"protocol"`
	KeyID         string `json:"keyId,omitempty"`
	Basket        string `json:"basket,omitempty"`
	Purpose       string `json:"purpose"`
}

// BRC100ConnectionsReport summarizes all LightBSV stack & external BRC-100 connections on this wallet.
type BRC100ConnectionsReport struct {
	Originator        string                  `json:"originator"`
	DefaultDesktopURL string                  `json:"defaultDesktopUrl"`
	WireEndpointPath  string                  `json:"wireEndpointPath"`
	BorgPrincipalPub  string                  `json:"borgPrincipalPub,omitempty"`
	ExternalWallet    *BRC100PeerStatus       `json:"externalWallet,omitempty"`
	DesktopDetected   *BRC100PeerStatus       `json:"desktopDetected,omitempty"`
	Broadcaster       string                  `json:"broadcaster,omitempty"`
	HasChainView      bool                    `json:"hasChainView"`
	HasHeaderTracker  bool                    `json:"hasHeaderTracker"`
	FeeRateSatPerKB   uint64                  `json:"feeRateSatPerKB"`
	Protocols         []BRC100ProtocolBinding `json:"protocols"`
}

// NormalizeBRC100WalletURL normalizes shorthand and loopback URLs into canonical bcommon/jsonwallet.Open syntax.
func NormalizeBRC100WalletURL(raw string) (normalized string, transport string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	low := strings.ToLower(s)
	switch low {
	case "desktop", "bsv-desktop", "metanet", "metanet-desktop", ":3321", "3321":
		return jsonwallet.DefaultURL, "jsonwallet"
	}
	if strings.HasPrefix(low, wirewallet.AuthScheme) {
		return s, "walletgate"
	}
	if strings.HasPrefix(low, jsonwallet.Scheme) {
		return s, "jsonwallet"
	}
	if u, err := url.Parse(s); err == nil && u.Port() == "3321" && (u.Scheme == "http" || u.Scheme == "https") {
		return jsonwallet.Scheme + strings.TrimRight(s, "/"), "jsonwallet"
	}
	return strings.TrimRight(s, "/"), "wirewallet"
}

func (e *Engine) originator() string {
	if e != nil && strings.TrimSpace(e.cfg.Originator) != "" {
		return strings.TrimSpace(e.cfg.Originator)
	}
	return "nektar.run"
}

func (e *Engine) connectionFilePath() string {
	if e == nil || e.cfg.InMemoryStore || strings.TrimSpace(e.cfg.Dir) == "" {
		return ""
	}
	return filepath.Join(e.cfg.Dir, brc100ConnectionFile)
}

// SavedBRC100WalletURL returns the persisted external BRC-100 wallet URL (or NEKTAR_BRC100_URL / NEKTAR_WALLET_URL).
func (e *Engine) SavedBRC100WalletURL() string {
	if e == nil {
		return ""
	}
	e.extWalletMu.RLock()
	memURL := e.extWalletURL
	e.extWalletMu.RUnlock()
	if memURL != "" {
		return memURL
	}
	if p := e.connectionFilePath(); p != "" {
		if raw, err := os.ReadFile(p); err == nil { //nolint:gosec // local wallet config file
			var saved struct {
				URL string `json:"url"`
			}
			if json.Unmarshal(raw, &saved) == nil && strings.TrimSpace(saved.URL) != "" {
				norm, _ := NormalizeBRC100WalletURL(saved.URL)
				return norm
			}
		}
	}
	for _, envKey := range []string{"NEKTAR_BRC100_URL", "NEKTAR_WALLET_URL"} {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			norm, _ := NormalizeBRC100WalletURL(v)
			return norm
		}
	}
	return ""
}

func (e *Engine) persistBRC100WalletURL(normURL string) error {
	e.extWalletMu.Lock()
	e.extWalletURL = normURL
	e.extWalletMu.Unlock()
	p := e.connectionFilePath()
	if p == "" {
		return nil
	}
	if normURL == "" {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(map[string]string{"url": normURL}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(raw, '\n'), 0o600)
}

// WireHandler returns an http.Handler serving Nektar's embedded BRC-100 wallet over LightBSV's wirewallet substrate,
// automatically wrapping it in `bcommon/walletgate.Gate` + `SpendGuard` whenever a `walletgate-policy.json`
// (or `NEKTAR_WALLETGATE_POLICY`) is present.
func (e *Engine) WireHandler() http.Handler {
	if e == nil {
		return http.NotFoundHandler()
	}
	if e.HasWalletGatePolicy() {
		e.gateMu.Lock()
		defer e.gateMu.Unlock()
		if e.gateHandler != nil {
			return e.gateHandler
		}
		h, _, cl, err := e.OpenWalletGate(context.Background(), WalletGateOptions{})
		if err != nil {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "wallet gate policy error: "+err.Error(), http.StatusForbidden)
			})
		}
		e.gateHandler = h
		e.gateCloser = cl
		return h
	}
	return wirewallet.Serve(e)
}

// ProbeBRC100Wallet dials a BRC-100 wallet via bcommon/jsonwallet.Open and inspects its identity, network, and tip.
func (e *Engine) ProbeBRC100Wallet(ctx context.Context, rawURL string) (*BRC100PeerStatus, error) {
	if e == nil {
		return nil, errors.New("wallet: engine unavailable")
	}
	target := strings.TrimSpace(rawURL)
	if target == "" {
		target = e.SavedBRC100WalletURL()
	}
	if target == "" {
		target = jsonwallet.DefaultURL
	}
	normURL, transport := NormalizeBRC100WalletURL(target)
	orig := e.originator()
	st := &BRC100PeerStatus{
		Configured: normURL == e.SavedBRC100WalletURL() && normURL != "",
		Transport:  transport,
		URL:        normURL,
		Originator: orig,
	}
	w, err := jsonwallet.Open(orig, normURL, 8*time.Second)
	if err != nil {
		st.Error = err.Error()
		return st, err
	}
	pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	idHex, err := walletfund.Identity(pCtx, w, orig)
	if err != nil {
		st.Error = err.Error()
		return st, err
	}
	st.Reachable = true
	st.IdentityPub = idHex
	if authRes, aErr := w.IsAuthenticated(pCtx, nil, orig); aErr == nil && authRes != nil {
		st.Authenticated = authRes.Authenticated
	} else {
		st.Authenticated = true
	}
	if netRes, nErr := w.GetNetwork(pCtx, nil, orig); nErr == nil && netRes != nil {
		st.Network = string(netRes.Network)
	}
	st.NetworkMatch = e.peerNetworkMatches(st.Network)
	if verRes, vErr := w.GetVersion(pCtx, nil, orig); vErr == nil && verRes != nil {
		st.Version = verRes.Version
	}
	if hRes, hErr := w.GetHeight(pCtx, nil, orig); hErr == nil && hRes != nil {
		st.Height = hRes.Height
	}
	return st, nil
}

func (e *Engine) peerNetworkMatches(peerNet string) bool {
	if e == nil || e.cfg.InMemoryStore {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(peerNet))
	if low == "" {
		return true
	}
	peerMain := strings.HasPrefix(low, "main")
	return peerMain == e.cfg.Mainnet
}

// ConnectBRC100Wallet verifies a BRC-100 wallet endpoint via bcommon/jsonwallet.Open and persists the link.
func (e *Engine) ConnectBRC100Wallet(ctx context.Context, rawURL string) (*BRC100PeerStatus, error) {
	if strings.TrimSpace(rawURL) == "" {
		rawURL = jsonwallet.DefaultURL
	}
	st, err := e.ProbeBRC100Wallet(ctx, rawURL)
	if err != nil {
		return st, err
	}
	if !st.NetworkMatch {
		want := "testnet"
		if e.cfg.Mainnet {
			want = "mainnet"
		}
		return st, fmt.Errorf("wallet: connected BRC-100 wallet is on %q, but Nektar is running on %q", st.Network, want)
	}
	if err := e.persistBRC100WalletURL(st.URL); err != nil {
		return st, err
	}
	st.Configured = true
	return st, nil
}

// DisconnectBRC100Wallet clears any linked external BRC-100 wallet URL.
func (e *Engine) DisconnectBRC100Wallet() error {
	if e == nil {
		return nil
	}
	return e.persistBRC100WalletURL("")
}

// TopUpFromBRC100 requests sats from a connected BRC-100 wallet via bcommon/walletfund.Pay and imports the BEEF.
func (e *Engine) TopUpFromBRC100(ctx context.Context, rawURL string, sats uint64, desc string) (*BRC100BridgeTransfer, error) {
	if e == nil {
		return nil, errors.New("wallet: engine unavailable")
	}
	if sats == 0 {
		return nil, errors.New("wallet: topup amount must be greater than 0 sats")
	}
	target := strings.TrimSpace(rawURL)
	if target == "" {
		target = e.SavedBRC100WalletURL()
	}
	if target == "" {
		target = jsonwallet.DefaultURL
	}
	normURL, transport := NormalizeBRC100WalletURL(target)
	orig := e.originator()
	extW, err := jsonwallet.Open(orig, normURL, 60*time.Second)
	if err != nil {
		return nil, err
	}
	if netRes, nErr := extW.GetNetwork(ctx, nil, orig); nErr == nil && netRes != nil && !e.peerNetworkMatches(string(netRes.Network)) {
		return nil, fmt.Errorf("wallet: external BRC-100 wallet network %q mismatches Nektar network", netRes.Network)
	}
	peerID, _ := walletfund.Identity(ctx, extW, orig)
	if strings.TrimSpace(desc) == "" {
		desc = "Fund Nektar BRC-100 pool"
	}
	pay, err := walletfund.Pay(ctx, extW, orig, e.FundScript(), sats, desc)
	if err != nil {
		var pe *walletfund.PendingError
		if errors.As(err, &pe) && pe.Txid != "" {
			if imp, tErr := e.ImportTxID(ctx, pe.Txid); tErr == nil {
				return &BRC100BridgeTransfer{
					OK: true, Direction: "topup", Transport: transport, URL: normURL,
					PeerIdentityPub: peerID, TxID: imp.TxID, Satoshis: imp.Sats,
					Outputs: imp.Outputs, Mined: imp.Mined, Height: imp.Height,
				}, nil
			}
			return &BRC100BridgeTransfer{
				OK: true, Pending: true, Direction: "topup", Transport: transport, URL: normURL,
				PeerIdentityPub: peerID, TxID: pe.Txid, Satoshis: sats, Note: pe.Error(),
			}, nil
		}
		return nil, err
	}
	if len(pay.BEEF) > 0 {
		if imp, bErr := e.ImportBEEF(ctx, pay.BEEF); bErr == nil {
			return &BRC100BridgeTransfer{
				OK: true, Direction: "topup", Transport: transport, URL: normURL,
				PeerIdentityPub: peerID, TxID: imp.TxID, Satoshis: imp.Sats,
				Outputs: imp.Outputs, Mined: imp.Mined, Height: imp.Height,
			}, nil
		}
	}
	if pay.Txid != "" {
		if imp, tErr := e.ImportTxID(ctx, pay.Txid); tErr == nil {
			return &BRC100BridgeTransfer{
				OK: true, Direction: "topup", Transport: transport, URL: normURL,
				PeerIdentityPub: peerID, TxID: imp.TxID, Satoshis: imp.Sats,
				Outputs: imp.Outputs, Mined: imp.Mined, Height: imp.Height,
			}, nil
		}
	}
	return &BRC100BridgeTransfer{
		OK: true, Pending: true, Direction: "topup", Transport: transport, URL: normURL,
		PeerIdentityPub: peerID, TxID: pay.Txid, Satoshis: sats,
		Note: "payment created by external BRC-100 wallet; run wallet sync or import by txid once mined",
	}, nil
}

// WithdrawToBRC100 sends sats via BRC-29 to a connected BRC-100 wallet and hands over the AtomicBEEF via bcommon/walletfund.Remit.
func (e *Engine) WithdrawToBRC100(ctx context.Context, rawURL string, sats uint64, desc string) (*BRC100BridgeTransfer, error) {
	if e == nil {
		return nil, errors.New("wallet: engine unavailable")
	}
	if sats == 0 {
		return nil, errors.New("wallet: withdraw amount must be greater than 0 sats")
	}
	target := strings.TrimSpace(rawURL)
	if target == "" {
		target = e.SavedBRC100WalletURL()
	}
	if target == "" {
		target = jsonwallet.DefaultURL
	}
	normURL, transport := NormalizeBRC100WalletURL(target)
	orig := e.originator()
	extW, err := jsonwallet.Open(orig, normURL, 30*time.Second)
	if err != nil {
		return nil, err
	}
	if netRes, nErr := extW.GetNetwork(ctx, nil, orig); nErr == nil && netRes != nil && !e.peerNetworkMatches(string(netRes.Network)) {
		return nil, fmt.Errorf("wallet: external BRC-100 wallet network %q mismatches Nektar network", netRes.Network)
	}
	peerID, err := walletfund.Identity(ctx, extW, orig)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(desc) == "" {
		desc = "Payment back from Nektar wallet"
	}
	sent, err := e.Send(ctx, SendArgs{
		ToIdentityKey: peerID,
		Satoshis:      sats,
		Description:   desc,
	})
	if err != nil {
		return nil, err
	}
	remitErr := walletfund.Remit(
		ctx, extW, orig, sent.BEEF, sent.OutputIndex,
		sent.DerivationPrefix, sent.DerivationSuffix, sent.SenderIdentityKey, desc,
	)
	out := &BRC100BridgeTransfer{
		OK:                true,
		Direction:         "withdraw",
		Transport:         transport,
		URL:               normURL,
		PeerIdentityPub:   peerID,
		TxID:              sent.TxID,
		Satoshis:          sent.Satoshis,
		FeeSats:           sent.FeeSats,
		Remitted:          remitErr == nil,
		BEEFHex:           sent.BEEFHex,
		OutputIndex:       sent.OutputIndex,
		DerivationPrefix:  sent.DerivationPrefix,
		DerivationSuffix:  sent.DerivationSuffix,
		SenderIdentityKey: sent.SenderIdentityKey,
	}
	if remitErr != nil {
		out.RemitError = remitErr.Error()
	}
	return out, nil
}

func sanitizeContextSegment(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			b.WriteByte(c)
		case (c == '.' || c == '_' || c == '-') && b.Len() > 0:
			b.WriteByte(c)
		case b.Len() > 0:
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "._-")
	if res == "" {
		return "personal"
	}
	if len(res) > 240 {
		res = strings.Trim(res[:240], "._-")
	}
	return res
}

// DeriveSpaceContextKey derives an unlinkable BRC-43 public key for space via bcommon/contextkey.
func (e *Engine) DeriveSpaceContextKey(ctx context.Context, space string) (*SpaceContextKeyInfo, error) {
	if e == nil {
		return nil, errors.New("wallet: engine unavailable")
	}
	cleanSpace := strings.TrimSpace(space)
	if cleanSpace == "" {
		cleanSpace = "personal"
	}
	rawParts := strings.Split(cleanSpace, "/")
	segs := []string{"nektar", "space"}
	for _, p := range rawParts {
		if strings.TrimSpace(p) == "" {
			continue
		}
		segs = append(segs, sanitizeContextSegment(p))
		if len(segs) == contextkey.MaxSegments {
			break
		}
	}
	if len(segs) == 2 {
		segs = append(segs, "personal")
	}
	label, err := contextkey.Label(segs...)
	if err != nil {
		return nil, err
	}
	ck, err := contextkey.Derive(ctx, e, e.originator(), label)
	if err != nil {
		return nil, err
	}
	pubHex := ck.Hex()
	zeroECKey(ck.Private)

	var borgPub string
	if bLbl, lErr := contextkey.BorgPrincipal("default"); lErr == nil {
		if bKey, bErr := contextkey.Derive(ctx, e, e.originator(), bLbl); bErr == nil {
			borgPub = bKey.Hex()
			zeroECKey(bKey.Private)
		}
	}
	return &SpaceContextKeyInfo{
		Space:            cleanSpace,
		Label:            label,
		PublicKey:        pubHex,
		Protocol:         fmt.Sprintf("[%d, %q]", contextkey.Protocol.SecurityLevel, contextkey.Protocol.Protocol),
		KeyID:            contextkey.KeyID,
		BorgPrincipalPub: borgPub,
	}, nil
}

// LightBSVConnections summarizes all LightBSV stack protocols, settlement legs, and BRC-100 wallet bridges.
func (e *Engine) LightBSVConnections(ctx context.Context, probeDesktop bool) *BRC100ConnectionsReport {
	rep := &BRC100ConnectionsReport{
		Originator:        e.originator(),
		DefaultDesktopURL: jsonwallet.DefaultURL,
		WireEndpointPath:  "/v1/brc100/wire",
		Protocols: []BRC100ProtocolBinding{
			{
				Name:          "Nektar Pool & Covenants",
				SecurityLevel: int(e.cfg.Profile.FundProtocol.SecurityLevel),
				Protocol:      e.cfg.Profile.FundProtocol.Protocol,
				KeyID:         e.cfg.Profile.FundKeyID,
				Basket:        e.cfg.Profile.FundBasket,
				Purpose:       "bcommon/bwallet funding pool, Rúnar Space anchors, and PushDrop carrier trees",
			},
			{
				Name:          "BRC-29 Peer Payments & bbox",
				SecurityLevel: 2,
				Protocol:      "3241645161d8",
				Basket:        BasketDefault,
				Purpose:       "Stealth BRC-29 peer remittances, walletfund.Remit, and bbox sealed payment envelopes",
			},
			{
				Name:          "Unlinkable Space & Borg Context Keys",
				SecurityLevel: int(contextkey.Protocol.SecurityLevel),
				Protocol:      contextkey.Protocol.Protocol,
				KeyID:         contextkey.KeyID,
				Purpose:       "bcommon/contextkey unlinkable per-Space keys (nektar/space/*) and borg/principal/default",
			},
		},
	}
	if e == nil {
		return rep
	}
	rep.HasChainView = e.cfg.Chain != nil || e.cfg.WoC != nil
	rep.HasHeaderTracker = e.cfg.Tracker != nil
	if e.cfg.Broadcaster != nil {
		rep.Broadcaster = e.cfg.Broadcaster.Name()
	} else if e.cfg.Broadcast != nil {
		rep.Broadcaster = "testchain"
	}
	fees := e.activeFees(ctx)
	if fees.Rate.Bytes > 0 {
		rep.FeeRateSatPerKB = (fees.Rate.Sats * 1000) / fees.Rate.Bytes
	} else {
		rep.FeeRateSatPerKB = fees.SatPerByte * 1000
	}
	if bLbl, err := contextkey.BorgPrincipal("default"); err == nil {
		if bKey, bErr := contextkey.Derive(ctx, e, e.originator(), bLbl); bErr == nil {
			rep.BorgPrincipalPub = bKey.Hex()
			zeroECKey(bKey.Private)
		}
	}
	saved := e.SavedBRC100WalletURL()
	if saved != "" {
		st, _ := e.ProbeBRC100Wallet(ctx, saved)
		if st != nil {
			st.Configured = true
			rep.ExternalWallet = st
		}
	}
	if probeDesktop && saved != jsonwallet.DefaultURL {
		pCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
		if st, err := e.ProbeBRC100Wallet(pCtx, jsonwallet.DefaultURL); err == nil && st != nil && st.Reachable {
			rep.DesktopDetected = st
		}
		cancel()
	}
	return rep
}
