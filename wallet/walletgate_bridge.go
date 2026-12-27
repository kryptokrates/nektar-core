package wallet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/lightwebinc/bcommon/walletgate"
	"github.com/lightwebinc/bstore/auth104"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/sysutil"
)

const (
	// DefaultWalletGatePolicyFile is the optional policy file inside the wallet directory
	// that activates BRC-104 + bcommon/walletgate.Gate enforcement on WireHandler().
	DefaultWalletGatePolicyFile = "walletgate-policy.json"
	// DefaultWalletGateReceiptFile is the SHA-384 hash-chained fsynced decision receipt log.
	DefaultWalletGateReceiptFile = "walletgate-receipts.jsonl"
	// HeaderWalletGateCaller is an internal context/loopback test header used only when an explicit
	// Identity extractor is not provided and BRC-104 session middleware is bypassed in unit tests.
	HeaderWalletGateCaller = "X-Nektar-WalletGate-Caller"
)

type walletGateCallerCtxKey struct{}

// WalletGateOptions configures a LightBSV `bcommon/walletgate.Gate` + `SpendGuard` front in front of `Engine`.
type WalletGateOptions struct {
	PolicyJSON  []byte
	PolicyPath  string
	LogPath     string
	Callers     walletgate.Callers
	Decider     walletgate.Decider
	Identity    func(*http.Request) (*ec.PublicKey, error)
	Notify      func(walletgate.Receipt, error)
	CallTimeout time.Duration
	// AllowHeaderIdentity permits HeaderWalletGateCaller when true (strictly false by default; used in unit tests).
	AllowHeaderIdentity bool
}

// spendGuardGateDecider composes Nektar's fail-closed SpendGuard circuit breaker (kill-switch & spend state)
// with an upstream `walletgate.Decider` (`*walletgate.Policy` or `borg/enforce`), refusing spend/sign calls
// before the wallet is asked and recording the refusal in `walletgate.Log`.
type spendGuardGateDecider struct {
	engine *Engine
	inner  walletgate.Decider
}

func (d spendGuardGateDecider) Decide(ctx context.Context, caller *ec.PublicKey, permission string) (walletgate.Decision, error) {
	if d.inner == nil {
		return walletgate.Decision{Allow: false, Reason: walletgate.ReasonNotGranted}, nil
	}
	if d.engine != nil && isWalletSpendOrActionPerm(permission) {
		if d.engine.checkSpendGuardGateLiveness() != nil {
			return walletgate.Decision{Allow: false, Reason: "spendguard halted"}, nil //nolint:nilerr // SpendGuard refusal translates into structured Decision{Allow:false}, not transport error
		}
	}
	return d.inner.Decide(ctx, caller, permission)
}

func isWalletSpendOrActionPerm(perm string) bool {
	return perm == "wallet:createAction" ||
		strings.HasPrefix(perm, "wallet:createAction:") ||
		perm == "wallet:signAction" ||
		strings.HasPrefix(perm, "wallet:signAction:")
}

func (e *Engine) checkSpendGuardGateLiveness() error {
	if e == nil {
		return errors.New("wallet closed")
	}
	if e.cfg.SpendGuardCheck != nil {
		return e.cfg.SpendGuardCheck(0, 0)
	}
	if e.cfg.SpendGuard != nil {
		return e.cfg.SpendGuard("walletgate", 0, 0, false)
	}
	return nil
}

// HasWalletGatePolicy reports whether an explicit `walletgate` policy file is configured for this Engine.
func (e *Engine) HasWalletGatePolicy() bool {
	if e == nil {
		return false
	}
	p := e.resolveWalletGatePolicyPath("")
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func (e *Engine) resolveWalletGatePolicyPath(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return filepath.Clean(s)
	}
	if env := strings.TrimSpace(os.Getenv("NEKTAR_WALLETGATE_POLICY")); env != "" {
		return filepath.Clean(env)
	}
	if e != nil && !e.cfg.InMemoryStore && strings.TrimSpace(e.cfg.Dir) != "" {
		candidate := filepath.Join(e.cfg.Dir, DefaultWalletGatePolicyFile)
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	return ""
}

func (e *Engine) resolveWalletGateLogPath(explicit string) (string, error) {
	if s := strings.TrimSpace(explicit); s != "" {
		return filepath.Clean(s), nil
	}
	if env := strings.TrimSpace(os.Getenv("NEKTAR_WALLETGATE_LOG")); env != "" {
		return filepath.Clean(env), nil
	}
	if e != nil && !e.cfg.InMemoryStore && strings.TrimSpace(e.cfg.Dir) != "" {
		return filepath.Join(e.cfg.Dir, DefaultWalletGateReceiptFile), nil
	}
	tmp, err := os.CreateTemp("", "nektar-walletgate-*.jsonl")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	_ = tmp.Close()
	return name, nil
}

// openWalletGateLogCrossPlatform ensures the empty 0600 receipt log exists on disk before calling
// `walletgate.OpenLog` so Windows never triggers `walletgate`'s directory `d.Sync()` (`ERROR_ACCESS_DENIED`).
func openWalletGateLogCrossPlatform(logPath string) (*walletgate.Log, error) {
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return nil, fmt.Errorf("walletgate: mkdir log dir: %w", err)
	}
	if _, statErr := os.Stat(logPath); errors.Is(statErr, os.ErrNotExist) {
		f, cErr := os.OpenFile(logPath, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // operator-configured receipt path
		if cErr != nil {
			return nil, fmt.Errorf("walletgate: init receipt log: %w", cErr)
		}
		if sErr := f.Sync(); sErr != nil {
			_ = f.Close()
			return nil, sErr
		}
		if clErr := f.Close(); clErr != nil {
			return nil, clErr
		}
	}
	return walletgate.OpenLog(logPath, nil)
}

func (e *Engine) resolveWalletGateAuthz(opts WalletGateOptions) (walletgate.Callers, walletgate.Decider, error) {
	callers, decider := opts.Callers, opts.Decider
	if callers != nil && decider != nil {
		return callers, decider, nil
	}
	raw := opts.PolicyJSON
	if len(raw) == 0 {
		polPath := e.resolveWalletGatePolicyPath(opts.PolicyPath)
		if polPath == "" {
			return nil, nil, errors.New("walletgate: PolicyJSON or PolicyPath is required")
		}
		var rErr error
		raw, rErr = os.ReadFile(polPath) //nolint:gosec // local walletgate policy file
		if rErr != nil {
			return nil, nil, fmt.Errorf("walletgate: read policy %s: %w", polPath, rErr)
		}
	}
	pol, pErr := walletgate.ParsePolicy(raw)
	if pErr != nil {
		return nil, nil, pErr
	}
	if callers == nil {
		callers = pol
	}
	if decider == nil {
		decider = pol
	}
	return callers, decider, nil
}

func defaultWalletGateIdentityExtractor(allowHeader bool) func(*http.Request) (*ec.PublicKey, error) {
	return func(r *http.Request) (*ec.PublicKey, error) {
		if pub, ok := r.Context().Value(walletGateCallerCtxKey{}).(*ec.PublicKey); ok && pub != nil {
			return pub, nil
		}
		if allowHeader {
			hdr := strings.TrimSpace(r.Header.Get(HeaderWalletGateCaller))
			if pub, _, pErr := core.ParseStrictCompressedPubKey(hdr); hdr != "" && pErr == nil && pub != nil {
				return pub, nil
			}
		}
		return nil, errors.New("unauthenticated BRC-104 caller")
	}
}

// OpenWalletGate constructs a policy-enforcing `bcommon/walletgate.Gate` + BRC-104 mutual-authentication
// HTTP handler with fsynced SHA-384 receipt logging and fail-closed `SpendGuard` integration.
func (e *Engine) OpenWalletGate(ctx context.Context, opts WalletGateOptions) (http.Handler, *walletgate.Log, io.Closer, error) {
	if e == nil {
		return nil, nil, nil, errors.New("wallet: nil engine")
	}
	callers, decider, err := e.resolveWalletGateAuthz(opts)
	if err != nil {
		return nil, nil, nil, err
	}
	logPath, err := e.resolveWalletGateLogPath(opts.LogPath)
	if err != nil {
		return nil, nil, nil, err
	}
	receiptLog, err := openWalletGateLogCrossPlatform(logPath)
	if err != nil {
		return nil, nil, nil, err
	}
	idExtractor := opts.Identity
	if idExtractor == nil {
		idExtractor = defaultWalletGateIdentityExtractor(opts.AllowHeaderIdentity)
	}

	gate := &walletgate.Gate{
		Wallet:      walletgate.Own(e, nil),
		Self:        e.idPub,
		Identity:    idExtractor,
		Callers:     callers,
		Decider:     spendGuardGateDecider{engine: e, inner: decider},
		Log:         receiptLog,
		CallTimeout: opts.CallTimeout,
		Notify:      opts.Notify,
	}

	authSrv, err := auth104.New(ctx, auth104.Config{
		Wallet:     e,
		Handshakes: auth104.Budget{Rate: 100, Burst: 200},
		PerAddress: auth104.Budget{Rate: 50, Burst: 100},
		Responses:  auth104.Budget{Rate: 250, Burst: 500},
		ClientAddr: func(r *http.Request) string {
			if addr, ok := sysutil.ExtractTrustedClientAddr(r, sysutil.TrustedProxiesFromEnv()); ok {
				return addr.String()
			}
			return r.RemoteAddr
		},
	})
	if err != nil {
		_ = receiptLog.Close()
		return nil, nil, nil, fmt.Errorf("walletgate: init auth104: %w", err)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == auth104.HandshakePath {
			authSrv.Handshake(w, r)
			return
		}
		// If request carries BRC-104 auth headers, verify mutual BRC-103/104 signature and sign response.
		if strings.TrimSpace(r.Header.Get("x-bsv-auth-version")) != "" {
			authSrv.Serve(w, r, walletgate.MaxActionParams, func(cCtx context.Context, req *http.Request, body []byte, who *auth104.Caller) auth104.Reply {
				var callerPub *ec.PublicKey
				if who != nil {
					callerPub = who.Key
				}
				cloneReq := req.Clone(context.WithValue(cCtx, walletGateCallerCtxKey{}, callerPub))
				cloneReq.Body = io.NopCloser(bytes.NewReader(body))
				cloneReq.ContentLength = int64(len(body))
				rec := httptest.NewRecorder()
				gate.ServeHTTP(rec, cloneReq)
				return auth104.Reply{
					Status:  rec.Code,
					Headers: rec.Header().Clone(),
					Body:    rec.Body.Bytes(),
				}
			})
			return
		}
		gate.ServeHTTP(w, r)
	})

	return handler, receiptLog, receiptLog, nil
}
