package sysutil

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// HomeLeaseFile matches LightBSV `bcommon/homelock.LeaseFile` ("lease") wire-for-wire,
	// preventing double-spend UTXO and SQLite WAL corruption when ~/.nektar lives on Dropbox,
	// iCloud Drive, OneDrive, or NFS shared across multiple hosts.
	HomeLeaseFile    = "lease"
	homeLeaseVersion = 1
	maxHomeLeaseSize = 4096
	homeLeaseHashLen = 16
)

// ErrHomeLeased is returned when <dataDir>/lease belongs to another machine or is unreadable
// and TakeLease was not explicitly requested.
var ErrHomeLeased = errors.New("nektar: data directory is leased to another host")

// HomeLease is wire-identical to `github.com/lightwebinc/bcommon/homelock.Lease`.
type HomeLease struct {
	Version int       `json:"v"`
	Host    string    `json:"host"`
	Machine string    `json:"machine,omitempty"`
	HostID  string    `json:"hostid,omitempty"`
	Boot    string    `json:"boot,omitempty"`
	Since   time.Time `json:"since"`
}

// HomeLeaseIdent describes a host's local lease identity (used by OS detection and tests).
type HomeLeaseIdent struct {
	Host    string
	Machine string
	Boot    string
	HostID  string
}

// HomeLeaseOptions configures host-lease verification alongside `instance.lock`.
type HomeLeaseOptions struct {
	TakeLease bool
	HostID    string
	Override  string
	Identify  func() (HomeLeaseIdent, error)
}

// HomeLeaseError describes a cross-host lease refusal and matches `errors.Is(err, ErrHomeLeased)`.
type HomeLeaseError struct {
	Home       string
	Holder     *HomeLease
	Unreadable string
	Override   string
	Self       string
}

func (e *HomeLeaseError) Error() string {
	how := e.Override
	if how == "" {
		how = "--take-lease (or NEKTAR_TAKE_LEASE=1)"
	}
	if e.Holder == nil {
		return fmt.Sprintf("nektar: the host lease of %s cannot be read (%s), so a synced-folder process on another machine cannot be ruled out; if no other host uses this directory, run once with %s to write a fresh lease",
			e.Home, e.Unreadable, how)
	}
	since := e.Holder.Since.UTC().Format(time.RFC3339)
	if e.Holder.Host == e.Self {
		return fmt.Sprintf("nektar: %s is leased to another machine named %q with a different machine identity (since %s); two hosts sharing a synced folder will corrupt SQLite WAL and double-spend wallet UTXOs. If nothing else uses %s, run once with %s",
			e.Home, e.Self, since, e.Home, how)
	}
	return fmt.Sprintf("nektar: %s is leased to host %q (since %s); two hosts sharing a synced folder (Dropbox/OneDrive/iCloud/NFS) will corrupt SQLite WAL and double-spend wallet UTXOs. If nothing on %q uses %s anymore, run once with %s to move the lease to this host",
		e.Home, e.Holder.Host, since, e.Holder.Host, e.Home, how)
}

func (e *HomeLeaseError) Is(target error) bool { return target == ErrHomeLeased }

// HomeLeaseDigest computes the exact `bcommon/homelock` v1 16-byte keyed HMAC-SHA256 hex digest.
func HomeLeaseDigest(label, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	m := hmac.New(sha256.New, []byte(raw))
	_, _ = m.Write([]byte("bcommon homelock v1 " + label))
	return hex.EncodeToString(m.Sum(nil)[:homeLeaseHashLen])
}

func sanitizePlainHostName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "localhost"
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 255; i++ {
		ch := s[i]
		if ch > ' ' && ch <= '~' && ch != '"' && ch != '\\' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "localhost"
	}
	return b.String()
}

func isPlainLeaseHostName(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' || s[i] == '"' || s[i] == '\\' {
			return false
		}
	}
	return true
}

func isLeaseHashField(s string) bool {
	if s == "" {
		return true
	}
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == homeLeaseHashLen && s == strings.ToLower(s)
}

// DefaultIdentifyHomeLeaseHost identifies the local host using cross-platform machine identifiers.
func DefaultIdentifyHomeLeaseHost() (HomeLeaseIdent, error) {
	host, err := os.Hostname()
	if err != nil {
		host = os.Getenv("COMPUTERNAME")
	}
	return HomeLeaseIdent{
		Host:    sanitizePlainHostName(host),
		Machine: HomeLeaseDigest("machine", readPlatformMachineID()),
		Boot:    HomeLeaseDigest("boot", readPlatformBootID()),
	}, nil
}

func readPlatformMachineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if raw, err := os.ReadFile(p); err == nil { //nolint:gosec // standard OS machine-id paths
			v := strings.TrimSpace(string(raw))
			if v != "" && v != "uninitialized" {
				return v
			}
		}
	}
	comp := strings.TrimSpace(os.Getenv("COMPUTERNAME"))
	dom := strings.TrimSpace(os.Getenv("USERDOMAIN"))
	procArch := strings.TrimSpace(os.Getenv("PROCESSOR_IDENTIFIER"))
	if comp != "" {
		return comp + "|" + dom + "|" + procArch
	}
	return ""
}

func readPlatformBootID() string {
	if raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		return strings.TrimSpace(string(raw))
	}
	return ""
}

// ReadHomeLease inspects <home>/lease without acquiring any lock.
func ReadHomeLease(home string) (*HomeLease, error) {
	f, err := os.Open(filepath.Join(home, HomeLeaseFile)) //nolint:gosec // home directory lease file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxHomeLeaseSize+1))
	if err != nil {
		return nil, err
	}
	l, why := parseHomeLeaseBytes(b)
	if why != "" {
		return nil, &HomeLeaseError{Home: home, Unreadable: why}
	}
	return l, nil
}

func parseHomeLeaseBytes(b []byte) (*HomeLease, string) {
	if len(b) > maxHomeLeaseSize {
		return nil, "it is too large"
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, "it is empty"
	}
	var l HomeLease
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&l); err != nil || dec.More() {
		return nil, "it is not a valid lease"
	}
	switch {
	case l.Version != homeLeaseVersion:
		return nil, fmt.Sprintf("unsupported lease version %d", l.Version)
	case !isPlainLeaseHostName(l.Host):
		return nil, "missing valid host name"
	case !isLeaseHashField(l.Machine) || !isLeaseHashField(l.Boot) || !isLeaseHashField(l.HostID):
		return nil, "malformed identity digest"
	}
	return &l, ""
}

func isSameLeaseHost(self HomeLeaseIdent, cur *HomeLease) bool {
	if self.HostID != "" || cur.HostID != "" {
		return self.HostID != "" && self.HostID == cur.HostID
	}
	if strings.EqualFold(self.Host, "localhost") || strings.EqualFold(self.Host, "localhost.localdomain") {
		if self.Machine == "" {
			return false
		}
	}
	if self.Machine != "" && cur.Machine != "" {
		return self.Machine == cur.Machine && (self.Host == cur.Host || (self.Boot != "" && self.Boot == cur.Boot))
	}
	if self.Machine != "" || cur.Machine != "" {
		return false
	}
	return self.Host == cur.Host
}

// VerifyAndRefreshHomeLease enforces `bcommon/homelock` host-lease ownership on `home`,
// writing or refreshing `<home>/lease` atomically when owned by this host (or when `opt.TakeLease` is true).
func VerifyAndRefreshHomeLease(home string, opt HomeLeaseOptions) error {
	idFn := opt.Identify
	if idFn == nil {
		idFn = DefaultIdentifyHomeLeaseHost
	}
	self, err := idFn()
	if err != nil {
		return err
	}
	if opt.HostID != "" {
		self.HostID = HomeLeaseDigest("hostid", opt.HostID)
	}
	cur, rErr := ReadHomeLease(home)
	now := time.Now().UTC().Truncate(time.Second)
	since := now

	switch {
	case errors.Is(rErr, fs.ErrNotExist):
	case rErr != nil:
		if !opt.TakeLease {
			var le *HomeLeaseError
			if errors.As(rErr, &le) {
				le.Override = opt.Override
				le.Self = self.Host
				return le
			}
			return &HomeLeaseError{Home: home, Unreadable: rErr.Error(), Override: opt.Override, Self: self.Host}
		}
	default:
		if !isSameLeaseHost(self, cur) {
			if !opt.TakeLease {
				return &HomeLeaseError{Home: home, Holder: cur, Override: opt.Override, Self: self.Host}
			}
		} else if cur.Boot == self.Boot && !cur.Since.IsZero() {
			since = cur.Since
		}
	}

	next := HomeLease{
		Version: homeLeaseVersion,
		Host:    self.Host,
		Machine: self.Machine,
		HostID:  self.HostID,
		Boot:    self.Boot,
		Since:   since,
	}
	if cur != nil && rErr == nil && *cur == next {
		return nil
	}
	return writeHomeLeaseAtomic(home, next)
}

func writeHomeLeaseAtomic(home string, l HomeLease) error {
	raw, err := json.Marshal(l)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dst := filepath.Join(home, HomeLeaseFile)
	tmp, err := os.CreateTemp(home, ".lease-*")
	if err != nil {
		return fmt.Errorf("nektar: create temp lease: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpName, 0o600) //nolint:gosec // explicit owner-only lease permissions
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("nektar: write %s: %w", dst, err)
	}
	cleanup = false
	return nil
}
