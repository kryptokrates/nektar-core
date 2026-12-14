package bstack

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bbox/boxrec"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/record"
	"github.com/lightwebinc/bstore/storerec"
)

// Frozen LightBSV registry identifiers for Nektar (aligned 1:1 with bcommon/docs/registry.md).
//
//   - Protocol:       [1, "nektar"]
//   - Key IDs:        "record", "fund"
//   - Tag prefix:     "nk" ("nk\x02" funding-tree output; 0x00, 0x61, 0x6d, 0x6f, 0x72, 0x77 never assigned)
//   - Record magics:  "nkw\x01" (want), "nko\x01" (offer), "nka\x01" (attestation), "nkr\x01" (retirement), "nkm\x01" (extension)
//   - Topics:         tm_nektar_<main|test|reg>_<a..p>, tm_nektar_<name>_<10letters>, tm_nektar_<net>_dom_<slug>, tm_nektar_<net>_ont_<alpha16>
//   - Lookup & terms: ls_nektar, <base>/ls_nektar/terms
//   - Baskets:        "nektar fund", "nektar record funding", "nektar kill tombstone"
const (
	ProtocolName   = "nektar"
	KeyRecord      = "record"
	KeyFund        = "fund"
	TopicPrefix    = "tm_nektar_"
	HostTermsRoute = "/ls_nektar/terms"

	SuffixLen       = 10
	BRC87MaxTopic   = 50
	MaxHall         = BRC87MaxTopic - len(TopicPrefix) // 40
	MaxHallName     = MaxHall - 1 - SuffixLen          // 29
	MinHall         = 1 + 1 + SuffixLen                // 12
	MaxDomainSlug   = 28
	OntologyAlpha16 = 16

	BasketFund          = "nektar fund"
	BasketRecordFunding = "nektar record funding"
	BasketKillTombstone = "nektar kill tombstone"

	DomainWant        = "nektar want v1"
	DomainOffer       = "nektar offer v1"
	DomainAttestation = "nektar attestation v1"
	DomainRetirement  = "nektar retirement v1"
)

var (
	TagPrefix  = []byte("nk")
	TagFunding = []byte{'n', 'k', 0x02}

	MagicWant        = []byte{'n', 'k', 'w', 0x01}
	MagicOffer       = []byte{'n', 'k', 'o', 0x01}
	MagicAttestation = []byte{'n', 'k', 'a', 0x01}
	MagicRetirement  = []byte{'n', 'k', 'r', 0x01}
	MagicMarket      = []byte{'n', 'k', 'm', 0x01}
	MagicBox         = []byte{'n', 'k', 'b', 0x01}

	Protocol         = sdkwallet.Protocol{SecurityLevel: sdkwallet.SecurityLevelEveryApp, Protocol: ProtocolName}
	RecordDerivation = pushdrop.Derivation{Protocol: Protocol, KeyID: KeyRecord}
	FundDerivation   = pushdrop.Derivation{Protocol: Protocol, KeyID: KeyFund}

	// PaymentProtocol is BRC-29's derivation protocol ([2, "3241645161d8"]) used by bcommon/termsroute.
	PaymentProtocol = sdkwallet.Protocol{
		SecurityLevel: sdkwallet.SecurityLevelEveryAppAndCounterparty,
		Protocol:      "3241645161d8",
	}

	ErrInvalidBRC87Topic = errors.New("bstack: topic violates BRC-87 grammar (lowercase letters and single underscores only, <= 50 chars)")
	ErrInvalidHall       = errors.New("bstack: hall identifier must be <name>_<10 lowercase letters> within BRC-87 bounds")
)

// ClaimsMarketMagic reports whether payload begins with one of Nektar's registered 4-byte record magics,
// returning the matched magic slice.
func ClaimsMarketMagic(payload []byte) ([]byte, bool) {
	for _, m := range [][]byte{MagicWant, MagicOffer, MagicAttestation, MagicRetirement, MagicMarket, MagicBox} {
		if record.Claims(payload, m) {
			return m, true
		}
	}
	return nil, false
}

// RandomSuffix10 draws 10 unbiased random lowercase ASCII letters [a-z] using crypto/rand
// per bcommon/docs/registry.md's collision-free user topic rule.
func RandomSuffix10() (string, error) {
	const maxUnbiased = 26 * 9 // 234 < 256 (9 * 26 = 234)
	var out [SuffixLen]byte
	var buf [32]byte
	filled := 0
	for filled < SuffixLen {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("bstack: crypto/rand suffix: %w", err)
		}
		for _, b := range buf {
			if int(b) < maxUnbiased {
				out[filled] = 'a' + (b % 26)
				filled++
				if filled == SuffixLen {
					break
				}
			}
		}
	}
	return string(out[:]), nil
}

// mustRandomSuffix10 returns RandomSuffix10, panicking only on OS CSPRNG failure.
func mustRandomSuffix10() string {
	s, err := RandomSuffix10()
	if err != nil {
		panic(err)
	}
	return s
}

// SanitizeBRC87Label normalizes an arbitrary label into strict BRC-87 lowercase [a-z_] characters
// (transliterating digits '0'..'9' -> 'a'..'j' so "v1"/"v2" stay distinct, collapsing delimiters to a
// single '_', trimming leading/trailing '_', and capping length at maxLen).
func SanitizeBRC87Label(raw string, fallback string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = MaxDomainSlug
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	prevUnderscore := false
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte(c)
			prevUnderscore = false
		case c >= '0' && c <= '9':
			b.WriteByte('a' + (c - '0'))
			prevUnderscore = false
		default:
			if b.Len() > 0 && !prevUnderscore {
				b.WriteByte('_')
				prevUnderscore = true
			}
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return fallback
	}
	if len(out) > maxLen {
		out = strings.Trim(out[:maxLen], "_")
	}
	if out == "" {
		return fallback
	}
	return out
}

// CheckBRC87Topic validates that topic obeys BRC-87: starts with "tm_", length 4..50,
// contains ONLY lowercase ASCII letters [a-z] and single underscores '_', with no leading,
// trailing, or doubled underscores.
func CheckBRC87Topic(topic string) error {
	if !strings.HasPrefix(topic, "tm_") || len(topic) < 4 || len(topic) > BRC87MaxTopic {
		return ErrInvalidBRC87Topic
	}
	rest := topic[3:]
	if rest[0] == '_' || rest[len(rest)-1] == '_' {
		return ErrInvalidBRC87Topic
	}
	prevUnderscore := false
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c == '_' {
			if prevUnderscore {
				return ErrInvalidBRC87Topic
			}
			prevUnderscore = true
			continue
		}
		if c < 'a' || c > 'z' {
			return ErrInvalidBRC87Topic
		}
		prevUnderscore = false
	}
	return nil
}

// CheckMarketHall validates a custom Nektar market hall identifier `<name>_<10 lowercase letters>`
// whose resulting `tm_nektar_<hall>` topic obeys BRC-87.
func CheckMarketHall(hall string) error {
	if len(hall) < MinHall || len(hall) > MaxHall {
		return ErrInvalidHall
	}
	cut := len(hall) - SuffixLen - 1
	if hall[cut] != '_' {
		return ErrInvalidHall
	}
	for i := cut + 1; i < len(hall); i++ {
		if hall[i] < 'a' || hall[i] > 'z' {
			return ErrInvalidHall
		}
	}
	name := hall[:cut]
	if len(name) == 0 || len(name) > MaxHallName {
		return ErrInvalidHall
	}
	if err := CheckBRC87Topic(TopicPrefix + hall); err != nil {
		return ErrInvalidHall
	}
	return nil
}

// HallTopic returns `tm_nektar_<hall>` when hall is a valid `<name>_<10letters>` market hall.
func HallTopic(hall string) (string, error) {
	h := strings.TrimSpace(hall)
	if err := CheckMarketHall(h); err != nil {
		return "", err
	}
	return TopicPrefix + h, nil
}

// NewMarketHall creates a new `<name>_<10-random-letters>` Nektar market hall identifier.
func NewMarketHall(prefix string) string {
	name := SanitizeBRC87Label(prefix, "hall", MaxHallName)
	return name + "_" + mustRandomSuffix10()
}

// NewBboxOffice creates a new `<name>_<10-random-letters>` bbox office identifier obeying BRC-87 & boxrec.CheckOffice.
func NewBboxOffice(prefix string) string {
	name := SanitizeBRC87Label(prefix, "nektar", boxrec.MaxOfficeName)
	return name + "_" + mustRandomSuffix10()
}

// NewBstoreBucket creates a new `<name>_<10-random-letters>` bstore bucket identifier obeying BRC-87 & storerec.CheckBucket.
func NewBstoreBucket(prefix string) string {
	name := SanitizeBRC87Label(prefix, "nektar", storerec.MaxName)
	return name + "_" + mustRandomSuffix10()
}

// NewBorgHall creates a new `<name>_<10-random-letters>` borg hall identifier obeying BRC-87 & borgrec.CheckHall.
func NewBorgHall(prefix string) string {
	name := SanitizeBRC87Label(prefix, "nektar", 25)
	return name + "_" + mustRandomSuffix10()
}

// NewBsecretCrypt creates a new `<name>_<10-random-letters>` bsecret crypt identifier obeying BRC-87.
func NewBsecretCrypt(prefix string) string {
	name := SanitizeBRC87Label(prefix, "nektar", 25)
	return name + "_" + mustRandomSuffix10()
}

// NewBlogsStream creates a new `<name>_<10-random-letters>` blogs stream identifier obeying BRC-87.
func NewBlogsStream(prefix string) string {
	name := SanitizeBRC87Label(prefix, "nektar", blogsMaxStreamName)
	return name + "_" + mustRandomSuffix10()
}

func deterministicLetters10(seed string) string {
	sum := sha256.Sum256([]byte("nektar:brc87:suffix10:" + seed))
	var out [SuffixLen]byte
	for i := 0; i < SuffixLen; i++ {
		out[i] = 'a' + (sum[i] % 26)
	}
	return string(out[:])
}

// NetTopicToken maps a network name ("main", "testnet"/"test", "regtest"/"reg"/"memory")
// to its pure lowercase-alpha BRC-87 token ("main", "test", "reg").
func NetTopicToken(net string) string {
	switch strings.ToLower(strings.TrimSpace(net)) {
	case "main", "mainnet":
		return "main"
	case "test", "testnet":
		return "test"
	default:
		return "reg"
	}
}

// NormalizeMarketNet normalizes network aliases ("test" -> "testnet", "reg" -> "regtest") for payload comparison.
func NormalizeMarketNet(net string) string {
	switch strings.ToLower(strings.TrimSpace(net)) {
	case "main", "mainnet":
		return "main"
	case "test", "testnet":
		return "testnet"
	case "memory":
		return "memory"
	default:
		return "regtest"
	}
}

// encodeHexToAlpha16 bijectively maps 16 lowercase hex nibbles ('0'..'9','a'..'f') to 16 lowercase letters ('a'..'p').
func encodeHexToAlpha16(hex16 string) (string, bool) {
	if len(hex16) != OntologyAlpha16 {
		return "", false
	}
	raw, err := hex.DecodeString(hex16)
	if err != nil || len(raw) != 8 {
		return "", false
	}
	var out [OntologyAlpha16]byte
	for i, b := range raw {
		out[i*2] = 'a' + (b >> 4)
		out[i*2+1] = 'a' + (b & 0x0f)
	}
	return string(out[:]), true
}

func isAlpha16Byte(c byte) bool {
	return c >= 'a' && c <= 'p'
}
