package bstack

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/beefcat/recv"
	"github.com/lightwebinc/beefcat/wire"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/protocol"
)

// BeefcatStreamMagic exposes LightBSV's frozen `BEEFCAT\x02` Format 2 carrier stream header (`beefcat/wire`).
var BeefcatStreamMagic = wire.Preamble

// BeefcatSummary summarizes a streaming SPV-verified `beefcat/recv.Receive` transfer.
type BeefcatSummary struct {
	SenderPubHex string `json:"senderPubHex"`
	Pinned       bool   `json:"pinned"`
	StreamHex    string `json:"streamHex"`
	Carriers     int    `json:"carriers"`
	Bytes        int64  `json:"bytes"`
	TreeTxID     string `json:"treeTxid"`
	BlockHeight  uint32 `json:"blockHeight"`
	Sealed       bool   `json:"sealed,omitempty"`
	Opened       bool   `json:"opened,omitempty"`
	OneTime      bool   `json:"oneTime,omitempty"`
	BoundChecked bool   `json:"boundChecked,omitempty"`
}

// ReceiveBeefcatOptions configures a streaming SPV-verified `beefcat v0.8.4` Format 2 receiver
// supporting pinned sender allowlists, sealed stream openers, ephemeral ECDH forward secrecy (`OneTime`),
// and reader-bound sender-hiding postage (`Binder` / `BoundOnly`).
type ReceiveBeefcatOptions struct {
	Headers           chaintracker.ChainTracker
	TrustedPubsHex    []string
	Opener            recv.Opener
	Binder            recv.Binder
	OneTime           *ec.PrivateKey
	SealedOnly        bool
	ForwardSecretOnly bool
	BoundOnly         bool
}

// ReceiveBeefcatStream streams a `BEEFCAT\x02` carrier sequence from r directly into w via LightBSV's
// `beefcat/recv.Receive`, verifying every carrier's PushDrop signature, stream continuity, and SPV Merkle
// funding proof BEFORE writing a single byte to w (zero RAM buffering, hard fail-closed on nil tracker).
func ReceiveBeefcatStream(
	ctx context.Context,
	r io.Reader,
	w io.Writer,
	network string,
	tracker chaintracker.ChainTracker,
	trustedPubsHex []string,
) (*BeefcatSummary, error) {
	return ReceiveBeefcatStreamWithOptions(ctx, r, w, network, ReceiveBeefcatOptions{
		Headers:        tracker,
		TrustedPubsHex: trustedPubsHex,
	})
}

// ReceiveBeefcatStreamWithOptions verifies and streams a `beefcat` Format 2 carrier stream using opts.
func ReceiveBeefcatStreamWithOptions(
	ctx context.Context,
	r io.Reader,
	w io.Writer,
	network string,
	opts ReceiveBeefcatOptions,
) (*BeefcatSummary, error) {
	if r == nil || w == nil {
		return nil, errors.New("beefcat: reader and writer are required")
	}
	normNet := protocol.NormalizeNetwork(network)
	if opts.Headers == nil {
		return nil, fmt.Errorf("beefcat: SPV ChainTracker is required on network %q", normNet)
	}
	var trusted recv.Keys
	for _, rawHex := range opts.TrustedPubsHex {
		if strings.TrimSpace(rawHex) == "" {
			continue
		}
		_, pubBytes, err := core.ParseStrictCompressedPubKey(rawHex)
		if err != nil || len(pubBytes) != 33 {
			return nil, fmt.Errorf("beefcat: invalid trusted sender pubkey %q", rawHex)
		}
		var arr [33]byte
		copy(arr[:], pubBytes)
		trusted = append(trusted, arr)
	}
	var senders recv.Senders
	if len(trusted) > 0 {
		senders = trusted
	}
	sum, err := recv.Receive(ctx, r, w, recv.Options{
		Headers:           opts.Headers,
		Senders:           senders,
		Opener:            opts.Opener,
		Binder:            opts.Binder,
		OneTime:           opts.OneTime,
		SealedOnly:        opts.SealedOnly,
		ForwardSecretOnly: opts.ForwardSecretOnly,
		BoundOnly:         opts.BoundOnly,
	})
	if err != nil {
		return nil, fmt.Errorf("beefcat receive: %w", err)
	}
	return &BeefcatSummary{
		SenderPubHex: hex.EncodeToString(sum.Identity[:]),
		Pinned:       sum.Pinned,
		StreamHex:    hex.EncodeToString(sum.Stream[:]),
		Carriers:     sum.Carriers,
		Bytes:        sum.Bytes,
		TreeTxID:     sum.Tree,
		BlockHeight:  sum.Height,
		Sealed:       sum.Sealed,
		Opened:       sum.Opened,
		OneTime:      sum.OneTime,
		BoundChecked: sum.BoundChecked,
	}, nil
}
