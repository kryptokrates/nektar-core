package bstack

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/lightwebinc/beefcat/recv"
	"github.com/lightwebinc/beefcat/wire"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/protocol"
)

// BeefcatStreamMagic exposes LightBSV's frozen `BEEFCAT\x01` carrier stream header (`beefcat/wire`).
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
}

// ReceiveBeefcatStream streams a `BEEFCAT\x01` carrier sequence from r directly into w via LightBSV's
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
	if r == nil || w == nil {
		return nil, errors.New("beefcat: reader and writer are required")
	}
	normNet := protocol.NormalizeNetwork(network)
	if tracker == nil {
		return nil, fmt.Errorf("beefcat: SPV ChainTracker is required on network %q", normNet)
	}
	var trusted [][33]byte
	for _, rawHex := range trustedPubsHex {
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
	sum, err := recv.Receive(ctx, r, w, recv.Options{
		Headers: tracker,
		Trusted: trusted,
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
	}, nil
}
