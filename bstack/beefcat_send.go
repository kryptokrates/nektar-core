package bstack

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/beefcat/wire"

	"github.com/kryptokrates/nektar-core/core"
)

// BeefcatCarrierParams exposes LightBSV's canonical beefcat carrier parameters (`[1, "beefcat carrier"]`, tag `"beefcat fund"`).
var BeefcatCarrierParams = wire.Params

// SendBeefcatOptions configures a streaming SPV-verifiable `BEEFCAT\x01` sender built on
// `github.com/lightwebinc/beefcat/wire` + `bcommon/carrier.Mint` + `CarrierPostage`.
type SendBeefcatOptions struct {
	Wallet         sdkwallet.Interface
	IdentityPubHex string
	Postage        *CarrierPostage
	ChunkBytes     int // defaults to 64 KiB; bounded to [1, wire.MaxData]
}

// SendBeefcatStream reads r incrementally, mints one signed `beefcat/wire` carrier per chunk
// spending mined funding outputs from opts.Postage, and writes a complete `BEEFCAT\x01` stream
// to w verifiable directly by `ReceiveBeefcatStream` (`beefcat/recv.Receive`).
func SendBeefcatStream(ctx context.Context, r io.Reader, w io.Writer, opts SendBeefcatOptions) (*BeefcatSummary, error) {
	if r == nil || w == nil {
		return nil, errors.New("beefcat send: reader and writer are required")
	}
	if opts.Wallet == nil || opts.Postage == nil {
		return nil, errors.New("beefcat send: wallet and carrier postage are required")
	}
	_, idBytes, err := core.ParseStrictCompressedPubKey(opts.IdentityPubHex)
	if err != nil || len(idBytes) != 33 {
		return nil, fmt.Errorf("beefcat send: invalid identity pubkey %q", opts.IdentityPubHex)
	}
	var idArr [33]byte
	copy(idArr[:], idBytes)

	chunkSize := opts.ChunkBytes
	if chunkSize <= 0 {
		chunkSize = 64 << 10
	}
	if chunkSize > wire.MaxData {
		chunkSize = wire.MaxData
	}

	var streamID [16]byte
	if _, err := rand.Read(streamID[:]); err != nil {
		return nil, fmt.Errorf("beefcat send: stream id: %w", err)
	}
	if err := wire.WritePreamble(w); err != nil {
		return nil, fmt.Errorf("beefcat send: preamble: %w", err)
	}

	buf := make([]byte, chunkSize)
	var seq uint64
	var totalBytes int64
	var lastTreeTxID string

	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		n, rErr := io.ReadFull(r, buf)
		eof := errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF)
		if rErr != nil && !eof {
			return nil, fmt.Errorf("beefcat send: read chunk %d: %w", seq, rErr)
		}

		hdr := wire.Header{
			Last:     eof,
			Stream:   streamID,
			Seq:      seq,
			Identity: idArr,
		}
		payload := make([]byte, 0, wire.HeaderLen+n)
		payload = hdr.Append(payload)
		payload = append(payload, buf[:n]...)

		fundTx, vout, sErr := opts.Postage.SpendSlot(ctx, opts.Wallet)
		if sErr != nil {
			return nil, fmt.Errorf("beefcat send: spend postage slot %d: %w", seq, sErr)
		}
		if fundTx.TxID() != nil {
			lastTreeTxID = fundTx.TxID().String()
		}
		cTx, mErr := carrier.Mint(ctx, opts.Wallet, Originator, wire.Params, payload, fundTx, vout)
		if mErr != nil {
			return nil, fmt.Errorf("beefcat send: mint carrier %d: %w", seq, mErr)
		}
		cTx.Inputs[0].SourceTransaction = fundTx
		atomicBEEF, bErr := cTx.AtomicBEEF(false)
		if bErr != nil {
			return nil, fmt.Errorf("beefcat send: encode atomic beef %d: %w", seq, bErr)
		}
		if fErr := wire.WriteFrame(w, atomicBEEF); fErr != nil {
			return nil, fmt.Errorf("beefcat send: write frame %d: %w", seq, fErr)
		}

		totalBytes += int64(n)
		seq++
		if eof {
			break
		}
	}

	return &BeefcatSummary{
		SenderPubHex: hex.EncodeToString(idArr[:]),
		StreamHex:    hex.EncodeToString(streamID[:]),
		Carriers:     int(seq),
		Bytes:        totalBytes,
		TreeTxID:     lastTreeTxID,
	}, nil
}
