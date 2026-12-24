package protocol

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
)

// PayeeShare declares one secondary basis-point revenue recipient (1..10000 bps)
// for atomic multi-payee BRC-29 settlement in a single BSV transaction.
type PayeeShare struct {
	RecipientPubHex string `json:"recipientPubHex"`
	Bps             uint32 `json:"bps"`
	Role            string `json:"role,omitempty"` // e.g. "author" | "upstream_citation" | "hub_curator"
}

// ResolvedPayeeOutput is one concrete BRC-29 output computed by ComputePayeeOutputs.
type ResolvedPayeeOutput struct {
	RecipientPubHex string `json:"recipientPubHex"`
	Satoshis        uint64 `json:"satoshis"`
	Role            string `json:"role,omitempty"`
	Rank            uint16 `json:"rank"`
}

// RankDerivationSuffixB64 encodes a deterministic 16-byte BRC-29 derivation suffix for output rank >= 1
// derived from the primary 16-byte suffix (or zero-padded rank when primarySuffixB64 is empty).
func RankDerivationSuffixB64(primarySuffixB64 string, rank uint16) string {
	var buf [16]byte
	if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(primarySuffixB64)); err == nil && len(raw) >= 14 {
		copy(buf[:14], raw[:14])
	}
	binary.BigEndian.PutUint16(buf[14:16], rank)
	return base64.StdEncoding.EncodeToString(buf[:])
}

// ValidatePayeeSplits verifies basis-point bounds and compressed secp256k1 pubkeys on splits.
func ValidatePayeeSplits(splits []PayeeShare) error {
	if len(splits) == 0 {
		return nil
	}
	if len(splits) > 16 {
		return errors.New("payee splits exceed maximum 16 recipients")
	}
	var sumBps uint64
	for i, sp := range splits {
		if sp.Bps == 0 || sp.Bps > 10_000 {
			return fmt.Errorf("payee split[%d] invalid bps %d (must be 1..10000)", i, sp.Bps)
		}
		if _, _, err := core.ParseStrictCompressedPubKey(sp.RecipientPubHex); err != nil {
			return fmt.Errorf("payee split[%d] invalid recipientPubHex: %w", i, err)
		}
		sumBps += uint64(sp.Bps)
	}
	if sumBps > 10_000 {
		return fmt.Errorf("payee splits sum %d bps exceeds 10000 bps (100%%)", sumBps)
	}
	return nil
}

// ComputePayeeOutputs computes exact integer-satoshi payouts for a multi-payee BRC-29 transaction.
// Rank 0 is ALWAYS primaryPubHex (receiving primary share + any integer rounding remainder so
// sum(outputs) == totalSats to the single satoshi); secondary splits with >= 1 satoshi follow at Rank 1..N.
func ComputePayeeOutputs(totalSats uint64, primaryPubHex string, splits []PayeeShare) ([]ResolvedPayeeOutput, error) {
	if totalSats == 0 {
		return nil, errors.New("totalSats must be > 0")
	}
	primary := strings.ToLower(strings.TrimSpace(primaryPubHex))
	if _, _, err := core.ParseStrictCompressedPubKey(primary); err != nil {
		return nil, fmt.Errorf("invalid primary payee pubkey: %w", err)
	}
	if err := ValidatePayeeSplits(splits); err != nil {
		return nil, err
	}
	if len(splits) == 0 {
		return []ResolvedPayeeOutput{{
			RecipientPubHex: primary,
			Satoshis:        totalSats,
			Role:            "seller",
			Rank:            0,
		}}, nil
	}
	var secondary []ResolvedPayeeOutput
	var allocatedSecondary uint64
	nextRank := uint16(1)
	for _, sp := range splits {
		recip := strings.ToLower(strings.TrimSpace(sp.RecipientPubHex))
		if recip == primary {
			// Fold explicit primary split into Rank 0 so primary receives 1 consolidated output at vout 0.
			continue
		}
		shareSats := (totalSats * uint64(sp.Bps)) / 10_000
		if shareSats == 0 {
			continue
		}
		if allocatedSecondary+shareSats >= totalSats {
			// Always preserve >= 1 satoshi at Rank 0 for the Seller's primary BRC-29 verification output.
			if totalSats <= allocatedSecondary+1 {
				break
			}
			shareSats = totalSats - allocatedSecondary - 1
		}
		allocatedSecondary += shareSats
		secondary = append(secondary, ResolvedPayeeOutput{
			RecipientPubHex: recip,
			Satoshis:        shareSats,
			Role:            sp.Role,
			Rank:            nextRank,
		})
		nextRank++
	}
	primarySats := totalSats - allocatedSecondary
	out := make([]ResolvedPayeeOutput, 0, 1+len(secondary))
	out = append(out, ResolvedPayeeOutput{
		RecipientPubHex: primary,
		Satoshis:        primarySats,
		Role:            "seller",
		Rank:            0,
	})
	out = append(out, secondary...)
	return out, nil
}
