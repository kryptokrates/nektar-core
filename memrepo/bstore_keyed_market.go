package memrepo

import (
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"
)

// DefaultInlineBlobThresholdBytes keeps packets <= 64 KiB self-contained inline while externalizing larger blobs to `bstore`.
const DefaultInlineBlobThresholdBytes = 64 << 10

func hydrateChirpManifestBlobs(capObj *MemoryPacket, objects bstack.ObjectStore) {
	if capObj == nil || objects == nil || len(capObj.ChirpManifest) == 0 {
		return
	}
	if capObj.Blobs == nil {
		capObj.Blobs = make(map[string]BlobObject, len(capObj.ChirpManifest))
	}
	for hashKey, chirpURL := range capObj.ChirpManifest {
		b := capObj.Blobs[hashKey]
		if b.Redacted || len(b.Inline) > 0 || strings.TrimSpace(chirpURL) == "" {
			continue
		}
		if resolved, err := bstack.ResolveChirp(objects, chirpURL); err == nil && len(resolved) > 0 {
			if b.BlobHash == "" {
				b.BlobHash = hashKey
			}
			b.ChirpURL, b.Inline, b.Size = chirpURL, resolved, int64(len(resolved))
			capObj.Blobs[hashKey] = b
		}
	}
}

// ExternalizePacketToChirp moves inline `PacketOutputs.Blobs` >= `minInlineBytes` into `objects` as `chirp://` closures.
func ExternalizePacketToChirp(pkt *MemoryPacket, objects bstack.ObjectStore, minInlineBytes int) (int, error) {
	if pkt == nil || objects == nil {
		return 0, errors.New("memrepo: packet and object store required")
	}
	if minInlineBytes <= 0 {
		minInlineBytes = DefaultInlineBlobThresholdBytes
	}
	if pkt.ChirpManifest == nil {
		pkt.ChirpManifest = make(map[string]string)
	}
	moved := 0
	for k, b := range pkt.Blobs {
		if b.Redacted || len(b.Inline) < minInlineBytes {
			continue
		}
		chirpURL, _, _, err := bstack.StoreChirpWithHashes(objects, b.Inline)
		if err != nil {
			return moved, fmt.Errorf("memrepo: store chirp blob %s: %w", k, err)
		}
		b.ChirpURL, b.Size, b.Inline = chirpURL, int64(len(b.Inline)), nil
		pkt.Blobs[k], pkt.ChirpManifest[k] = b, chirpURL
		moved++
	}
	if moved > 0 {
		pkt.SelfContained = false
	}
	return moved, nil
}

// ComputeAttributionSplitOutputs delegates multi-hop §16 BRC-29 royalty share calculation over `PacketOriginEntry` slices.
func ComputeAttributionSplitOutputs(totalSats uint64, curatorPubHex string, origins []PacketOriginEntry, originRoyaltyBps uint64) ([]bstack.AttributionSplitShare, error) {
	pubs := make([]string, 0, len(origins))
	for _, o := range origins {
		pubs = append(pubs, o.OriginSignerPub)
	}
	return bstack.ComputeAttributionSplitShares(totalSats, curatorPubHex, pubs, originRoyaltyBps)
}
