#!/usr/bin/env python3
"""Independent pure-Python (stdlib-only) cross-language verifier for Nektar golden vectors.
Shares zero code with Go — verifies ComputeLeafWithEH, Block #977626 TagBatchMetaV2/StateQ,
and GGM depth-64 binary interval cover partition integrity.
"""
import hashlib
import json
import os
import struct
import sys

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def dsha256(b: bytes) -> bytes:
    return sha256(sha256(b))

def field(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b

def pad32(hx: str) -> bytes:
    b = bytes.fromhex(hx) if hx else b""
    return b if len(b) == 32 else bytes(32)

def verify_compute_leaf(v: dict) -> None:
    tag = bytes.fromhex(v["tagLeafHex"])
    preimage = b"".join([
        tag,
        pad32(v["hdp"]),
        pad32(v["eh"]),
        pad32(v["mpeRoot"]),
        pad32(v["contentSha256"]),
        pad32(v["commitHash"]),
        pad32(v["transitionHash"]),
        field(v["recordClass"].encode("utf-8")),
        struct.pack("<I", max(int(v["level"]), 0)),
        bytes([1 if v["public"] else 0]),
        bytes([1 if v["tainted"] else 0]),
        bytes([1 if v["distilled"] else 0]),
        pad32(v["deltaPatchHash"]),
    ])
    got = sha256(preimage).hex()
    assert got == v["expectedLeaf"].lower(), f"ComputeLeaf mismatch: got={got} want={v['expectedLeaf']}"
    print(f"OK computeLeaf: {got}")

def verify_block_977626(v: dict) -> None:
    m = json.loads(v["batchMetaJson"])
    tag_v2 = b"nektar:batch-meta:v2"
    meta_hash = dsha256(b"".join([
        tag_v2,
        pad32(m.get("treeHash", "")),
        pad32(m.get("policyHash", "")),
        pad32(m.get("ontologyHash", "")),
        pad32(m.get("zkRoot", "")),
        bytes.fromhex(m["headStepStateQ"]),
    ]))
    root_b = bytes.fromhex(v["rootHex"])
    q0 = dsha256(b"".join([bytes(32), root_b, meta_hash, root_b])).hex()
    assert q0 == v["expectedQ0"].lower(), f"Block #977626 Q_0 mismatch: got={q0} want={v['expectedQ0']}"
    print(f"OK block977626 (TagBatchMetaV2): {q0}")

def verify_ggm_cover_partition(v: dict) -> None:
    lo_req, hi_req = int(v["minEpoch"]), int(v["maxEpoch"])
    intervals = []
    for node in v["nodes"]:
        depth = int(node["depth"])
        prefix = int(node["prefix"])
        shift = 64 - depth
        lo = prefix << shift
        hi = lo + ((1 << shift) - 1)
        assert lo >= lo_req and hi <= hi_req, f"GGM node widens interval: [{lo},{hi}] outside [{lo_req},{hi_req}]"
        assert len(bytes.fromhex(node["seedHex"])) == 32, "GGM seed must be 32 bytes"
        intervals.append((lo, hi))
    intervals.sort()
    cur = lo_req
    for lo, hi in intervals:
        assert lo == cur, f"GGM cover gap/overlap: expected {cur}, got {lo}"
        cur = hi + 1
    assert cur == hi_req + 1, f"GGM cover incomplete: ended at {cur-1}, want {hi_req}"
    assert lo_req <= int(v["sampleEpoch"]) <= hi_req
    assert len(bytes.fromhex(v["sampleKeyHex"])) == 32
    print(f"OK ggmCover exact dyadic partition [{lo_req}..{hi_req}] ({len(intervals)} nodes)")

def main() -> int:
    path = os.path.join(os.path.dirname(__file__), "..", "testdata", "golden_vectors", "vectors.json")
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    verify_compute_leaf(data["computeLeaf"])
    verify_block_977626(data["block977626"])
    verify_ggm_cover_partition(data["ggmCover"])
    print("ALL GOLDEN VECTORS VERIFIED INDEPENDENTLY IN PYTHON.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
