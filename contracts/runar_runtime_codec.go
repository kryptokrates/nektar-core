package contracts

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

// EncodePushData wraps raw bytes in a BSV MINIMALDATA-compliant Bitcoin Script push opcode.
func EncodePushData(data []byte) []byte {
	n := len(data)
	if n == 0 {
		return []byte{0x00} // OP_0
	}
	if n == 1 {
		b := data[0]
		if b >= 0x01 && b <= 0x10 {
			return []byte{0x50 + b} // OP_1..OP_16
		}
		if b == 0x81 {
			return []byte{0x4f} // OP_1NEGATE
		}
		return []byte{0x01, b}
	}
	if n <= 75 {
		out := make([]byte, 1+n)
		out[0] = byte(n)
		copy(out[1:], data)
		return out
	}
	if n <= 0xff {
		out := make([]byte, 2+n)
		out[0] = 0x4c // OP_PUSHDATA1
		out[1] = byte(n)
		copy(out[2:], data)
		return out
	}
	if n <= 0xffff {
		out := make([]byte, 3+n)
		out[0] = 0x4d // OP_PUSHDATA2
		binary.LittleEndian.PutUint16(out[1:3], uint16(n))
		copy(out[3:], data)
		return out
	}
	out := make([]byte, 5+n)
	out[0] = 0x4e // OP_PUSHDATA4
	binary.LittleEndian.PutUint32(out[1:5], uint32(n))
	copy(out[5:], data)
	return out
}

// EncodeScriptInt encodes a signed integer using Bitcoin Script minimal push encoding
// (OP_0, OP_1..OP_16, OP_1NEGATE, or minimal little-endian sign-magnitude push).
func EncodeScriptInt(n int64) []byte {
	if n == 0 {
		return []byte{0x00}
	}
	if n >= 1 && n <= 16 {
		return []byte{byte(0x50 + n)}
	}
	if n == -1 {
		return []byte{0x4f}
	}
	neg := n < 0
	var u uint64
	if neg {
		u = uint64(-(n + 1)) + 1 // overflow-safe for math.MinInt64
	} else {
		u = uint64(n)
	}
	var buf []byte
	for u > 0 {
		buf = append(buf, byte(u&0xff))
		u >>= 8
	}
	if buf[len(buf)-1]&0x80 != 0 {
		if neg {
			buf = append(buf, 0x80)
		} else {
			buf = append(buf, 0x00)
		}
	} else if neg {
		buf[len(buf)-1] |= 0x80
	}
	return EncodePushData(buf)
}

func encodeNum2BinChecked(n int64, width int) ([]byte, error) {
	if width <= 0 {
		return nil, fmt.Errorf("contracts: num2bin width %d must be > 0", width)
	}
	neg := n < 0
	var u uint64
	if neg {
		u = uint64(-(n + 1)) + 1 // overflow-safe for math.MinInt64 (= 1<<63)
	} else {
		u = uint64(n)
	}
	// Sign-magnitude uses the MSB of buf[width-1] for the sign bit, leaving (width*8 - 1) magnitude bits.
	if width <= 8 {
		maxMag := (uint64(1) << (uint(width)*8 - 1)) - 1
		if u > maxMag {
			return nil, fmt.Errorf("contracts: integer %d overflows %d-byte sign-magnitude num2bin", n, width)
		}
	}
	buf := make([]byte, width)
	for i := 0; i < width && u > 0; i++ {
		buf[i] = byte(u & 0xff)
		u >>= 8
	}
	if neg {
		buf[width-1] |= 0x80
	}
	return buf, nil
}

// EncodeNum2Bin encodes n as a fixed-width little-endian sign-magnitude byte slice (matching OP_NUM2BIN).
// Handles math.MinInt64 safely without signed negation overflow and clamps out-of-width values
// rather than silently wrapping to negative zero.
func EncodeNum2Bin(n int64, width int) []byte {
	if width <= 0 {
		return nil
	}
	if buf, err := encodeNum2BinChecked(n, width); err == nil {
		return buf
	}
	// Saturate to the maximum representable signed magnitude for this width instead of truncating into -0.
	buf := make([]byte, width)
	for i := 0; i < width-1; i++ {
		buf[i] = 0xff
	}
	if n < 0 {
		buf[width-1] = 0xff // sign bit (0x80) | max 7-bit magnitude (0x7f)
	} else {
		buf[width-1] = 0x7f
	}
	return buf
}

// EncodeArg encodes a Rúnar constructor or method argument into a minimal Bitcoin Script push.
// Supported types: int, int32, int64, uint32, uint64, *big.Int, bool, []byte, string (hex).
func EncodeArg(v any) ([]byte, error) {
	switch x := v.(type) {
	case int:
		return EncodeScriptInt(int64(x)), nil
	case int32:
		return EncodeScriptInt(int64(x)), nil
	case int64:
		return EncodeScriptInt(x), nil
	case uint32:
		return EncodeScriptInt(int64(x)), nil
	case uint64:
		if x > 1<<63-1 {
			return EncodeBigIntScriptNum(new(big.Int).SetUint64(x)), nil
		}
		return EncodeScriptInt(int64(x)), nil
	case *big.Int:
		return EncodeBigIntScriptNum(x), nil
	case bool:
		if x {
			return []byte{0x51}, nil
		}
		return []byte{0x00}, nil
	case []byte:
		return EncodePushData(x), nil
	case string:
		if x == "" {
			return []byte{0x00}, nil
		}
		raw, err := hex.DecodeString(strings.TrimPrefix(x, "0x"))
		if err != nil {
			return nil, fmt.Errorf("contracts: EncodeArg hex string: %w", err)
		}
		return EncodePushData(raw), nil
	default:
		return nil, fmt.Errorf("contracts: unsupported Rúnar arg type %T", v)
	}
}

// EncodeBigIntScriptNum encodes an arbitrary-precision *big.Int as a minimal Script number push.
func EncodeBigIntScriptNum(v *big.Int) []byte {
	if v == nil || v.Sign() == 0 {
		return []byte{0x00}
	}
	if v.IsInt64() {
		return EncodeScriptInt(v.Int64())
	}
	neg := v.Sign() < 0
	abs := new(big.Int).Abs(v)
	be := abs.Bytes()
	// Reverse to little-endian.
	le := make([]byte, len(be))
	for i := range be {
		le[i] = be[len(be)-1-i]
	}
	if le[len(le)-1]&0x80 != 0 {
		if neg {
			le = append(le, 0x80)
		} else {
			le = append(le, 0x00)
		}
	} else if neg {
		le[len(le)-1] |= 0x80
	}
	return EncodePushData(le)
}

