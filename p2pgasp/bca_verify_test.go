package p2pgasp

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/lightwebinc/bcommon/bca"
)

func TestBCAPeerAddrGenerateAndRejectTampered(t *testing.T) {
	var cert bca.Cert
	cert.Prefix = [bca.PrefixSize]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1}
	// Standard Genesis nBits 0x1d00ffff in bytes 72..75 of the 80-byte block header.
	binary.LittleEndian.PutUint32(cert.Header[72:76], 0x1d00ffff)

	addr, err := GenerateBCAPeerAddr(&cert)
	if err != nil || !addr.Is6() {
		t.Fatalf("GenerateBCAPeerAddr: addr=%v err=%v", addr, err)
	}
	// Without a header chain source, VerifyBCAPeerEndpoint MUST fail closed with bca.ErrParams.
	badPub := "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	if _, err := VerifyBCAPeerEndpoint(context.Background(), "["+addr.String()+"]:18444", badPub, &cert, bca.Params{}); !errors.Is(err, bca.ErrParams) {
		t.Fatalf("expected fail-closed bca.ErrParams without PoW Chain source, got %v", err)
	}
}
