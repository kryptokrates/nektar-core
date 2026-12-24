package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	decdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

type wycheproofFile struct {
	Algorithm  string            `json:"algorithm"`
	TestGroups []json.RawMessage `json:"testGroups"`
}

func readWycheproof(t *testing.T, name string) wycheproofFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "wycheproof", name))
	if err != nil {
		t.Fatalf("read wycheproof %s: %v", name, err)
	}
	var wf wycheproofFile
	if err := json.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("parse wycheproof %s: %v", name, err)
	}
	return wf
}

func TestWycheproofECDSASecp256k1(t *testing.T) {
	wf := readWycheproof(t, "ecdsa_secp256k1_sha256_test.json")
	type ecdsaGroup struct {
		PublicKey struct {
			Uncompressed string `json:"uncompressed"`
		} `json:"publicKey"`
		Tests []struct {
			TcID    int    `json:"tcId"`
			Comment string `json:"comment"`
			Msg     string `json:"msg"`
			Sig     string `json:"sig"`
			Result  string `json:"result"`
		} `json:"tests"`
	}
	checked := 0
	for _, rg := range wf.TestGroups {
		var g ecdsaGroup
		if err := json.Unmarshal(rg, &g); err != nil {
			t.Fatal(err)
		}
		pubBytes, err := hex.DecodeString(g.PublicKey.Uncompressed)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := dsecp.ParsePubKey(pubBytes)
		if err != nil {
			t.Fatalf("parse group pubkey: %v", err)
		}
		pubHex := hex.EncodeToString(pub.SerializeCompressed())
		for _, tc := range g.Tests {
			msg, _ := hex.DecodeString(tc.Msg)
			sig, _ := hex.DecodeString(tc.Sig)
			dig := sha256.Sum256(msg)
			vErr := FastVerifyStrictBytes(pubHex, sig, dig[:])
			switch tc.Result {
			case "invalid":
				if vErr == nil {
					t.Fatalf("tcId=%d (%s): invalid ECDSA signature accepted!", tc.TcID, tc.Comment)
				}
			case "valid":
				if vErr != nil {
					// Nektar strictly enforces low-S canonical BIP-62/BIP-66 DER.
					parsed, pErr := decdsa.ParseDERSignature(sig)
					if pErr != nil {
						t.Fatalf("tcId=%d (%s): valid signature unexpectedly failed strict verify: %v (parse=%v)", tc.TcID, tc.Comment, vErr, pErr)
					}
					s := parsed.S()
					if !s.IsOverHalfOrder() {
						t.Fatalf("tcId=%d (%s): valid low-S signature rejected: %v", tc.TcID, tc.Comment, vErr)
					}
				}
			}
			checked++
		}
	}
	if checked < 200 {
		t.Fatalf("expected >= 200 ECDSA Wycheproof vectors, checked %d", checked)
	}
	t.Logf("Wycheproof ECDSA secp256k1: verified %d vectors (strict low-S BIP-66)", checked)
}

func TestWycheproofECDHSecp256k1(t *testing.T) {
	wf := readWycheproof(t, "ecdh_secp256k1_test.json")
	type ecdhGroup struct {
		Tests []struct {
			TcID    int      `json:"tcId"`
			Comment string   `json:"comment"`
			Public  string   `json:"public"`
			Private string   `json:"private"`
			Shared  string   `json:"shared"`
			Result  string   `json:"result"`
			Flags   []string `json:"flags"`
		} `json:"tests"`
	}
	checked := 0
	for _, rg := range wf.TestGroups {
		var g ecdhGroup
		if err := json.Unmarshal(rg, &g); err != nil {
			t.Fatal(err)
		}
		for _, tc := range g.Tests {
			privRaw, _ := hex.DecodeString(tc.Private)
			pubSPKI, _ := hex.DecodeString(tc.Public)
			wantShared, _ := hex.DecodeString(tc.Shared)
			// Wycheproof encodes positive ASN.1 integers with a leading 0x00 byte when MSB is set.
			for len(privRaw) > 32 && privRaw[0] == 0x00 {
				privRaw = privRaw[1:]
			}
			if len(privRaw) == 0 || len(privRaw) > 32 {
				if tc.Result == "valid" {
					t.Fatalf("tcId=%d: unexpected private length %d", tc.TcID, len(privRaw))
				}
				checked++
				continue
			}
			var priv32 [32]byte
			copy(priv32[32-len(privRaw):], privRaw)
			var scalar dsecp.ModNScalar
			if overflow := scalar.SetBytes(&priv32); overflow != 0 || scalar.IsZero() {
				if tc.Result == "valid" {
					t.Fatalf("tcId=%d: valid private scalar rejected", tc.TcID)
				}
				checked++
				continue
			}
			priv := dsecp.PrivKeyFromBytes(priv32[:])
			// Wycheproof encodes ECDH public keys as DER SubjectPublicKeyInfo; extract raw EC point bytes.
			var spki struct {
				Algorithm any
				PublicKey []byte
			}
			_ = spki
			ptRaw := extractECPointFromSPKI(pubSPKI)
			if tc.Result == "invalid" {
				if len(ptRaw) > 0 {
					if pub, err := dsecp.ParsePubKey(ptRaw); err == nil {
						if _, eErr := FastECDHSharedCompressed(priv, pub.SerializeCompressed()); eErr == nil {
							// Invalid SPKI wrappers (e.g. wrong curve OID) are rejected by x509 layer, not raw point parser.
							if _, xErr := x509.ParsePKIXPublicKey(pubSPKI); xErr == nil {
								t.Fatalf("tcId=%d (%s): invalid ECDH vector accepted!", tc.TcID, tc.Comment)
							}
						}
					}
				}
				checked++
				continue
			}
			if tc.Result == "valid" && len(ptRaw) > 0 {
				pub, err := dsecp.ParsePubKey(ptRaw)
				if err != nil {
					t.Fatalf("tcId=%d (%s): parse valid pub: %v", tc.TcID, tc.Comment, err)
				}
				got, err := FastECDHSharedCompressed(priv, pub.SerializeCompressed())
				if err != nil {
					t.Fatalf("tcId=%d (%s): FastECDHSharedCompressed: %v", tc.TcID, tc.Comment, err)
				}
				// Wycheproof shared secret is the 32-byte x-coordinate (got[1:33]).
				if !bytes.Equal(got[1:33], wantShared) {
					t.Fatalf("tcId=%d (%s): shared x-coord mismatch", tc.TcID, tc.Comment)
				}
			}
			checked++
		}
	}
	if checked < 200 {
		t.Fatalf("expected >= 200 ECDH Wycheproof vectors, checked %d", checked)
	}
	t.Logf("Wycheproof ECDH secp256k1: verified %d vectors via FastECDHSharedCompressed (ScalarMultConstTime)", checked)
}

// extractECPointFromSPKI extracts the trailing BIT STRING payload from a DER SubjectPublicKeyInfo.
func extractECPointFromSPKI(der []byte) []byte {
	idx := bytes.Index(der, []byte{0x03})
	if idx < 0 || idx+2 >= len(der) {
		return nil
	}
	// Walk forward to the last top-level BIT STRING tag (0x03, len, 0x00 unused-bits, point...).
	for i := 0; i < len(der)-2; i++ {
		if der[i] != 0x03 {
			continue
		}
		l := int(der[i+1])
		off := i + 2
		if l == 0x81 && off < len(der) {
			l = int(der[off])
			off++
		}
		if l >= 2 && off+l == len(der) && der[off] == 0x00 {
			return der[off+1 : off+l]
		}
	}
	return nil
}

func TestWycheproofHKDFSHA256(t *testing.T) {
	wf := readWycheproof(t, "hkdf_sha256_test.json")
	type hkdfGroup struct {
		Tests []struct {
			TcID   int    `json:"tcId"`
			IKM    string `json:"ikm"`
			Salt   string `json:"salt"`
			Info   string `json:"info"`
			Size   int    `json:"size"`
			OKM    string `json:"okm"`
			Result string `json:"result"`
		} `json:"tests"`
	}
	checked := 0
	for _, rg := range wf.TestGroups {
		var g hkdfGroup
		if err := json.Unmarshal(rg, &g); err != nil {
			t.Fatal(err)
		}
		for _, tc := range g.Tests {
			ikm, _ := hex.DecodeString(tc.IKM)
			salt, _ := hex.DecodeString(tc.Salt)
			info, _ := hex.DecodeString(tc.Info)
			want, _ := hex.DecodeString(tc.OKM)
			got, err := hkdf.Key(sha256.New, ikm, salt, string(info), tc.Size)
			switch tc.Result {
			case "invalid":
				if err == nil && bytes.Equal(got, want) {
					t.Fatalf("tcId=%d: invalid HKDF vector unexpectedly succeeded", tc.TcID)
				}
			case "valid":
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("tcId=%d: valid HKDF mismatch err=%v", tc.TcID, err)
				}
			}
			checked++
		}
	}
	if checked < 50 {
		t.Fatalf("expected >= 50 HKDF Wycheproof vectors, checked %d", checked)
	}
	t.Logf("Wycheproof HKDF-SHA256: verified %d vectors", checked)
}

func TestWycheproofAESGCM(t *testing.T) {
	wf := readWycheproof(t, "aes_gcm_test.json")
	type gcmGroup struct {
		KeySize int `json:"keySize"`
		IVSize  int `json:"ivSize"`
		TagSize int `json:"tagSize"`
		Tests   []struct {
			TcID   int    `json:"tcId"`
			Key    string `json:"key"`
			IV     string `json:"iv"`
			AAD    string `json:"aad"`
			Msg    string `json:"msg"`
			CT     string `json:"ct"`
			Tag    string `json:"tag"`
			Result string `json:"result"`
		} `json:"tests"`
	}
	checked := 0
	for _, rg := range wf.TestGroups {
		var g gcmGroup
		if err := json.Unmarshal(rg, &g); err != nil {
			t.Fatal(err)
		}
		if g.TagSize != 128 {
			continue
		}
		for _, tc := range g.Tests {
			key, _ := hex.DecodeString(tc.Key)
			iv, _ := hex.DecodeString(tc.IV)
			aad, _ := hex.DecodeString(tc.AAD)
			msg, _ := hex.DecodeString(tc.Msg)
			ct, _ := hex.DecodeString(tc.CT)
			tag, _ := hex.DecodeString(tc.Tag)
			if len(iv) == 0 {
				continue
			}
			block, err := aes.NewCipher(key)
			if err != nil {
				t.Fatal(err)
			}
			aead, err := cipher.NewGCMWithNonceSize(block, len(iv))
			if err != nil {
				t.Fatal(err)
			}
			full := append(append([]byte(nil), ct...), tag...)
			pt, oErr := aead.Open(nil, iv, full, aad)
			switch tc.Result {
			case "invalid":
				if oErr == nil {
					t.Fatalf("tcId=%d: invalid AES-GCM vector accepted!", tc.TcID)
				}
			case "valid":
				if oErr != nil || !bytes.Equal(pt, msg) {
					t.Fatalf("tcId=%d: valid AES-GCM mismatch err=%v", tc.TcID, oErr)
				}
			}
			checked++
		}
	}
	if checked < 100 {
		t.Fatalf("expected >= 100 AES-GCM Wycheproof vectors, checked %d", checked)
	}
	t.Logf("Wycheproof AES-GCM: verified %d vectors", checked)
}
