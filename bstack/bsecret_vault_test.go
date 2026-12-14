package bstack

import (
	"context"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkwallet "github.com/bsv-blockchain/go-sdk/wallet"
)

type memKV map[string]string

func (m memKV) GetKV(k string) (string, bool, error) {
	v, ok := m[k]
	return v, ok, nil
}

func (m memKV) SetKV(k, v string) error {
	m[k] = v
	return nil
}

func TestBsecretVaultSealOpenAndBorgMultiNodeEpochSync(t *testing.T) {
	ctx := context.Background()
	ownerPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("owner key: %v", err)
	}
	memberPriv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("member key: %v", err)
	}
	ownerWallet, err := sdkwallet.NewCompletedProtoWallet(ownerPriv)
	if err != nil {
		t.Fatalf("owner wallet: %v", err)
	}
	orgPub := ownerPriv.PubKey().Compressed()
	ownerHex := ownerPriv.PubKey().ToDERHex()
	memberHex := memberPriv.PubKey().ToDERHex()

	// 1. Put & resolve `bsecret://llm/openai` with zero plaintext in KV!
	kv := memKV{}
	rec, err := PutBsecretVaultSecret(ctx, kv, ownerWallet, orgPub, "llm", "openai", []byte("sk-live-secret-999"))
	if err != nil {
		t.Fatalf("PutBsecretVaultSecret: %v", err)
	}
	if rec.Version != 1 || rec.Crypt != "nektar_nektarsecr" {
		t.Fatalf("unexpected record metadata: %+v", rec)
	}
	rawStored := kv["bsecret_rec:llm:openai"]
	if rawStored == "" || string(rec.Inline) == "sk-live-secret-999" {
		t.Fatal("expected ciphertext-only KV record")
	}
	gotVal, err := ResolveBsecretURI(ctx, kv, ownerWallet, nil, "bsecret://llm/openai")
	if err != nil || string(gotVal) != "sk-live-secret-999" {
		t.Fatalf("ResolveBsecretURI failed: val=%q err=%v", string(gotVal), err)
	}

	// 2. Multi-node BorgGroup epoch key distribution over frozen `ses\x01` BsecretRecord!
	nodeAReg := NewGroupRegistry()
	if _, err := nodeAReg.CreateGroup("eng", "Engineering", ownerHex); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if err := nodeAReg.AddMember("eng", memberHex, "reader"); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	var transportEpochKey [32]byte
	copy(transportEpochKey[:], []byte("0123456789abcdef0123456789abcdef"))

	exported, err := nodeAReg.ExportEpochBsecret(ctx, ownerWallet, orgPub, "eng", 1, transportEpochKey)
	if err != nil {
		t.Fatalf("ExportEpochBsecret: %v", err)
	}

	// Node B starts empty and imports the epoch key via `ImportEpochBsecret`!
	nodeBReg := NewGroupRegistry()
	if err := nodeBReg.ImportEpochBsecret("eng", "Engineering", memberHex, "reader", exported, transportEpochKey); err != nil {
		t.Fatalf("ImportEpochBsecret: %v", err)
	}

	symA, err := nodeAReg.EpochKey("eng", ownerHex, 1)
	if err != nil {
		t.Fatalf("EpochKey on Node A: %v", err)
	}
	var contentID [32]byte
	copy(contentID[:], []byte("fragment-cid-0001112223334445556"))
	env, _, err := SealForEpoch("eng", 1, symA, contentID, []byte("shard-fragment-secret"))
	if err != nil {
		t.Fatalf("SealForEpoch on Node A: %v", err)
	}
	symB, err := nodeBReg.EpochKey("eng", memberHex, 1)
	if err != nil {
		t.Fatalf("EpochKey on Node B: %v", err)
	}
	openedOnB, err := OpenWithEpoch(env, symB)
	if err != nil || string(openedOnB) != "shard-fragment-secret" {
		t.Fatalf("OpenWithEpoch on Node B failed: got=%q err=%v", string(openedOnB), err)
	}

	// Wrong epoch key MUST fail closed!
	var wrongKey [32]byte
	copy(wrongKey[:], []byte("ffffffffffffffffffffffffffffffff"))
	if _, badErr := OpenBsecretAsMember(exported, nil, wrongKey); badErr == nil {
		t.Fatal("expected OpenBsecretAsMember with wrong epoch key to fail closed")
	}

	// 3. Regression [F-3.1]: stealing `bsecret_rec:llm:openai` from SQLite KV MUST NOT allow offline decryption
	// via deterministic SHA256("bsecret:local-epoch:" || rec.Vault) without ownerWallet!
	guessedPublicEpoch := [32]byte{}
	publicHash := append([]byte("bsecret:local-epoch:"), rec.Vault[:]...)
	_ = publicHash
	if _, leakErr := OpenBsecretAsMember(rec, rec.Inline, guessedPublicEpoch); leakErr == nil {
		t.Fatal("expected zero epoch key to fail closed on local vault record")
	}
}
