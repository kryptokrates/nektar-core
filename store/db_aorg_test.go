package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kryptokrates/nektar-core/core"

	"github.com/kryptokrates/nektar-core/protocol"
)

func TestAORGStoreEdgesAndClaimsPrivacyAndForget(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	// 1. Insert episode fragment in shard "vertrag" with 2 public claims.
	epText := "Tarif ist Enterprise (99.95% SLA). Kontakt ist Max Mustermann."
	epClaims := protocol.SegmentAtomicClaims(epText)
	if len(epClaims) != 2 {
		t.Fatalf("expected 2 claims, got %d", len(epClaims))
	}
	epProv := core.Provenance{Source: "test", Time: 1700000001, ModelID: "test/v1"}
	epHDP := core.ToHex(core.ComputeHDPV2([]byte(epText), epProv))
	epLeaf := strings.Repeat("1", 64)

	var epStored FragmentRecord
	if err := db.RunRepoTx(func(rtx *RepoTx) error {
		var aErr error
		epStored, _, aErr = rtx.AppendFragment(FragmentRecord{
			Shard:      "vertrag",
			HDP:        epHDP,
			Leaf:       epLeaf,
			Data:       []byte(epText),
			Provenance: core.SerializeProvenance(epProv),
			Public:     true,
			CreatedAt:  1700000001,
		})
		if aErr != nil {
			return aErr
		}
		return rtx.SaveFragmentClaims("vertrag", epStored.Seq, epClaims, false, 1700000001)
	}); err != nil {
		t.Fatalf("RunRepoTx episode: %v", err)
	}

	gotClaims, err := db.ListFragmentClaims("vertrag", epStored.Seq)
	if err != nil || len(gotClaims) != 2 {
		t.Fatalf("ListFragmentClaims: err=%v len=%d", err, len(gotClaims))
	}
	if gotClaims[0].Text != epClaims[0].Text {
		t.Fatalf("public claim text = %q, want %q", gotClaims[0].Text, epClaims[0].Text)
	}

	// 2. Insert cross-shard derived fragment in shard "entscheidung" citing vertrag#1#0, encrypted=true.
	derText := "Kunde hat Anspruch auf 15% Gutschrift."
	derClaims := protocol.SegmentAtomicClaims(derText)
	derEdge := core.RefinementEdge{
		TargetShard:     "vertrag",
		TargetSeq:       epStored.Seq,
		TargetHDP:       epHDP,
		TargetLeaf:      epLeaf,
		Kind:            core.RefinementDerivedFrom,
		TargetClaim:     new(0),
		TargetClaimHash: epClaims[0].ClaimHash,
		SourceClaim:     new(0),
		Reason:          "derived_from_receipt",
	}
	derProv := core.Provenance{
		Source:  "receipt:test",
		Time:    1700000002,
		ModelID: "test/v1",
		Refines: []core.RefinementEdge{derEdge},
	}
	derHDP := core.ToHex(core.ComputeHDPV2([]byte(derText), derProv))
	derLeaf := strings.Repeat("2", 64)

	var derStored FragmentRecord
	if err := db.RunRepoTx(func(rtx *RepoTx) error {
		var aErr error
		derStored, _, aErr = rtx.AppendFragment(FragmentRecord{
			Shard:        "entscheidung",
			HDP:          derHDP,
			Leaf:         derLeaf,
			Ciphertext:   []byte("sealed"),
			LatticeEpoch: 1,
			Provenance:   core.SerializeProvenance(derProv),
			CreatedAt:    1700000002,
		})
		if aErr != nil {
			return aErr
		}
		return rtx.SaveFragmentClaims("entscheidung", derStored.Seq, derClaims, true, 1700000002)
	}); err != nil {
		t.Fatalf("RunRepoTx derived: %v", err)
	}

	// Encrypted fragment MUST store zero plaintext in fragment_claims!
	privClaims, err := db.ListFragmentClaims("entscheidung", derStored.Seq)
	if err != nil || len(privClaims) != 1 {
		t.Fatalf("ListFragmentClaims encrypted: err=%v len=%d", err, len(privClaims))
	}
	if privClaims[0].Text != "" || privClaims[0].Literal != "" {
		t.Fatalf("encrypted claim leaked plaintext into SQLite: %+v", privClaims[0])
	}
	if privClaims[0].ClaimHash != derClaims[0].ClaimHash {
		t.Fatalf("encrypted claim hash mismatch: %q != %q", privClaims[0].ClaimHash, derClaims[0].ClaimHash)
	}

	// Cross-shard O(1) reverse lookup from vertrag#1 finds entscheidung#1 with exact claim indices 0 -> 0!
	children, err := db.ListAORGChildren("vertrag", epStored.Seq, epHDP)
	if err != nil {
		t.Fatalf("ListAORGChildren: %v", err)
	}
	if len(children) != 1 {
		t.Fatalf("expected 1 cross-shard child edge, got %d", len(children))
	}
	if children[0].FromShard != "entscheidung" || children[0].FromSeq != derStored.Seq ||
		children[0].FromClaimIdx != 0 || children[0].ToClaimIdx != 0 || children[0].Kind != string(core.RefinementDerivedFrom) {
		t.Fatalf("unexpected AORG child edge: %+v", children[0])
	}

	// 3. Right-to-Forget on vertrag#1 shreds fragment_claims!
	if err := db.RunRepoTx(func(rtx *RepoTx) error {
		return rtx.ForgetFragmentRow("vertrag", epStored.Seq)
	}); err != nil {
		t.Fatalf("ForgetFragmentRow: %v", err)
	}
	afterForget, err := db.ListFragmentClaims("vertrag", epStored.Seq)
	if err != nil || len(afterForget) != 0 {
		t.Fatalf("expected fragment_claims shredded on forget, got len=%d err=%v", len(afterForget), err)
	}
}

func TestMigrateV15LegacyDBCreatesAORGTables(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy-v15.sqlite")
	db1, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open initial: %v", err)
	}
	if err := db1.Close(); err != nil {
		t.Fatalf("Close initial: %v", err)
	}

	// Simulate an existing v15 database created before fragment_claims/aorg_edges were introduced.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open raw: %v", err)
	}
	if _, err := raw.Exec(`DROP TABLE IF EXISTS fragment_claims; DROP TABLE IF EXISTS aorg_edges; PRAGMA user_version = 15;`); err != nil {
		_ = raw.Close()
		t.Fatalf("simulate v15 db: %v", err)
	}
	_ = raw.Close()

	db2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open upgraded v15->v16: %v", err)
	}
	defer func() { _ = db2.Close() }()

	if ver, err := db2.UserVersion(); err != nil || ver != latestStoreUserVersion {
		t.Fatalf("expected user_version=%d after migration, got %d (err=%v)", latestStoreUserVersion, ver, err)
	}
	claims := protocol.SegmentAtomicClaims("Legacy DB migration works cleanly.")
	if err := db2.RunRepoTx(func(rtx *RepoTx) error {
		return rtx.SaveFragmentClaims("default", 1, claims, false, 1700000000)
	}); err != nil {
		t.Fatalf("SaveFragmentClaims after v15->v16 migration failed: %v", err)
	}
}

func TestMigrateV16ToV17AssertionStoragePrivacyAndForget(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy-v16.sqlite")
	db1, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open initial: %v", err)
	}
	_ = db1.Close()

	// Simulate a v16 database where fragment_claims lacked the v17 assertion columns.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open raw: %v", err)
	}
	_, err = raw.Exec(`
		DROP TABLE fragment_claims;
		CREATE TABLE fragment_claims (
			shard TEXT NOT NULL,
			seq INTEGER NOT NULL,
			claim_idx INTEGER NOT NULL,
			claim_hash TEXT NOT NULL,
			start_offset INTEGER NOT NULL DEFAULT 0,
			end_offset INTEGER NOT NULL DEFAULT 0,
			text TEXT NOT NULL DEFAULT '',
			literal TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			PRIMARY KEY (shard, seq, claim_idx)
		);
		PRAGMA user_version = 16;
	`)
	_ = raw.Close()
	if err != nil {
		t.Fatalf("simulate v16 db: %v", err)
	}

	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open v16->v17: %v", err)
	}
	defer func() { _ = db.Close() }()

	pubAssert := protocol.NormalizeAssertion(protocol.CanonicalAssertion{
		Index:      0,
		Subject:    "Alice",
		Predicate:  "favorite_phone",
		Object:     "iPhone 17",
		ObjectType: "smartphone",
		Polarity:   "affirmative",
	})
	pubClaim := protocol.AtomicClaim{
		Index:     0,
		Text:      "Alice's favourite phone is the iPhone 17.",
		ClaimHash: protocol.ComputeClaimHash(0, "Alice's favourite phone is the iPhone 17.", ""),
		Assertion: &pubAssert,
	}
	if _, _, err := db.AppendFragment(FragmentRecord{Shard: "prefs", HDP: "h1", Leaf: "l1", Data: []byte(pubClaim.Text), Provenance: []byte("{}"), CreatedAt: 1700000001}); err != nil {
		t.Fatalf("AppendFragment pub: %v", err)
	}
	if err := db.RunRepoTx(func(rtx *RepoTx) error {
		return rtx.SaveFragmentClaims("prefs", 1, []protocol.AtomicClaim{pubClaim}, false, 1700000001)
	}); err != nil {
		t.Fatalf("SaveFragmentClaims pub: %v", err)
	}
	rows, err := db.ListShardClaimsBySubjectPredicate("prefs", "alice", "favorite_phone")
	if err != nil || len(rows) != 1 || rows[0].ObjectType != "smartphone" || rows[0].AssertionHash != pubAssert.AssertionHash {
		t.Fatalf("expected indexed public assertion, got rows=%+v err=%v", rows, err)
	}

	// Private CLKA encrypted claim MUST store zero plaintext / zero assertion metadata in SQLite!
	if _, _, err := db.AppendFragment(FragmentRecord{Shard: "vault", HDP: "h2", Leaf: "l2", Data: []byte("cipher"), Provenance: []byte("{}"), Level: 3, CreatedAt: 1700000002}); err != nil {
		t.Fatalf("AppendFragment priv: %v", err)
	}
	if err := db.RunRepoTx(func(rtx *RepoTx) error {
		return rtx.SaveFragmentClaims("vault", 1, []protocol.AtomicClaim{pubClaim}, true, 1700000002)
	}); err != nil {
		t.Fatalf("SaveFragmentClaims priv: %v", err)
	}
	privRows, err := db.ListFragmentClaims("vault", 1)
	if err != nil || len(privRows) != 1 {
		t.Fatalf("ListFragmentClaims priv: %v", err)
	}
	if privRows[0].Text != "" || privRows[0].AssertionJSON != "" || privRows[0].AssertionHash != "" || privRows[0].SubjectNorm != "" || privRows[0].ObjectType != "" {
		t.Fatalf("private encrypted claim leaked assertion metadata into SQLite: %+v", privRows[0])
	}

	// Right-to-forget shreds fragment_claims completely.
	if err := db.RunRepoTx(func(rtx *RepoTx) error {
		return rtx.ForgetFragmentRow("prefs", 1)
	}); err != nil {
		t.Fatalf("ForgetFragmentRow: %v", err)
	}
	after, err := db.ListFragmentClaims("prefs", 1)
	if err != nil || len(after) != 0 {
		t.Fatalf("expected 0 rows after forget, got %d err=%v", len(after), err)
	}
}
