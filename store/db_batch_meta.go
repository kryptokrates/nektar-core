package store

import (
	"database/sql"
	"fmt"

	"github.com/kryptokrates/nektar-core/protocol"
)

// BatchAnchorMeta is an alias of core.BatchAnchorMeta, moved to the SQLite-free core leaf so the
// offline receipt verifier (`internal/verifycore`) never links the store package.
type BatchAnchorMeta = protocol.BatchAnchorMeta

// RecomputeBatchMetaHash delegates to core.RecomputeBatchMetaHash.
func RecomputeBatchMetaHash(rawJSON []byte) ([]byte, bool) {
	return protocol.RecomputeBatchMetaHash(rawJSON)
}

// RecomputeBatchMetaHashMust delegates to core.RecomputeBatchMetaHashMust.
func RecomputeBatchMetaHashMust(m *BatchAnchorMeta) ([]byte, bool) {
	return protocol.RecomputeBatchMetaHashMust(m)
}

func migrateBatchMetaTx(tx *sql.Tx) error {
	cols := []struct{ table, col, def string }{
		{"fragments", "distilled", "INTEGER NOT NULL DEFAULT 0"},
		{"fragments", "ontology_id", "TEXT NOT NULL DEFAULT ''"},
		{"fragments", "triples_json", "BLOB"},
		{"anchors", "batch_meta_json", "BLOB"},
		{"pending_anchors", "batch_meta_json", "BLOB"},
	}
	for _, c := range cols {
		if err := ensureColumnTx(tx, c.table, c.col, c.def); err != nil {
			return fmt.Errorf("store: ensure meta col %s.%s: %w", c.table, c.col, err)
		}
	}
	return nil
}
