package store

import (
	"context"
	"database/sql"
)

// ListFragmentsByPathPrefixSince returns non-forgotten fragments in shard with seq > afterSeq
// whose path starts with pathPrefix, ordered by seq ASC. Used by mdsync to avoid O(N) full-shard
// scans per watched Markdown file when checking for remote MCP edits.
func (d *DB) ListFragmentsByPathPrefixSince(shard, pathPrefix string, afterSeq int64) ([]FragmentRecord, error) {
	if pathPrefix == "" {
		return d.ListFragmentsSince(shard, afterSeq, 1024)
	}
	hiBytes := []byte(pathPrefix)
	overflow := true
	for i := len(hiBytes) - 1; i >= 0; i-- {
		if hiBytes[i] < 0xff {
			hiBytes[i]++
			hiBytes = hiBytes[:i+1]
			overflow = false
			break
		}
	}
	rdb, release := d.rdb()
	defer release()
	var (
		rows *sql.Rows
		err  error
	)
	if overflow {
		rows, err = rdb.QueryContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? AND seq > ? AND path >= ? AND forgotten = 0 ORDER BY seq ASC`, shard, afterSeq, pathPrefix)
	} else {
		rows, err = rdb.QueryContext(context.Background(), `SELECT `+fragmentSelectCols+` FROM fragments WHERE shard = ? AND seq > ? AND path >= ? AND path < ? AND forgotten = 0 ORDER BY seq ASC`, shard, afterSeq, pathPrefix, string(hiBytes))
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FragmentRecord
	for rows.Next() {
		r, err := scanFragment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		hydrateFragment(rdb, &out[i])
	}
	return out, nil
}
