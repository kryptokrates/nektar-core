package store

import (
	"database/sql"
	"sync/atomic"

	sqlite "modernc.org/sqlite"

	"github.com/kryptokrates/nektar-core/sqliteutil"
)

func openTrackedSQLite(dsn string, busyCounter *atomic.Uint64) *sql.DB {
	return sqliteutil.OpenPreparedSQLDB(&sqlite.Driver{}, dsn, busyCounter)
}
