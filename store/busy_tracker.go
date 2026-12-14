package store

import (
	"database/sql"
	"sync/atomic"

	sqlite "modernc.org/sqlite"

	"github.com/kryptokrates/nektar-core/core"
)

func openTrackedSQLite(dsn string, busyCounter *atomic.Uint64) *sql.DB {
	return core.OpenPreparedSQLDB(&sqlite.Driver{}, dsn, busyCounter)
}
