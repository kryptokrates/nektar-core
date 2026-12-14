//go:build !nektar_lite

package core

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	lru "github.com/hashicorp/golang-lru/v2"
)

const defaultConnStmtCacheSize = 128

// IsSQLiteBusyErr reports whether err is a SQLite lock-contention / SQLITE_BUSY failure.
func IsSQLiteBusyErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sqlite_busy") ||
		strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked")
}

// OpenPreparedSQLDB opens a *sql.DB backed by drv and dsn with a bounded per-connection
// prepared-statement LRU cache (eliminating repeated SQLite parser/prepare CPU overhead on hot
// QueryContext/ExecContext paths) and optional SQLITE_BUSY error accounting.
func OpenPreparedSQLDB(drv driver.Driver, dsn string, busyCounter *atomic.Uint64) *sql.DB {
	return sql.OpenDB(&preparedSQLConnector{
		drv:     drv,
		dsn:     dsn,
		counter: busyCounter,
	})
}

type preparedSQLConnector struct {
	drv     driver.Driver
	dsn     string
	counter *atomic.Uint64
}

func (c *preparedSQLConnector) Driver() driver.Driver { return c.drv }

func (c *preparedSQLConnector) observe(err error) {
	if c.counter != nil && IsSQLiteBusyErr(err) {
		c.counter.Add(1)
	}
}

func (c *preparedSQLConnector) Connect(_ context.Context) (driver.Conn, error) {
	raw, err := c.drv.Open(c.dsn)
	if err != nil {
		c.observe(err)
		return nil, err
	}
	pc := &preparedSQLConn{
		Conn:    raw,
		observe: c.observe,
	}
	cache, _ := lru.NewWithEvict[string, *cachedDriverStmt](defaultConnStmtCacheSize, func(_ string, entry *cachedDriverStmt) {
		if entry == nil {
			return
		}
		if entry.inUse {
			entry.evicted = true
			return
		}
		if !entry.closed {
			entry.closed = true
			_ = entry.stmt.Close()
		}
	})
	pc.stmts = cache
	return pc, nil
}

type cachedDriverStmt struct {
	query   string
	stmt    driver.Stmt
	inUse   bool
	evicted bool
	closed  bool
}

type preparedSQLConn struct {
	driver.Conn
	observe func(error)
	mu      sync.Mutex
	stmts   *lru.Cache[string, *cachedDriverStmt]
	closed  bool
}

func canCacheDriverSQL(query string) bool {
	if len(query) == 0 || len(query) > 4096 {
		return false
	}
	trimmed := strings.TrimSpace(query)
	if len(trimmed) < 6 {
		return false
	}
	body := strings.TrimRight(trimmed, "; \t\r\n")
	if strings.IndexByte(body, ';') >= 0 {
		return false
	}
	kwEnd := 0
	for kwEnd < len(body) && kwEnd < 8 {
		ch := body[kwEnd]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			break
		}
		kwEnd++
	}
	switch {
	case strings.EqualFold(body[:kwEnd], "SELECT"),
		strings.EqualFold(body[:kwEnd], "INSERT"),
		strings.EqualFold(body[:kwEnd], "UPDATE"),
		strings.EqualFold(body[:kwEnd], "DELETE"),
		strings.EqualFold(body[:kwEnd], "WITH"):
		return true
	default:
		return false
	}
}

func isSchemaMutatingSQL(query string) bool {
	trimmed := strings.TrimSpace(query)
	if len(trimmed) < 4 {
		return false
	}
	kwEnd := 0
	for kwEnd < len(trimmed) && kwEnd < 8 {
		ch := trimmed[kwEnd]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			break
		}
		kwEnd++
	}
	kw := trimmed[:kwEnd]
	return strings.EqualFold(kw, "ALTER") ||
		strings.EqualFold(kw, "CREATE") ||
		strings.EqualFold(kw, "DROP") ||
		strings.EqualFold(kw, "VACUUM") ||
		strings.EqualFold(kw, "ATTACH") ||
		strings.EqualFold(kw, "DETACH")
}

func (c *preparedSQLConn) acquireCachedStmt(ctx context.Context, query string) (*cachedDriverStmt, error) {
	c.mu.Lock()
	if c.closed || c.stmts == nil {
		c.mu.Unlock()
		return nil, driver.ErrSkip
	}
	if existing, ok := c.stmts.Get(query); ok && existing != nil {
		if existing.inUse || existing.closed {
			c.mu.Unlock()
			return nil, driver.ErrSkip
		}
		existing.inUse = true
		c.mu.Unlock()
		return existing, nil
	}
	c.mu.Unlock()

	st, err := c.prepareRaw(ctx, query)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.closed || c.stmts == nil {
		c.mu.Unlock()
		_ = st.Close()
		return nil, driver.ErrSkip
	}
	if raceEntry, ok := c.stmts.Peek(query); ok && raceEntry != nil {
		c.mu.Unlock()
		_ = st.Close()
		return nil, driver.ErrSkip
	}
	entry := &cachedDriverStmt{
		query: query,
		stmt:  st,
		inUse: true,
	}
	c.stmts.Add(query, entry)
	c.mu.Unlock()
	return entry, nil
}

func (c *preparedSQLConn) releaseCachedStmt(entry *cachedDriverStmt, invalidate bool) {
	if entry == nil {
		return
	}
	var toClose driver.Stmt
	c.mu.Lock()
	entry.inUse = false
	if invalidate && c.stmts != nil && !entry.evicted {
		entry.evicted = true
		c.stmts.Remove(entry.query)
	}
	if (entry.evicted || c.closed) && !entry.closed {
		entry.closed = true
		toClose = entry.stmt
	}
	c.mu.Unlock()
	if toClose != nil {
		_ = toClose.Close()
	}
}

func (c *preparedSQLConn) purgeCachedStmts(forceCloseInUse bool) {
	var toClose []driver.Stmt
	c.mu.Lock()
	if c.stmts != nil {
		for _, k := range c.stmts.Keys() {
			entry, ok := c.stmts.Peek(k)
			if !ok || entry == nil {
				continue
			}
			entry.evicted = true
			if (!entry.inUse || forceCloseInUse) && !entry.closed {
				entry.closed = true
				entry.inUse = false
				toClose = append(toClose, entry.stmt)
			}
		}
		c.stmts.Purge()
	}
	c.mu.Unlock()
	for _, st := range toClose {
		_ = st.Close()
	}
}

func (c *preparedSQLConn) prepareRaw(ctx context.Context, query string) (driver.Stmt, error) {
	if pc, ok := c.Conn.(driver.ConnPrepareContext); ok {
		st, err := pc.PrepareContext(ctx, query)
		if err != nil {
			c.observe(err)
		}
		return st, err
	}
	st, err := c.Conn.Prepare(query)
	if err != nil {
		c.observe(err)
	}
	return st, err
}

func (c *preparedSQLConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	// Finalize all cached sqlite3_stmt handles BEFORE closing the underlying SQLite connection
	// so sqlite3_close never hits SQLITE_BUSY due to unfinalized prepared statements.
	c.purgeCachedStmts(true)
	err := c.Conn.Close()
	if err != nil {
		c.observe(err)
	}
	return err
}

func (c *preparedSQLConn) Prepare(query string) (driver.Stmt, error) {
	st, err := c.Conn.Prepare(query)
	if err != nil {
		c.observe(err)
		return nil, err
	}
	return &observedDriverStmt{Stmt: st, observe: c.observe}, nil
}

func (c *preparedSQLConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	st, err := c.prepareRaw(ctx, query)
	if err != nil {
		return nil, err
	}
	return &observedDriverStmt{Stmt: st, observe: c.observe}, nil
}

func (c *preparedSQLConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if isSchemaMutatingSQL(query) {
		c.purgeCachedStmts(false)
	} else if canCacheDriverSQL(query) {
		if res, handled, err := c.execCached(ctx, query, args); handled {
			return res, err
		}
	}
	ec, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	res, err := ec.ExecContext(ctx, query, args)
	if err != nil {
		c.observe(err)
	}
	return res, err
}

func (c *preparedSQLConn) execCached(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, bool, error) {
	entry, err := c.acquireCachedStmt(ctx, query)
	if err != nil {
		if errors.Is(err, driver.ErrSkip) {
			return nil, false, nil
		}
		return nil, true, err
	}
	sc, ok := entry.stmt.(driver.StmtExecContext)
	if !ok {
		c.releaseCachedStmt(entry, true)
		return nil, false, nil
	}
	res, execErr := sc.ExecContext(ctx, args)
	if execErr != nil {
		c.observe(execErr)
	}
	c.releaseCachedStmt(entry, execErr != nil)
	return res, true, execErr
}

func (c *preparedSQLConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if canCacheDriverSQL(query) {
		if rows, handled, err := c.queryCached(ctx, query, args); handled {
			return rows, err
		}
	}
	qc, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	rows, err := qc.QueryContext(ctx, query, args)
	if err != nil {
		c.observe(err)
	}
	return rows, err
}

func (c *preparedSQLConn) queryCached(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, bool, error) {
	entry, err := c.acquireCachedStmt(ctx, query)
	if err != nil {
		if errors.Is(err, driver.ErrSkip) {
			return nil, false, nil
		}
		return nil, true, err
	}
	sc, ok := entry.stmt.(driver.StmtQueryContext)
	if !ok {
		c.releaseCachedStmt(entry, true)
		return nil, false, nil
	}
	rows, qErr := sc.QueryContext(ctx, args)
	if qErr != nil {
		c.observe(qErr)
		c.releaseCachedStmt(entry, true)
		return nil, true, qErr
	}
	return &cachedStmtRows{
		Rows:    rows,
		conn:    c,
		entry:   entry,
		observe: c.observe,
	}, true, nil
}

func (c *preparedSQLConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if bt, ok := c.Conn.(driver.ConnBeginTx); ok {
		tx, err := bt.BeginTx(ctx, opts)
		if err != nil {
			c.observe(err)
			return nil, err
		}
		return &observedDriverTx{tx: tx, observe: c.observe}, nil
	}
	tx, err := c.Conn.Begin() //nolint:staticcheck // fallback only when driver lacks ConnBeginTx
	if err != nil {
		c.observe(err)
		return nil, err
	}
	return &observedDriverTx{tx: tx, observe: c.observe}, nil
}

func (c *preparedSQLConn) CheckNamedValue(nv *driver.NamedValue) error {
	if nvc, ok := c.Conn.(driver.NamedValueChecker); ok {
		return nvc.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

func (c *preparedSQLConn) ResetSession(ctx context.Context) error {
	if sr, ok := c.Conn.(driver.SessionResetter); ok {
		return sr.ResetSession(ctx)
	}
	return nil
}

func (c *preparedSQLConn) IsValid() bool {
	if v, ok := c.Conn.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

type cachedStmtRows struct {
	driver.Rows
	conn      *preparedSQLConn
	entry     *cachedDriverStmt
	observe   func(error)
	closeOnce sync.Once
	closeErr  error
}

func (r *cachedStmtRows) Close() error {
	r.closeOnce.Do(func() {
		r.closeErr = r.Rows.Close()
		if r.closeErr != nil && r.observe != nil {
			r.observe(r.closeErr)
		}
		r.conn.releaseCachedStmt(r.entry, r.closeErr != nil)
	})
	return r.closeErr
}

type observedDriverStmt struct {
	driver.Stmt
	observe func(error)
}

func (s *observedDriverStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	sc, ok := s.Stmt.(driver.StmtExecContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	res, err := sc.ExecContext(ctx, args)
	if err != nil {
		s.observe(err)
	}
	return res, err
}

func (s *observedDriverStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	sc, ok := s.Stmt.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	rows, err := sc.QueryContext(ctx, args)
	if err != nil {
		s.observe(err)
	}
	return rows, err
}

type observedDriverTx struct {
	tx      driver.Tx
	observe func(error)
}

func (t *observedDriverTx) Commit() error {
	err := t.tx.Commit()
	if err != nil {
		t.observe(err)
	}
	return err
}

func (t *observedDriverTx) Rollback() error {
	err := t.tx.Rollback()
	if err != nil {
		t.observe(err)
	}
	return err
}
