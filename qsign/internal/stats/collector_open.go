package stats

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	_ "modernc.org/sqlite"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func Open(opts Options) (*Collector, error) {
	cfg := withDefaults(opts.Config)
	if !cfg.Enable {
		return nil, nil
	}
	path := resolvePath(cfg.Path, opts.BaseDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create stats dir: %w", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open stats sqlite: %w", err)
	}
	c := &Collector{
		db:            db,
		cfg:           cfg,
		dbPath:        path,
		logger:        opts.Logger,
		total:         make(map[totalKey]bucket),
		users:         make(map[userKey]bucket),
		hours:         make(map[hourKey]bucket),
		recent:        make([]RecentRow, 0),
		stop:          make(chan struct{}),
		done:          make(chan struct{}),
		flushNow:      make(chan struct{}, 1),
		retentionDays: cfg.RetentionDays,
		maxBytes:      int64(cfg.MaxDBSizeMB) * 1024 * 1024,
	}
	if err := c.init(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	c.logf("stats sqlite path=%s", path)
	go c.flushLoop()
	return c, nil
}

func (c *Collector) Enabled() bool {
	return c != nil && c.db != nil
}

func (c *Collector) IncludeHealth() bool {
	return c != nil && c.cfg.IncludeHealth
}

func (c *Collector) Record(rec Record) {
	if c == nil || c.db == nil {
		return
	}
	if rec.OccurredAt.IsZero() {
		rec.OccurredAt = time.Now()
	}
	if rec.ElapsedMS < 0 {
		rec.ElapsedMS = 0
	}
	day := rec.OccurredAt.Format("2006-01-02")
	hour := rec.OccurredAt.Format("2006-01-02 15:00")
	route := cleanRoute(rec.Route)
	cmd := strings.TrimSpace(rec.Cmd)
	bit := strings.TrimSpace(rec.Bit)
	method := strings.ToUpper(strings.TrimSpace(rec.Method))
	if method == "" {
		method = "GET"
	}
	version := strings.TrimSpace(rec.Version)
	recent := RecentRow{
		OccurredAt: rec.OccurredAt.Format("2006-01-02 15:04:05"),
		Route:      route,
		Cmd:        cmd,
		Bit:        bit,
		Method:     method,
		Status:     rec.Status,
		Code:       rec.Code,
		ElapsedMS:  rec.ElapsedMS,
		UIN:        rec.UIN,
		Version:    version,
		HasUser:    rec.HasUser,
	}
	c.mu.Lock()
	addBucket(c.total, totalKey{Day: day, Route: route, Method: method, Status: rec.Status, Code: rec.Code}, rec.ElapsedMS)
	addBucket(c.hours, hourKey{Hour: hour, Route: route, Method: method, Status: rec.Status, Code: rec.Code, UIN: rec.UIN, Version: version, HasUser: rec.HasUser}, rec.ElapsedMS)
	if rec.HasUser {
		addBucket(c.users, userKey{Day: day, UIN: rec.UIN, Version: version, Route: route, Method: method, Status: rec.Status, Code: rec.Code}, rec.ElapsedMS)
	}
	c.recent = append(c.recent, recent)
	c.mu.Unlock()
	c.requestFlush()
}

func (c *Collector) RequestTotal() int64 {
	if c == nil || c.db == nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Flush(ctx); err != nil {
		c.logf("stats request total flush failed: %v", err)
	}
	var total int64
	if err := c.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(count), 0) FROM request_stats`).Scan(&total); err != nil {
		c.logf("stats request total query failed: %v", err)
		return 0
	}
	return total
}

func (c *Collector) Load(ctx context.Context) (LoadSnapshot, error) {
	var out LoadSnapshot
	if c == nil || c.db == nil {
		out.DBSize = FormatBytes(0)
		return out, nil
	}
	if err := c.Flush(ctx); err != nil {
		return out, err
	}
	now := time.Now().Unix()
	var err error
	out.Last1Minute, err = c.loadWindow(ctx, now-60)
	if err != nil {
		return out, err
	}
	out.Last5Minutes, err = c.loadWindow(ctx, now-300)
	if err != nil {
		return out, err
	}
	if info, statErr := os.Stat(c.dbPath); statErr == nil {
		out.DBBytes = info.Size()
	}
	out.DBSize = FormatBytes(out.DBBytes)
	return out, nil
}

func (c *Collector) loadWindow(ctx context.Context, since int64) (LoadWindow, error) {
	var window LoadWindow
	err := c.db.QueryRowContext(ctx, `
SELECT COUNT(*), CAST(COALESCE(AVG(elapsed_ms), 0) AS INTEGER), COALESCE(MAX(elapsed_ms), 0)
FROM request_recent
WHERE occurred_at >= ?`, since).Scan(&window.Count, &window.AvgMS, &window.MaxMS)
	return window, err
}

func (c *Collector) Flush(ctx context.Context) error {
	if c == nil || c.db == nil {
		return nil
	}
	c.flushMu.Lock()
	defer c.flushMu.Unlock()
	total, users, hours, recent := c.drain()
	if len(total) == 0 && len(users) == 0 && len(hours) == 0 && len(recent) == 0 {
		return nil
	}
	if err := c.write(ctx, total, users, hours, recent); err != nil {
		c.restore(total, users, hours, recent)
		return err
	}
	if err := c.cleanup(ctx); err != nil {
		c.logf("stats cleanup failed: %v", err)
	}
	return nil
}

func (c *Collector) Close(ctx context.Context) error {
	if c == nil || c.db == nil {
		return nil
	}
	close(c.stop)
	<-c.done
	errFlush := c.Flush(ctx)
	errClose := c.db.Close()
	return errors.Join(errFlush, errClose)
}

func (c *Collector) Totals(ctx context.Context, q Query) ([]TotalRow, error) {
	if c == nil || c.db == nil {
		return nil, nil
	}
	if err := c.Flush(ctx); err != nil {
		return nil, err
	}
	q = normalizeQuery(q)
	args := []any{sinceDay(q.Days)}
	where := "day >= ?"
	if q.Route != "" {
		where += " AND route = ?"
		args = append(args, q.Route)
	}
	rows, err := c.db.QueryContext(ctx, `
SELECT day, route, method, status, code, count, total_ms / count AS avg_ms, COALESCE(NULLIF(min_ms, 0), max_ms) AS min_ms, max_ms
FROM request_stats
WHERE `+where+`
ORDER BY day DESC, route ASC, method ASC, status ASC, code ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TotalRow, 0)
	for rows.Next() {
		var row TotalRow
		if err := rows.Scan(&row.Day, &row.Route, &row.Method, &row.Status, &row.Code, &row.Count, &row.AvgMS, &row.MinMS, &row.MaxMS); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (c *Collector) Users(ctx context.Context, q Query) ([]UserRow, error) {
	if c == nil || c.db == nil {
		return nil, nil
	}
	if err := c.Flush(ctx); err != nil {
		return nil, err
	}
	q = normalizeQuery(q)
	args := []any{sinceDay(q.Days)}
	where := "day >= ?"
	if q.Route != "" {
		where += " AND route = ?"
		args = append(args, q.Route)
	}
	if q.HasUIN {
		where += " AND uin = ?"
		args = append(args, q.UIN)
	}
	if q.Version != "" {
		where += " AND version = ?"
		args = append(args, q.Version)
	}
	limit := normalizedLimit(q.Limit, 20)
	args = append(args, limit)
	rows, err := c.db.QueryContext(ctx, `
SELECT day, uin, version, route, method, status, code, count, total_ms / count AS avg_ms, COALESCE(NULLIF(min_ms, 0), max_ms) AS min_ms, max_ms
FROM request_user_stats
WHERE `+where+`
ORDER BY day DESC, uin ASC, version ASC, route ASC, method ASC, status ASC, code ASC
LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]UserRow, 0, limit)
	for rows.Next() {
		var row UserRow
		if err := rows.Scan(&row.Day, &row.UIN, &row.Version, &row.Route, &row.Method, &row.Status, &row.Code, &row.Count, &row.AvgMS, &row.MinMS, &row.MaxMS); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (c *Collector) Recent(ctx context.Context, q Query, limit int) ([]RecentRow, error) {
	if c == nil || c.db == nil {
		return nil, nil
	}
	if err := c.Flush(ctx); err != nil {
		return nil, err
	}
	q = normalizeQuery(q)
	limit = normalizedLimit(limit, 10)
	args := []any{sinceDayStartUnix(q.Days)}
	where := "occurred_at >= ?"
	if q.Route != "" {
		where += " AND route = ?"
		args = append(args, q.Route)
	}
	if q.HasUIN {
		where += " AND has_user = 1 AND uin = ?"
		args = append(args, q.UIN)
	}
	if q.Version != "" {
		where += " AND version = ?"
		args = append(args, q.Version)
	}
	args = append(args, limit)
	rows, err := c.db.QueryContext(ctx, `
SELECT occurred_at_text, route, cmd, bit_value, method, status, code, elapsed_ms, uin, version, has_user
FROM request_recent
WHERE `+where+`
ORDER BY occurred_at DESC, id DESC
LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]RecentRow, 0, limit)
	for rows.Next() {
		var row RecentRow
		var hasUser int
		if err := rows.Scan(&row.OccurredAt, &row.Route, &row.Cmd, &row.Bit, &row.Method, &row.Status, &row.Code, &row.ElapsedMS, &row.UIN, &row.Version, &hasUser); err != nil {
			return nil, err
		}
		row.HasUser = hasUser == 1
		out = append(out, row)
	}
	return out, rows.Err()
}

func normalizedLimit(limit, fallback int) int {
	if limit <= 0 || limit > 100 {
		return fallback
	}
	return limit
}

func (c *Collector) Trend(ctx context.Context, q Query) ([]TrendPoint, error) {
	if c == nil || c.db == nil {
		return nil, nil
	}
	if err := c.Flush(ctx); err != nil {
		return nil, err
	}
	q = normalizeQuery(q)
	if q.Period == "24h" {
		return c.hourTrend(ctx, q)
	}
	return c.dayTrend(ctx, q)
}

func (c *Collector) hourTrend(ctx context.Context, q Query) ([]TrendPoint, error) {
	args := []any{time.Now().Add(-23 * time.Hour).Format("2006-01-02 15:00")}
	where := "hour >= ?"
	if q.Route != "" {
		where += " AND route = ?"
		args = append(args, q.Route)
	}
	if q.HasUIN {
		where += " AND has_user = 1 AND uin = ?"
		args = append(args, q.UIN)
	}
	if q.Version != "" {
		where += " AND version = ?"
		args = append(args, q.Version)
	}
	return c.scanTrend(ctx, `
SELECT hour, SUM(count), SUM(total_ms) / SUM(count) AS avg_ms, MIN(COALESCE(NULLIF(min_ms, 0), max_ms)), MAX(max_ms)
FROM request_hour_stats
WHERE `+where+`
GROUP BY hour
ORDER BY hour ASC`, args...)
}

func (c *Collector) dayTrend(ctx context.Context, q Query) ([]TrendPoint, error) {
	days := q.Days
	if q.Period == "30d" {
		days = 30
	} else if days <= 0 {
		days = 7
	}
	args := []any{sinceDay(days)}
	where := "day >= ?"
	if q.Route != "" {
		where += " AND route = ?"
		args = append(args, q.Route)
	}
	table := "request_stats"
	if q.HasUIN || q.Version != "" {
		table = "request_user_stats"
		if q.HasUIN {
			where += " AND uin = ?"
			args = append(args, q.UIN)
		}
		if q.Version != "" {
			where += " AND version = ?"
			args = append(args, q.Version)
		}
	}
	return c.scanTrend(ctx, `
SELECT day, SUM(count), SUM(total_ms) / SUM(count) AS avg_ms, MIN(COALESCE(NULLIF(min_ms, 0), max_ms)), MAX(max_ms)
FROM `+table+`
WHERE `+where+`
GROUP BY day
ORDER BY day ASC`, args...)
}

func (c *Collector) scanTrend(ctx context.Context, query string, args ...any) ([]TrendPoint, error) {
	rows, err := c.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TrendPoint, 0)
	for rows.Next() {
		var point TrendPoint
		if err := rows.Scan(&point.Bucket, &point.Count, &point.AvgMS, &point.MinMS, &point.MaxMS); err != nil {
			return nil, err
		}
		out = append(out, point)
	}
	return out, rows.Err()
}

func (c *Collector) init(ctx context.Context) error {
	if _, err := c.db.ExecContext(ctx, `PRAGMA journal_mode=WAL; PRAGMA busy_timeout=3000;`); err != nil {
		return fmt.Errorf("init stats sqlite pragmas: %w", err)
	}
	_, err := c.db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS request_stats (
  day TEXT NOT NULL,
  route TEXT NOT NULL,
  method TEXT NOT NULL,
  status INTEGER NOT NULL,
  code INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  total_ms INTEGER NOT NULL DEFAULT 0,
  min_ms INTEGER NOT NULL DEFAULT 0,
  max_ms INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (day, route, method, status, code)
);
CREATE TABLE IF NOT EXISTS request_user_stats (
  day TEXT NOT NULL,
  uin INTEGER NOT NULL,
  version TEXT NOT NULL,
  route TEXT NOT NULL,
  method TEXT NOT NULL,
  status INTEGER NOT NULL,
  code INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  total_ms INTEGER NOT NULL DEFAULT 0,
  min_ms INTEGER NOT NULL DEFAULT 0,
  max_ms INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (day, uin, version, route, method, status, code)
);
CREATE INDEX IF NOT EXISTS idx_request_stats_day_route ON request_stats(day, route);
CREATE INDEX IF NOT EXISTS idx_request_user_stats_day_uin_version ON request_user_stats(day, uin, version);
CREATE TABLE IF NOT EXISTS request_hour_stats (
  hour TEXT NOT NULL,
  route TEXT NOT NULL,
  method TEXT NOT NULL,
  status INTEGER NOT NULL,
  code INTEGER NOT NULL,
  uin INTEGER NOT NULL DEFAULT 0,
  version TEXT NOT NULL DEFAULT '',
  has_user INTEGER NOT NULL DEFAULT 0,
  count INTEGER NOT NULL DEFAULT 0,
  total_ms INTEGER NOT NULL DEFAULT 0,
  min_ms INTEGER NOT NULL DEFAULT 0,
  max_ms INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (hour, route, method, status, code, uin, version, has_user)
);
CREATE INDEX IF NOT EXISTS idx_request_hour_stats_hour_route ON request_hour_stats(hour, route);
CREATE INDEX IF NOT EXISTS idx_request_hour_stats_hour_uin_version ON request_hour_stats(hour, uin, version);
CREATE TABLE IF NOT EXISTS request_recent (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  occurred_at INTEGER NOT NULL,
  occurred_at_text TEXT NOT NULL,
  route TEXT NOT NULL,
  cmd TEXT NOT NULL DEFAULT '',
  bit_value TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL,
  status INTEGER NOT NULL,
  code INTEGER NOT NULL,
  elapsed_ms INTEGER NOT NULL,
  uin INTEGER NOT NULL DEFAULT 0,
  version TEXT NOT NULL DEFAULT '',
  has_user INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_request_recent_occurred_at ON request_recent(occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_request_recent_route ON request_recent(route, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_request_recent_user_version ON request_recent(uin, version, occurred_at DESC);
`)
	if err != nil {
		return fmt.Errorf("init stats schema: %w", err)
	}
	if err := c.ensureSchema(ctx); err != nil {
		return err
	}
	return c.cleanup(ctx)
}

func (c *Collector) ensureSchema(ctx context.Context) error {
	for _, migration := range []struct {
		table string
		name  string
		ddl   string
	}{
		{"request_stats", "min_ms", "ALTER TABLE request_stats ADD COLUMN min_ms INTEGER NOT NULL DEFAULT 0"},
		{"request_user_stats", "min_ms", "ALTER TABLE request_user_stats ADD COLUMN min_ms INTEGER NOT NULL DEFAULT 0"},
		{"request_hour_stats", "min_ms", "ALTER TABLE request_hour_stats ADD COLUMN min_ms INTEGER NOT NULL DEFAULT 0"},
		{"request_recent", "cmd", "ALTER TABLE request_recent ADD COLUMN cmd TEXT NOT NULL DEFAULT ''"},
		{"request_recent", "bit_value", "ALTER TABLE request_recent ADD COLUMN bit_value TEXT NOT NULL DEFAULT ''"},
	} {
		ok, err := c.columnExists(ctx, migration.table, migration.name)
		if err != nil {
			return fmt.Errorf("check stats schema %s.%s: %w", migration.table, migration.name, err)
		}
		if ok {
			continue
		}
		if _, err := c.db.ExecContext(ctx, migration.ddl); err != nil {
			return fmt.Errorf("migrate stats schema %s.%s: %w", migration.table, migration.name, err)
		}
	}
	return nil
}

func (c *Collector) columnExists(ctx context.Context, table string, name string) (bool, error) {
	rows, err := c.db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var colName, colType string
		var notNull int
		var defaultValue any
		var pk int
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &defaultValue, &pk); err != nil {
			return false, err
		}
		if colName == name {
			return true, nil
		}
	}
	return false, rows.Err()
}

func (c *Collector) flushLoop() {
	defer close(c.done)
	interval := time.Duration(c.cfg.FlushIntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	timer := time.NewTicker(interval)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			c.flushWithTimeout()
		case <-c.flushNow:
			c.flushWithTimeout()
		case <-c.stop:
			return
		}
	}
}

func (c *Collector) requestFlush() {
	select {
	case c.flushNow <- struct{}{}:
	default:
	}
}

func (c *Collector) flushWithTimeout() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := c.Flush(ctx); err != nil {
		c.logf("stats flush failed: %v", err)
	}
	cancel()
}

func (c *Collector) drain() (map[totalKey]bucket, map[userKey]bucket, map[hourKey]bucket, []RecentRow) {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := c.total
	users := c.users
	hours := c.hours
	recent := c.recent
	c.total = make(map[totalKey]bucket)
	c.users = make(map[userKey]bucket)
	c.hours = make(map[hourKey]bucket)
	c.recent = make([]RecentRow, 0)
	return total, users, hours, recent
}

func (c *Collector) restore(total map[totalKey]bucket, users map[userKey]bucket, hours map[hourKey]bucket, recent []RecentRow) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, value := range total {
		mergeBucket(c.total, key, value)
	}
	for key, value := range users {
		mergeBucket(c.users, key, value)
	}
	for key, value := range hours {
		mergeBucket(c.hours, key, value)
	}
	c.recent = append(recent, c.recent...)
}

func (c *Collector) write(ctx context.Context, total map[totalKey]bucket, users map[userKey]bucket, hours map[hourKey]bucket, recent []RecentRow) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	updatedAt := time.Now().Unix()
	for key, value := range total {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO request_stats(day, route, method, status, code, count, total_ms, min_ms, max_ms, updated_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(day, route, method, status, code) DO UPDATE SET
  count = count + excluded.count,
  total_ms = total_ms + excluded.total_ms,
  min_ms = CASE WHEN min_ms <= 0 THEN excluded.min_ms ELSE MIN(min_ms, excluded.min_ms) END,
  max_ms = MAX(max_ms, excluded.max_ms),
  updated_at = excluded.updated_at`,
			key.Day, key.Route, key.Method, key.Status, key.Code, value.Count, value.TotalMS, value.MinMS, value.MaxMS, updatedAt); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	for key, value := range users {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO request_user_stats(day, uin, version, route, method, status, code, count, total_ms, min_ms, max_ms, updated_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(day, uin, version, route, method, status, code) DO UPDATE SET
  count = count + excluded.count,
  total_ms = total_ms + excluded.total_ms,
  min_ms = CASE WHEN min_ms <= 0 THEN excluded.min_ms ELSE MIN(min_ms, excluded.min_ms) END,
  max_ms = MAX(max_ms, excluded.max_ms),
  updated_at = excluded.updated_at`,
			key.Day, key.UIN, key.Version, key.Route, key.Method, key.Status, key.Code, value.Count, value.TotalMS, value.MinMS, value.MaxMS, updatedAt); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	for key, value := range hours {
		hasUser := 0
		if key.HasUser {
			hasUser = 1
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO request_hour_stats(hour, route, method, status, code, uin, version, has_user, count, total_ms, min_ms, max_ms, updated_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(hour, route, method, status, code, uin, version, has_user) DO UPDATE SET
  count = count + excluded.count,
  total_ms = total_ms + excluded.total_ms,
  min_ms = CASE WHEN min_ms <= 0 THEN excluded.min_ms ELSE MIN(min_ms, excluded.min_ms) END,
  max_ms = MAX(max_ms, excluded.max_ms),
  updated_at = excluded.updated_at`,
			key.Hour, key.Route, key.Method, key.Status, key.Code, key.UIN, key.Version, hasUser, value.Count, value.TotalMS, value.MinMS, value.MaxMS, updatedAt); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	for _, row := range recent {
		hasUser := 0
		if row.HasUser {
			hasUser = 1
		}
		occurredAt, err := time.ParseInLocation("2006-01-02 15:04:05", row.OccurredAt, time.Local)
		if err != nil {
			occurredAt = time.Now()
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO request_recent(occurred_at, occurred_at_text, route, cmd, bit_value, method, status, code, elapsed_ms, uin, version, has_user)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			occurredAt.Unix(), row.OccurredAt, row.Route, row.Cmd, row.Bit, row.Method, row.Status, row.Code, row.ElapsedMS, row.UIN, row.Version, hasUser); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}
