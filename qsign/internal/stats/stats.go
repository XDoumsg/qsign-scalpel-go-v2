package stats

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"qsign/internal/config"

	_ "modernc.org/sqlite"
)

type Options struct {
	Config  config.StatsConfig
	BaseDir string
	Logger  *log.Logger
}

type Collector struct {
	mu            sync.Mutex
	db            *sql.DB
	cfg           config.StatsConfig
	dbPath        string
	logger        *log.Logger
	total         map[totalKey]bucket
	users         map[userKey]bucket
	hours         map[hourKey]bucket
	requestTotal  int64
	stop          chan struct{}
	done          chan struct{}
	retentionDays int
	maxBytes      int64
}

type Record struct {
	Route      string
	Method     string
	Status     int
	Code       int
	ElapsedMS  int64
	UIN        int64
	Version    string
	HasUser    bool
	OccurredAt time.Time
}

type Query struct {
	Days    int
	Route   string
	UIN     int64
	HasUIN  bool
	Version string
	Period  string
}

type TotalRow struct {
	Day    string `json:"day"`
	Route  string `json:"route"`
	Method string `json:"method"`
	Status int    `json:"status"`
	Code   int    `json:"code"`
	Count  int64  `json:"count"`
	AvgMS  int64  `json:"avg_ms"`
	MaxMS  int64  `json:"max_ms"`
}

type UserRow struct {
	Day     string `json:"day"`
	UIN     int64  `json:"uin"`
	Version string `json:"version"`
	Route   string `json:"route"`
	Method  string `json:"method"`
	Status  int    `json:"status"`
	Code    int    `json:"code"`
	Count   int64  `json:"count"`
	AvgMS   int64  `json:"avg_ms"`
	MaxMS   int64  `json:"max_ms"`
}

type TrendPoint struct {
	Bucket string `json:"bucket"`
	Count  int64  `json:"count"`
	AvgMS  int64  `json:"avg_ms"`
	MaxMS  int64  `json:"max_ms"`
}

type totalKey struct {
	Day    string
	Route  string
	Method string
	Status int
	Code   int
}

type userKey struct {
	Day     string
	UIN     int64
	Version string
	Route   string
	Method  string
	Status  int
	Code    int
}

type hourKey struct {
	Hour    string
	Route   string
	Method  string
	Status  int
	Code    int
	UIN     int64
	Version string
	HasUser bool
}

type bucket struct {
	Count   int64
	TotalMS int64
	MaxMS   int64
}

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
		stop:          make(chan struct{}),
		done:          make(chan struct{}),
		retentionDays: cfg.RetentionDays,
		maxBytes:      int64(cfg.MaxDBSizeMB) * 1024 * 1024,
	}
	if err := c.init(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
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
	method := strings.ToUpper(strings.TrimSpace(rec.Method))
	if method == "" {
		method = "GET"
	}
	version := strings.TrimSpace(rec.Version)
	c.mu.Lock()
	c.requestTotal++
	addBucket(c.total, totalKey{Day: day, Route: route, Method: method, Status: rec.Status, Code: rec.Code}, rec.ElapsedMS)
	addBucket(c.hours, hourKey{Hour: hour, Route: route, Method: method, Status: rec.Status, Code: rec.Code, UIN: rec.UIN, Version: version, HasUser: rec.HasUser}, rec.ElapsedMS)
	if rec.HasUser {
		addBucket(c.users, userKey{Day: day, UIN: rec.UIN, Version: version, Route: route, Method: method, Status: rec.Status, Code: rec.Code}, rec.ElapsedMS)
	}
	c.mu.Unlock()
}

func (c *Collector) RequestTotal() int64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requestTotal
}

func (c *Collector) Flush(ctx context.Context) error {
	if c == nil || c.db == nil {
		return nil
	}
	total, users, hours := c.drain()
	if len(total) == 0 && len(users) == 0 && len(hours) == 0 {
		return nil
	}
	if err := c.write(ctx, total, users, hours); err != nil {
		c.restore(total, users, hours)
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
SELECT day, route, method, status, code, count, total_ms / count AS avg_ms, max_ms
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
		if err := rows.Scan(&row.Day, &row.Route, &row.Method, &row.Status, &row.Code, &row.Count, &row.AvgMS, &row.MaxMS); err != nil {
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
	rows, err := c.db.QueryContext(ctx, `
SELECT day, uin, version, route, method, status, code, count, total_ms / count AS avg_ms, max_ms
FROM request_user_stats
WHERE `+where+`
ORDER BY day DESC, uin ASC, version ASC, route ASC, method ASC, status ASC, code ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]UserRow, 0)
	for rows.Next() {
		var row UserRow
		if err := rows.Scan(&row.Day, &row.UIN, &row.Version, &row.Route, &row.Method, &row.Status, &row.Code, &row.Count, &row.AvgMS, &row.MaxMS); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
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
SELECT hour, SUM(count), SUM(total_ms) / SUM(count) AS avg_ms, MAX(max_ms)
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
SELECT day, SUM(count), SUM(total_ms) / SUM(count) AS avg_ms, MAX(max_ms)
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
		if err := rows.Scan(&point.Bucket, &point.Count, &point.AvgMS, &point.MaxMS); err != nil {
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
  max_ms INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (hour, route, method, status, code, uin, version, has_user)
);
CREATE INDEX IF NOT EXISTS idx_request_hour_stats_hour_route ON request_hour_stats(hour, route);
CREATE INDEX IF NOT EXISTS idx_request_hour_stats_hour_uin_version ON request_hour_stats(hour, uin, version);
`)
	if err != nil {
		return fmt.Errorf("init stats schema: %w", err)
	}
	return c.cleanup(ctx)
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
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := c.Flush(ctx); err != nil {
				c.logf("stats flush failed: %v", err)
			}
			cancel()
		case <-c.stop:
			return
		}
	}
}

func (c *Collector) drain() (map[totalKey]bucket, map[userKey]bucket, map[hourKey]bucket) {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := c.total
	users := c.users
	hours := c.hours
	c.total = make(map[totalKey]bucket)
	c.users = make(map[userKey]bucket)
	c.hours = make(map[hourKey]bucket)
	return total, users, hours
}

func (c *Collector) restore(total map[totalKey]bucket, users map[userKey]bucket, hours map[hourKey]bucket) {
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
}

func (c *Collector) write(ctx context.Context, total map[totalKey]bucket, users map[userKey]bucket, hours map[hourKey]bucket) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	updatedAt := time.Now().Unix()
	for key, value := range total {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO request_stats(day, route, method, status, code, count, total_ms, max_ms, updated_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(day, route, method, status, code) DO UPDATE SET
  count = count + excluded.count,
  total_ms = total_ms + excluded.total_ms,
  max_ms = MAX(max_ms, excluded.max_ms),
  updated_at = excluded.updated_at`,
			key.Day, key.Route, key.Method, key.Status, key.Code, value.Count, value.TotalMS, value.MaxMS, updatedAt); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	for key, value := range users {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO request_user_stats(day, uin, version, route, method, status, code, count, total_ms, max_ms, updated_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(day, uin, version, route, method, status, code) DO UPDATE SET
  count = count + excluded.count,
  total_ms = total_ms + excluded.total_ms,
  max_ms = MAX(max_ms, excluded.max_ms),
  updated_at = excluded.updated_at`,
			key.Day, key.UIN, key.Version, key.Route, key.Method, key.Status, key.Code, value.Count, value.TotalMS, value.MaxMS, updatedAt); err != nil {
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
INSERT INTO request_hour_stats(hour, route, method, status, code, uin, version, has_user, count, total_ms, max_ms, updated_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(hour, route, method, status, code, uin, version, has_user) DO UPDATE SET
  count = count + excluded.count,
  total_ms = total_ms + excluded.total_ms,
  max_ms = MAX(max_ms, excluded.max_ms),
  updated_at = excluded.updated_at`,
			key.Hour, key.Route, key.Method, key.Status, key.Code, key.UIN, key.Version, hasUser, value.Count, value.TotalMS, value.MaxMS, updatedAt); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (c *Collector) cleanup(ctx context.Context) error {
	if c.retentionDays > 0 {
		cutoff := time.Now().AddDate(0, 0, -c.retentionDays).Format("2006-01-02")
		if _, err := c.db.ExecContext(ctx, `DELETE FROM request_stats WHERE day < ?`, cutoff); err != nil {
			return err
		}
		if _, err := c.db.ExecContext(ctx, `DELETE FROM request_user_stats WHERE day < ?`, cutoff); err != nil {
			return err
		}
	}
	hourCutoff := time.Now().Add(-31 * 24 * time.Hour).Format("2006-01-02 15:00")
	if _, err := c.db.ExecContext(ctx, `DELETE FROM request_hour_stats WHERE hour < ?`, hourCutoff); err != nil {
		return err
	}
	if c.maxBytes > 0 {
		if err := c.trimBySize(ctx); err != nil {
			return err
		}
	}
	_, err := c.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

func (c *Collector) trimBySize(ctx context.Context) error {
	for {
		info, err := os.Stat(c.dbPath)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info.Size() <= c.maxBytes {
			return nil
		}
		var day string
		err = c.db.QueryRowContext(ctx, `
SELECT day FROM (
  SELECT day FROM request_stats
  UNION
  SELECT day FROM request_user_stats
  UNION
  SELECT substr(hour, 1, 10) AS day FROM request_hour_stats
) ORDER BY day ASC LIMIT 1`).Scan(&day)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := c.db.ExecContext(ctx, `DELETE FROM request_stats WHERE day = ?`, day); err != nil {
			return err
		}
		if _, err := c.db.ExecContext(ctx, `DELETE FROM request_user_stats WHERE day = ?`, day); err != nil {
			return err
		}
		if _, err := c.db.ExecContext(ctx, `DELETE FROM request_hour_stats WHERE substr(hour, 1, 10) = ?`, day); err != nil {
			return err
		}
		if _, err := c.db.ExecContext(ctx, `VACUUM`); err != nil {
			return err
		}
	}
}

func addBucket[M ~map[K]bucket, K comparable](m M, key K, elapsedMS int64) {
	value := m[key]
	value.Count++
	value.TotalMS += elapsedMS
	if elapsedMS > value.MaxMS {
		value.MaxMS = elapsedMS
	}
	m[key] = value
}

func mergeBucket[M ~map[K]bucket, K comparable](m M, key K, value bucket) {
	current := m[key]
	current.Count += value.Count
	current.TotalMS += value.TotalMS
	if value.MaxMS > current.MaxMS {
		current.MaxMS = value.MaxMS
	}
	m[key] = current
}

func withDefaults(cfg config.StatsConfig) config.StatsConfig {
	if strings.TrimSpace(cfg.Path) == "" {
		cfg.Path = "stats.sqlite"
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = 14
	}
	if cfg.FlushIntervalSeconds <= 0 {
		cfg.FlushIntervalSeconds = 5
	}
	if cfg.MaxDBSizeMB <= 0 {
		cfg.MaxDBSizeMB = 64
	}
	return cfg
}

func resolvePath(path string, baseDir string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		path = "stats.sqlite"
	}
	if filepath.IsAbs(path) {
		return path
	}
	if strings.TrimSpace(baseDir) != "" {
		return filepath.Join(baseDir, path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	return abs
}

func cleanRoute(route string) string {
	route = strings.TrimSpace(route)
	if route == "" {
		return "/"
	}
	return route
}

func normalizeQuery(q Query) Query {
	q.Period = strings.ToLower(strings.TrimSpace(q.Period))
	switch q.Period {
	case "24h":
		q.Days = 1
	case "30d":
		q.Days = 30
	case "7d", "":
		q.Period = "7d"
		if q.Days <= 0 {
			q.Days = 7
		}
	default:
		q.Period = "7d"
	}
	if q.Days <= 0 {
		q.Days = 1
	}
	q.Route = strings.TrimSpace(q.Route)
	q.Version = strings.TrimSpace(q.Version)
	return q
}

func sinceDay(days int) string {
	if days <= 0 {
		days = 1
	}
	return time.Now().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
}

func (c *Collector) logf(format string, args ...any) {
	if c != nil && c.logger != nil {
		c.logger.Printf(format, args...)
		return
	}
	log.Printf(format, args...)
}
