package stats

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	_ "modernc.org/sqlite"
	"os"
	"path/filepath"
	"qsign/internal/config"
	"strings"
	"time"
)

func (c *Collector) cleanup(ctx context.Context) error {
	if c.retentionDays > 0 {
		cutoff := time.Now().AddDate(0, 0, -c.retentionDays).Format("2006-01-02")
		if _, err := c.db.ExecContext(ctx, `DELETE FROM request_stats WHERE day < ?`, cutoff); err != nil {
			return err
		}
		if _, err := c.db.ExecContext(ctx, `DELETE FROM request_user_stats WHERE day < ?`, cutoff); err != nil {
			return err
		}
		if _, err := c.db.ExecContext(ctx, `DELETE FROM request_recent WHERE occurred_at < ?`, time.Now().AddDate(0, 0, -c.retentionDays).Unix()); err != nil {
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
  UNION
  SELECT substr(occurred_at_text, 1, 10) AS day FROM request_recent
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
		if _, err := c.db.ExecContext(ctx, `DELETE FROM request_recent WHERE substr(occurred_at_text, 1, 10) = ?`, day); err != nil {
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
	if value.MinMS == 0 || elapsedMS < value.MinMS {
		value.MinMS = elapsedMS
	}
	if elapsedMS > value.MaxMS {
		value.MaxMS = elapsedMS
	}
	m[key] = value
}

func mergeBucket[M ~map[K]bucket, K comparable](m M, key K, value bucket) {
	current := m[key]
	current.Count += value.Count
	current.TotalMS += value.TotalMS
	if current.MinMS == 0 || (value.MinMS > 0 && value.MinMS < current.MinMS) {
		current.MinMS = value.MinMS
	}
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

func sinceDayStartUnix(days int) int64 {
	if days <= 0 {
		days = 1
	}
	day := time.Now().AddDate(0, 0, -(days - 1))
	start := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, day.Location())
	return start.Unix()
}

func FormatBytes(bytes int64) string {
	if bytes < 0 {
		bytes = 0
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	value := float64(bytes)
	unit := 0
	for value >= 1024 && unit < len(units)-1 {
		value /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d %s", bytes, units[unit])
	}
	return fmt.Sprintf("%.1f %s", value, units[unit])
}

func (c *Collector) logf(format string, args ...any) {
	if c != nil && c.logger != nil {
		c.logger.Printf(format, args...)
		return
	}
	log.Printf(format, args...)
}
