package stats

import (
	"database/sql"
	"log"
	_ "modernc.org/sqlite"
	"qsign/internal/config"
	"sync"
	"time"
)

type Options struct {
	Config  config.StatsConfig
	BaseDir string
	Logger  *log.Logger
}

type Collector struct {
	mu            sync.Mutex
	flushMu       sync.Mutex
	db            *sql.DB
	cfg           config.StatsConfig
	dbPath        string
	logger        *log.Logger
	total         map[totalKey]bucket
	users         map[userKey]bucket
	hours         map[hourKey]bucket
	recent        []RecentRow
	stop          chan struct{}
	done          chan struct{}
	flushNow      chan struct{}
	retentionDays int
	maxBytes      int64
}

type Record struct {
	Route      string
	Cmd        string
	Bit        string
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
	Limit   int
}

type TotalRow struct {
	Day    string `json:"day"`
	Route  string `json:"route"`
	Method string `json:"method"`
	Status int    `json:"status"`
	Code   int    `json:"code"`
	Count  int64  `json:"count"`
	AvgMS  int64  `json:"avg_ms"`
	MinMS  int64  `json:"min_ms"`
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
	MinMS   int64  `json:"min_ms"`
	MaxMS   int64  `json:"max_ms"`
}

type TrendPoint struct {
	Bucket string `json:"bucket"`
	Count  int64  `json:"count"`
	AvgMS  int64  `json:"avg_ms"`
	MinMS  int64  `json:"min_ms"`
	MaxMS  int64  `json:"max_ms"`
}

type RecentRow struct {
	OccurredAt string `json:"occurred_at"`
	Route      string `json:"route"`
	Cmd        string `json:"cmd"`
	Bit        string `json:"bit,omitempty"`
	Method     string `json:"method"`
	Status     int    `json:"status"`
	Code       int    `json:"code"`
	ElapsedMS  int64  `json:"elapsed_ms"`
	UIN        int64  `json:"uin"`
	Version    string `json:"version"`
	HasUser    bool   `json:"has_user"`
}

type LoadWindow struct {
	Count int64 `json:"count"`
	AvgMS int64 `json:"avg_ms"`
	MaxMS int64 `json:"max_ms"`
}

type LoadSnapshot struct {
	Last1Minute  LoadWindow `json:"last_1m"`
	Last5Minutes LoadWindow `json:"last_5m"`
	DBBytes      int64      `json:"db_bytes"`
	DBSize       string     `json:"db_size"`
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
	MinMS   int64
	MaxMS   int64
}
