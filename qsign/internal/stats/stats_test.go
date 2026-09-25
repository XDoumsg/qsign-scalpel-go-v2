package stats

import (
	"context"
	"testing"
	"time"

	"qsign/internal/config"
)

func TestCollectorAggregatesAndQueries(t *testing.T) {
	collector := newTestCollector(t, config.StatsConfig{Enable: true})
	collector.Record(Record{Route: "/sign", Method: "POST", Status: 200, Code: 0, ElapsedMS: 10, UIN: 10086, Version: "9.1.55", HasUser: true})
	collector.Record(Record{Route: "/sign", Bit: "101001", Method: "POST", Status: 200, Code: 0, ElapsedMS: 30, UIN: 10086, Version: "9.1.55", HasUser: true})

	totals, err := collector.Totals(context.Background(), Query{Days: 1, Route: "/sign"})
	if err != nil {
		t.Fatal(err)
	}
	if len(totals) != 1 {
		t.Fatalf("totals = %+v", totals)
	}
	if totals[0].Count != 2 || totals[0].AvgMS != 20 || totals[0].MinMS != 10 || totals[0].MaxMS != 30 {
		t.Fatalf("total row = %+v", totals[0])
	}
	users, err := collector.Users(context.Background(), Query{Days: 1, UIN: 10086, HasUIN: true, Version: "9.1.55"})
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 {
		t.Fatalf("users = %+v", users)
	}
	if users[0].UIN != 10086 || users[0].Version != "9.1.55" || users[0].Count != 2 || users[0].AvgMS != 20 || users[0].MinMS != 10 || users[0].MaxMS != 30 {
		t.Fatalf("user row = %+v", users[0])
	}

	recent, err := collector.Recent(context.Background(), Query{Days: 1, Route: "/sign"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recent) != 2 {
		t.Fatalf("recent = %+v", recent)
	}
	if recent[0].ElapsedMS != 30 || recent[0].Bit != "101001" || recent[1].ElapsedMS != 10 || recent[1].Bit != "" {
		t.Fatalf("recent order = %+v", recent)
	}
}

func TestCollectorUsersDefaultsToLatestTwentyRows(t *testing.T) {
	collector := newTestCollector(t, config.StatsConfig{Enable: true})
	for i := int64(0); i < 25; i++ {
		collector.Record(Record{Route: "/sign", Method: "POST", Status: 200, Code: 0, ElapsedMS: 10, UIN: 10000 + i, Version: "9.1.55", HasUser: true})
	}

	users, err := collector.Users(context.Background(), Query{Days: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 20 {
		t.Fatalf("default users rows = %d, want 20", len(users))
	}

	users, err = collector.Users(context.Background(), Query{Days: 1, Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 5 {
		t.Fatalf("limited users rows = %d, want 5", len(users))
	}
}

func TestCollectorTrendQueries(t *testing.T) {
	collector := newTestCollector(t, config.StatsConfig{Enable: true})
	now := time.Now()
	collector.Record(Record{Route: "/sign", Method: "POST", Status: 200, Code: 0, ElapsedMS: 10, OccurredAt: now.Add(-2 * time.Hour), UIN: 10086, Version: "9.1.55", HasUser: true})
	collector.Record(Record{Route: "/sign", Method: "POST", Status: 200, Code: 0, ElapsedMS: 30, OccurredAt: now.Add(-1 * time.Hour), UIN: 10086, Version: "9.1.55", HasUser: true})

	hourly, err := collector.Trend(context.Background(), Query{Period: "24h", Route: "/sign", UIN: 10086, HasUIN: true, Version: "9.1.55"})
	if err != nil {
		t.Fatal(err)
	}
	if len(hourly) != 2 {
		t.Fatalf("hourly = %+v", hourly)
	}
	if hourly[0].Count != 1 || hourly[1].Count != 1 {
		t.Fatalf("hourly counts = %+v", hourly)
	}
	daily, err := collector.Trend(context.Background(), Query{Period: "7d", Route: "/sign"})
	if err != nil {
		t.Fatal(err)
	}
	if len(daily) != 1 || daily[0].Count != 2 {
		t.Fatalf("daily = %+v", daily)
	}
}

func TestCollectorRequestTotalReadsSQLiteAfterReopen(t *testing.T) {
	dir := t.TempDir()
	collector, err := Open(Options{Config: config.StatsConfig{Enable: true, Path: "stats.sqlite"}, BaseDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	collector.Record(Record{Route: "/sign", Method: "POST", Status: 200, Code: 0, ElapsedMS: 10})
	collector.Record(Record{Route: "/energy", Method: "POST", Status: 200, Code: 0, ElapsedMS: 20})
	if got := collector.RequestTotal(); got != 2 {
		t.Fatalf("request total before reopen = %d, want 2", got)
	}
	if err := collector.Close(context.Background()); err != nil {
		t.Fatal(err)
	}

	collector, err = Open(Options{Config: config.StatsConfig{Enable: true, Path: "stats.sqlite"}, BaseDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := collector.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
	if got := collector.RequestTotal(); got != 2 {
		t.Fatalf("request total after reopen = %d, want 2", got)
	}
}

func TestCollectorLoadSnapshot(t *testing.T) {
	collector := newTestCollector(t, config.StatsConfig{Enable: true})
	now := time.Now()
	collector.Record(Record{Route: "/sign", Method: "POST", Status: 200, Code: 0, ElapsedMS: 10, OccurredAt: now})
	collector.Record(Record{Route: "/energy", Method: "POST", Status: 200, Code: 0, ElapsedMS: 30, OccurredAt: now.Add(-2 * time.Minute)})

	load, err := collector.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if load.Last1Minute.Count != 1 || load.Last1Minute.AvgMS != 10 || load.Last1Minute.MaxMS != 10 {
		t.Fatalf("last 1m load = %+v", load.Last1Minute)
	}
	if load.Last5Minutes.Count != 2 || load.Last5Minutes.AvgMS != 20 || load.Last5Minutes.MaxMS != 30 {
		t.Fatalf("last 5m load = %+v", load.Last5Minutes)
	}
	if load.DBBytes <= 0 || load.DBSize == "" {
		t.Fatalf("db size not populated: %+v", load)
	}
}

func TestCollectorRetention(t *testing.T) {
	collector := newTestCollector(t, config.StatsConfig{Enable: true, RetentionDays: 1})
	old := time.Now().AddDate(0, 0, -3)
	collector.Record(Record{Route: "/sign", Method: "GET", Status: 200, Code: 0, ElapsedMS: 1, OccurredAt: old})
	if err := collector.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	rows, err := collector.Totals(context.Background(), Query{Days: 7})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("old rows should be removed, got %+v", rows)
	}
}

func newTestCollector(t *testing.T, cfg config.StatsConfig) *Collector {
	t.Helper()
	if cfg.Path == "" {
		cfg.Path = "stats.sqlite"
	}
	collector, err := Open(Options{Config: cfg, BaseDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := collector.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
	return collector
}
