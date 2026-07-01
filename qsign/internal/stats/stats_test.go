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
	collector.Record(Record{Route: "/sign", Method: "POST", Status: 200, Code: 0, ElapsedMS: 30, UIN: 10086, Version: "9.1.55", HasUser: true})

	totals, err := collector.Totals(context.Background(), Query{Days: 1, Route: "/sign"})
	if err != nil {
		t.Fatal(err)
	}
	if len(totals) != 1 {
		t.Fatalf("totals = %+v", totals)
	}
	if totals[0].Count != 2 || totals[0].AvgMS != 20 || totals[0].MaxMS != 30 {
		t.Fatalf("total row = %+v", totals[0])
	}
	users, err := collector.Users(context.Background(), Query{Days: 1, UIN: 10086, HasUIN: true, Version: "9.1.55"})
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 {
		t.Fatalf("users = %+v", users)
	}
	if users[0].UIN != 10086 || users[0].Version != "9.1.55" || users[0].Count != 2 || users[0].AvgMS != 20 || users[0].MaxMS != 30 {
		t.Fatalf("user row = %+v", users[0])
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
