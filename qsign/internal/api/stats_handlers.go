package api

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"qsign/internal/session"
	"qsign/internal/stats"
)

type statsHTMLData struct {
	Key             string
	Days            int
	Period          string
	Route           string
	UIN             string
	Version         string
	RequestTotal    int64
	SessionTotal    int
	MaxSessionCount int
	Totals          []stats.TotalRow
	Users           []stats.UserRow
	Recent          []stats.RecentRow
	HasRecentBit    bool
	Trend           []stats.TrendPoint
	TrendPath       string
	TrendMax        int64
	TrendPoints     []trendSVGPoint
	SessionPools    []session.PoolStatus
	Prestart        []session.PrestartStatus
	Runtime         statsRuntimeStatus
}

type statsRuntimeStatus struct {
	Uptime       string
	Goroutines   int
	CPUCount     int
	GOMAXPROCS   int
	CPULoad      string
	HasCPULoad   bool
	Alloc        string
	RSS          string
	HasRSS       bool
	Sys          string
	HeapInuse    string
	NextGC       string
	NumGC        uint32
	DBSize       string
	Last1Minute  stats.LoadWindow
	Last5Minutes stats.LoadWindow
}

type cpuLoadAverage struct {
	Last1Minute   float64
	Last5Minutes  float64
	Last15Minutes float64
}

type trendSVGPoint struct {
	X        string
	Y        string
	TooltipX string
	TooltipY string
	TextX    string
	TextY1   string
	TextY2   string
	TextY3   string
	TextY4   string
	Label    string
	Count    int64
	AvgMS    int64
	MinMS    int64
	MaxMS    int64
}

//go:embed web/stats.html
var statsHTMLTemplateSource string

var statsHTMLTemplate = template.Must(template.New("stats").Funcs(template.FuncMap{
	"statusClass": func(status int) string {
		switch {
		case status >= 500:
			return "bad"
		case status >= 400:
			return "warn"
		default:
			return "ok"
		}
	},
	"periodChecked": func(current string, want string) string {
		if current == want {
			return "checked"
		}
		return ""
	},
	"hasRecentUIN": func(row stats.RecentRow) bool {
		return row.HasUser || row.UIN != 0
	},
	"durationSeconds": func(seconds int64) string {
		return compactDuration(time.Duration(seconds) * time.Second)
	},
	"unixDateTime": func(seconds int64) string {
		if seconds <= 0 {
			return "-"
		}
		return time.Unix(seconds, 0).Format("2006-01-02 15:04:05")
	},
}).Parse(statsHTMLTemplateSource))

var statsProcessStartedAt = time.Now()

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	if s.Stats == nil || !s.Stats.Enabled() {
		writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: []stats.TotalRow{}})
		return
	}
	rows, err := s.Stats.Totals(r.Context(), statsQuery(values))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "query stats failed"})
		return
	}
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: rows})
}

func (s *Server) handleUserStats(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	if s.Stats == nil || !s.Stats.Enabled() {
		writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: []stats.UserRow{}})
		return
	}
	rows, err := s.Stats.Users(r.Context(), statsQuery(values))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "query user stats failed"})
		return
	}
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: rows})
}

func (s *Server) handleRecentStats(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	if s.Stats == nil || !s.Stats.Enabled() {
		writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: []stats.RecentRow{}})
		return
	}
	rows, err := s.Stats.Recent(r.Context(), statsQuery(values), intValue(values, "limit", 10))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "query recent stats failed"})
		return
	}
	writeJSON(w, http.StatusOK, response{Code: 0, Msg: "success", Data: rows})
}

func (s *Server) handleStatsHTML(w http.ResponseWriter, r *http.Request) {
	values, ok := s.valuesOrError(w, r)
	if !ok {
		return
	}
	if !s.authorize(w, r, values) {
		return
	}
	query := statsQuery(values)
	data := statsHTMLData{
		Key:     firstNonEmpty(values["key"], values["apiKey"], values["api_key"]),
		Days:    intValue(values, "days", 1),
		Period:  statsPeriod(values),
		Route:   values["route"],
		UIN:     values["uin"],
		Version: values["version"],
		Runtime: runtimeStatusSnapshot(stats.LoadSnapshot{}),
	}
	if data.Days <= 0 {
		data.Days = 1
	}
	if s.Stats != nil && s.Stats.Enabled() {
		var err error
		data.Totals, err = s.Stats.Totals(r.Context(), query)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "query stats failed"})
			return
		}
		data.Users, err = s.Stats.Users(r.Context(), query)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "query user stats failed"})
			return
		}
		data.Recent, err = s.Stats.Recent(r.Context(), query, 10)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "query recent stats failed"})
			return
		}
		for _, row := range data.Recent {
			if strings.TrimSpace(row.Bit) != "" {
				data.HasRecentBit = true
				break
			}
		}
		data.Trend, err = s.Stats.Trend(r.Context(), query)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "query trend stats failed"})
			return
		}
		data.TrendPath, data.TrendMax = trendPath(data.Trend)
		data.TrendPoints = trendSVGPoints(data.Trend, data.TrendMax)
		load, err := s.Stats.Load(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "query load stats failed"})
			return
		}
		data.Runtime = runtimeStatusSnapshot(load)
		data.RequestTotal = s.Stats.RequestTotal()
	}
	if s.Sessions != nil {
		if provider, ok := s.Sessions.(SessionStatusProvider); ok {
			status := provider.Status()
			data.SessionTotal = status.Total
			data.MaxSessionCount = status.MaxSessionCount
			data.SessionPools = status.Pools
			data.Prestart = status.Prestart
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if values["_partial"] == "main" {
		_ = statsHTMLTemplate.ExecuteTemplate(w, "statsMain", data)
		return
	}
	_ = statsHTMLTemplate.Execute(w, data)
}

func runtimeStatusSnapshot(load stats.LoadSnapshot) statsRuntimeStatus {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	rssBytes, hasRSS := physicalMemoryBytes()
	cpuLoad, hasCPULoad := systemLoadAverage()
	return statsRuntimeStatus{
		Uptime:       compactDuration(time.Since(statsProcessStartedAt)),
		Goroutines:   runtime.NumGoroutine(),
		CPUCount:     runtime.NumCPU(),
		GOMAXPROCS:   runtime.GOMAXPROCS(0),
		CPULoad:      formatCPULoad(cpuLoad),
		HasCPULoad:   hasCPULoad,
		Alloc:        stats.FormatBytes(int64(mem.Alloc)),
		RSS:          stats.FormatBytes(rssBytes),
		HasRSS:       hasRSS,
		Sys:          stats.FormatBytes(int64(mem.Sys)),
		HeapInuse:    stats.FormatBytes(int64(mem.HeapInuse)),
		NextGC:       stats.FormatBytes(int64(mem.NextGC)),
		NumGC:        mem.NumGC,
		DBSize:       firstNonEmpty(load.DBSize, stats.FormatBytes(load.DBBytes)),
		Last1Minute:  load.Last1Minute,
		Last5Minutes: load.Last5Minutes,
	}
}

func formatCPULoad(load cpuLoadAverage) string {
	return fmt.Sprintf("%.2f / %.2f / %.2f", load.Last1Minute, load.Last5Minutes, load.Last15Minutes)
}

func compactDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	hours := d / time.Hour
	d -= hours * time.Hour
	minutes := d / time.Minute
	d -= minutes * time.Minute
	seconds := d / time.Second
	switch {
	case days > 0:
		return fmt.Sprintf("%dd%dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh%dm", hours, minutes)
	case minutes > 0:
		return fmt.Sprintf("%dm%ds", minutes, seconds)
	default:
		return fmt.Sprintf("%ds", seconds)
	}
}

type statsResponseWriter struct {
	http.ResponseWriter
	status int
	code   int
	bit    string
}

func (w *statsResponseWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(data)
}

func (w *statsResponseWriter) recordBusinessCode(code int) {
	w.code = code
}

func (w *statsResponseWriter) recordDetectionBit(bit string) {
	w.bit = strings.TrimSpace(bit)
}

func (s *Server) withStats(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s == nil || s.Stats == nil || !s.Stats.Enabled() || shouldSkipStatsRecord(r, s.Stats) {
			next.ServeHTTP(w, r)
			return
		}
		started := time.Now()
		values, r2 := valuesForStats(r)
		sw := &statsResponseWriter{ResponseWriter: w, code: -1}
		next.ServeHTTP(sw, r2)
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		uin, hasUIN := uinValue(values)
		s.Stats.Record(stats.Record{
			Route:      routeForStats(r2),
			Cmd:        cmdValue(values),
			Bit:        sw.bit,
			Method:     r.Method,
			Status:     status,
			Code:       sw.code,
			ElapsedMS:  time.Since(started).Milliseconds(),
			UIN:        uin,
			Version:    values["version"],
			HasUser:    hasUIN,
			OccurredAt: started,
		})
	})
}

func cmdValue(values map[string]string) string {
	for _, key := range []string{"cmd", "command", "Cmd", "COMMAND"} {
		if value := strings.TrimSpace(values[key]); value != "" {
			return value
		}
	}
	return ""
}

func shouldSkipStatsRecord(r *http.Request, collector *stats.Collector) bool {
	if r == nil || r.URL == nil {
		return false
	}
	switch r.URL.Path {
	case "/stats.html":
		return true
	case "/health":
		return collector != nil && !collector.IncludeHealth()
	default:
		return false
	}
}

func uinValue(values map[string]string) (int64, bool) {
	for _, key := range []string{"uin", "UIN", "user_id", "userId", "userID", "account", "qq"} {
		if uin, ok := int64Value(values, key); ok {
			return uin, true
		}
	}
	return 0, false
}

func statsQuery(values map[string]string) stats.Query {
	q := stats.Query{
		Days:    intValue(values, "days", 1),
		Route:   values["route"],
		Version: values["version"],
		Period:  statsPeriod(values),
		Limit:   intValue(values, "limit", 20),
	}
	if uin, ok := int64Value(values, "uin"); ok {
		q.UIN = uin
		q.HasUIN = true
	}
	return q
}

func statsPeriod(values map[string]string) string {
	switch strings.ToLower(strings.TrimSpace(values["period"])) {
	case "24h":
		return "24h"
	case "30d":
		return "30d"
	default:
		return "7d"
	}
}

func trendPath(points []stats.TrendPoint) (string, int64) {
	if len(points) == 0 {
		return "", 0
	}
	var max int64
	for _, point := range points {
		if point.Count > max {
			max = point.Count
		}
	}
	if max <= 0 {
		max = 1
	}
	if len(points) == 1 {
		y := trendY(points[0].Count, max)
		return fmt.Sprintf("M 30 %.2f L 980 %.2f", y, y), max
	}
	var b strings.Builder
	for i, point := range points {
		x := 30 + (950 * float64(i) / float64(len(points)-1))
		y := trendY(point.Count, max)
		if i == 0 {
			fmt.Fprintf(&b, "M %.2f %.2f", x, y)
		} else {
			fmt.Fprintf(&b, " L %.2f %.2f", x, y)
		}
	}
	return b.String(), max
}

func trendY(count int64, max int64) float64 {
	return 210 - (190 * float64(count) / float64(max))
}

func trendSVGPoints(points []stats.TrendPoint, max int64) []trendSVGPoint {
	if len(points) == 0 {
		return nil
	}
	if max <= 0 {
		max = 1
	}
	out := make([]trendSVGPoint, 0, len(points))
	for i, point := range points {
		x := 30.0
		if len(points) > 1 {
			x = 30 + (950 * float64(i) / float64(len(points)-1))
		} else {
			x = 505
		}
		y := trendY(point.Count, max)
		tooltipX := x + 16
		if tooltipX > 790 {
			tooltipX = x - 194
		}
		if tooltipX < 36 {
			tooltipX = 36
		}
		tooltipY := y - 86
		if tooltipY < 24 {
			tooltipY = y + 16
		}
		if tooltipY > 128 {
			tooltipY = 128
		}
		textX := tooltipX + 10
		out = append(out, trendSVGPoint{
			X:        fmt.Sprintf("%.2f", x),
			Y:        fmt.Sprintf("%.2f", y),
			TooltipX: fmt.Sprintf("%.2f", tooltipX),
			TooltipY: fmt.Sprintf("%.2f", tooltipY),
			TextX:    fmt.Sprintf("%.2f", textX),
			TextY1:   fmt.Sprintf("%.2f", tooltipY+18),
			TextY2:   fmt.Sprintf("%.2f", tooltipY+36),
			TextY3:   fmt.Sprintf("%.2f", tooltipY+54),
			TextY4:   fmt.Sprintf("%.2f", tooltipY+70),
			Label:    point.Bucket,
			Count:    point.Count,
			AvgMS:    point.AvgMS,
			MinMS:    point.MinMS,
			MaxMS:    point.MaxMS,
		})
	}
	return out
}

func valuesForStats(r *http.Request) (map[string]string, *http.Request) {
	values, next, err := readValuesPreserveBody(r)
	if err != nil {
		return map[string]string{}, r
	}
	return values, next
}

func readValuesPreserveBody(r *http.Request) (map[string]string, *http.Request, error) {
	if r == nil {
		return nil, r, nil
	}
	if r.Method != http.MethodPost || r.Body == nil {
		values, err := readValues(r)
		return values, r, err
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, r, err
	}
	_ = r.Body.Close()
	r2 := new(http.Request)
	*r2 = *r
	r2.Body = io.NopCloser(strings.NewReader(string(body)))
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	values, err := readValues(r2)
	r2.Body = io.NopCloser(strings.NewReader(string(body)))
	return values, r2, err
}

func routeForStats(r *http.Request) string {
	if r == nil || r.URL == nil {
		return "/"
	}
	path := r.URL.Path
	if path == "" {
		return "/"
	}
	return path
}

func intValue(values map[string]string, key string, fallback int) int {
	raw := strings.TrimSpace(values[key])
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return parsed
}

func int64Value(values map[string]string, key string) (int64, bool) {
	raw := strings.TrimSpace(values[key])
	if raw == "" {
		return 0, false
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	return parsed, true
}
