package api

import (
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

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
	Trend           []stats.TrendPoint
	TrendPath       string
	TrendMax        int64
}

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
}).Parse(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>QSign Stats</title>
<style>
:root { color-scheme: light; --bg:#f6f7f9; --panel:#fff; --text:#1f2937; --muted:#6b7280; --line:#d8dee8; --accent:#0f766e; --warn:#a16207; --bad:#b91c1c; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }
header { padding:18px 24px 10px; border-bottom:1px solid var(--line); background:var(--panel); }
h1 { margin:0 0 12px; font-size:22px; letter-spacing:0; }
form { display:grid; grid-template-columns: repeat(5, minmax(120px, 1fr)) auto; gap:10px; align-items:end; max-width:1120px; }
label { display:grid; gap:4px; color:var(--muted); font-size:12px; }
input { width:100%; border:1px solid var(--line); border-radius:6px; padding:8px 9px; font:inherit; background:#fff; color:var(--text); }
button { border:0; border-radius:6px; padding:9px 14px; background:var(--accent); color:#fff; font-weight:600; cursor:pointer; }
main { padding:18px 24px 28px; }
.metrics { display:grid; grid-template-columns: repeat(4, minmax(140px, 1fr)); gap:12px; max-width:1120px; margin-bottom:18px; }
.metric { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:12px 14px; }
.metric b { display:block; font-size:24px; line-height:1.1; margin-top:4px; }
.metric span { color:var(--muted); font-size:12px; }
section { max-width:1120px; margin:0 0 20px; }
h2 { margin:0 0 8px; font-size:16px; }
.table-wrap { overflow:auto; border:1px solid var(--line); border-radius:8px; background:var(--panel); }
table { width:100%; border-collapse:collapse; min-width:760px; }
th, td { padding:9px 10px; border-bottom:1px solid var(--line); text-align:left; white-space:nowrap; }
th { background:#f9fafb; color:var(--muted); font-size:12px; font-weight:600; }
tr:last-child td { border-bottom:0; }
.num { text-align:right; font-variant-numeric: tabular-nums; }
.ok { color:var(--accent); font-weight:600; }
.warn { color:var(--warn); font-weight:600; }
.bad { color:var(--bad); font-weight:600; }
.empty { color:var(--muted); padding:18px; background:var(--panel); border:1px solid var(--line); border-radius:8px; }
.periods { display:flex; gap:8px; align-items:center; }
.periods label { display:flex; gap:5px; align-items:center; border:1px solid var(--line); border-radius:6px; padding:8px 9px; background:#fff; color:var(--text); font-size:13px; }
.periods input { width:auto; }
.chart { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:12px; margin-bottom:18px; }
.chart-head { display:flex; justify-content:space-between; gap:12px; color:var(--muted); font-size:12px; margin-bottom:6px; }
.chart svg { width:100%; height:220px; display:block; }
.axis { stroke:#d8dee8; stroke-width:1; }
.line { fill:none; stroke:var(--accent); stroke-width:3; stroke-linejoin:round; stroke-linecap:round; }
.dot { fill:var(--accent); }
@media (max-width: 760px) { form, .metrics { grid-template-columns:1fr 1fr; } button { grid-column:1 / -1; } main, header { padding-left:14px; padding-right:14px; } }
</style>
</head>
<body>
<header>
  <h1>QSign Stats</h1>
  <form method="get" action="/stats.html">
    <label>Key<input name="key" value="{{.Key}}" autocomplete="off"></label>
    <label>Days<input name="days" value="{{.Days}}" inputmode="numeric"></label>
    <label>Route<input name="route" value="{{.Route}}" placeholder="/sign"></label>
    <label>UIN<input name="uin" value="{{.UIN}}" inputmode="numeric"></label>
    <label>Version<input name="version" value="{{.Version}}" placeholder="9.1.55"></label>
    <div class="periods">
      <label><input type="radio" name="period" value="24h" {{periodChecked .Period "24h"}}>24h</label>
      <label><input type="radio" name="period" value="7d" {{periodChecked .Period "7d"}}>7d</label>
      <label><input type="radio" name="period" value="30d" {{periodChecked .Period "30d"}}>30d</label>
    </div>
    <button type="submit">刷新</button>
  </form>
</header>
<main>
  <div class="metrics">
    <div class="metric"><span>请求总数</span><b>{{.RequestTotal}}</b></div>
    <div class="metric"><span>总量行数</span><b>{{len .Totals}}</b></div>
    <div class="metric"><span>用户行数</span><b>{{len .Users}}</b></div>
    <div class="metric"><span>会话</span><b>{{.SessionTotal}} / {{.MaxSessionCount}}</b></div>
  </div>
  <section>
    <h2>请求趋势</h2>
    {{if .Trend}}
    <div class="chart">
      <div class="chart-head"><span>{{.Period}}</span><span>峰值 {{.TrendMax}}</span></div>
      <svg viewBox="0 0 1000 240" preserveAspectRatio="none" role="img" aria-label="request trend">
        <line class="axis" x1="30" y1="210" x2="980" y2="210"></line>
        <line class="axis" x1="30" y1="20" x2="30" y2="210"></line>
        <path class="line" d="{{.TrendPath}}"></path>
      </svg>
    </div>
    {{else}}<div class="empty">暂无趋势数据</div>{{end}}
  </section>
  <section>
    <h2>接口总量</h2>
    {{if .Totals}}
    <div class="table-wrap"><table>
      <thead><tr><th>Day</th><th>Route</th><th>Method</th><th>Status</th><th>Code</th><th class="num">Count</th><th class="num">Avg ms</th><th class="num">Max ms</th></tr></thead>
      <tbody>{{range .Totals}}<tr><td>{{.Day}}</td><td>{{.Route}}</td><td>{{.Method}}</td><td class="{{statusClass .Status}}">{{.Status}}</td><td>{{.Code}}</td><td class="num">{{.Count}}</td><td class="num">{{.AvgMS}}</td><td class="num">{{.MaxMS}}</td></tr>{{end}}</tbody>
    </table></div>
    {{else}}<div class="empty">暂无接口统计</div>{{end}}
  </section>
  <section>
    <h2>用户版本明细</h2>
    {{if .Users}}
    <div class="table-wrap"><table>
      <thead><tr><th>Day</th><th>UIN</th><th>Version</th><th>Route</th><th>Method</th><th>Status</th><th>Code</th><th class="num">Count</th><th class="num">Avg ms</th><th class="num">Max ms</th></tr></thead>
      <tbody>{{range .Users}}<tr><td>{{.Day}}</td><td>{{.UIN}}</td><td>{{.Version}}</td><td>{{.Route}}</td><td>{{.Method}}</td><td class="{{statusClass .Status}}">{{.Status}}</td><td>{{.Code}}</td><td class="num">{{.Count}}</td><td class="num">{{.AvgMS}}</td><td class="num">{{.MaxMS}}</td></tr>{{end}}</tbody>
    </table></div>
    {{else}}<div class="empty">暂无用户统计</div>{{end}}
  </section>
</main>
</body>
</html>`))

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
		data.Trend, err = s.Stats.Trend(r.Context(), query)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, response{Code: 500, Msg: "query trend stats failed"})
			return
		}
		data.TrendPath, data.TrendMax = trendPath(data.Trend)
		if s.Sessions != nil {
			if provider, ok := s.Sessions.(SessionStatusProvider); ok {
				status := provider.Status()
				data.SessionTotal = status.Total
				data.MaxSessionCount = status.MaxSessionCount
			}
		}
		data.RequestTotal = s.Stats.RequestTotal()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = statsHTMLTemplate.Execute(w, data)
}

type statsResponseWriter struct {
	http.ResponseWriter
	status int
	code   int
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

func (s *Server) withStats(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s == nil || s.Stats == nil || !s.Stats.Enabled() || (r.URL != nil && r.URL.Path == "/health" && !s.Stats.IncludeHealth()) {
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
		uin, hasUIN := int64Value(values, "uin")
		s.Stats.Record(stats.Record{
			Route:      routeForStats(r2),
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

func statsQuery(values map[string]string) stats.Query {
	q := stats.Query{
		Days:    intValue(values, "days", 1),
		Route:   values["route"],
		Version: values["version"],
		Period:  statsPeriod(values),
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
	if strings.HasPrefix(path, "/api/") {
		path = strings.TrimPrefix(path, "/api")
		if path == "" {
			path = "/"
		}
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
