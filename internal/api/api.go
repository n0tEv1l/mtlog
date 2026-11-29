// Package api — HTTP API и встроенный веб-интерфейс.
package api

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mtlog/internal/assist"
	"mtlog/internal/auth"
	"mtlog/internal/events"
	"mtlog/internal/hub"
	"mtlog/internal/llmsetup"
	"mtlog/internal/model"
	"mtlog/internal/registry"
	"mtlog/internal/seal"
	"mtlog/internal/store"
	"mtlog/internal/syslog"
)

//go:embed web
var webFS embed.FS

type Server struct {
	Reg       *registry.Registry
	St        *store.Store
	Ev        *events.Store
	Hub       *hub.Hub
	Started   time.Time
	Retention int
	LLM       *assist.Client // адрес меняется на лету; пустой = модель не подключена
	LLMM      *llmsetup.Manager
	LogsDir   string
	SealKey   []byte
	Auth      *auth.Manager // мастер-пароль; nil = без авторизации
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/devices", s.devices)
	mux.HandleFunc("PUT /api/devices/{id}", s.updateDevice)
	mux.HandleFunc("DELETE /api/devices/{id}", s.deleteDevice)
	mux.HandleFunc("GET /api/events", s.events)
	mux.HandleFunc("GET /api/investigate", s.investigate)
	mux.HandleFunc("GET /api/evidence", s.evidence)
	mux.HandleFunc("GET /api/alerts", s.alerts)
	mux.HandleFunc("GET /api/seal/verify", s.sealVerify)
	mux.HandleFunc("POST /api/ask", s.ask)
	mux.HandleFunc("GET /api/llm", s.llmStatus)
	mux.HandleFunc("POST /api/llm/install", s.llmInstall)
	mux.HandleFunc("POST /api/llm/cancel", s.llmCancel)
	mux.HandleFunc("POST /api/llm/start", s.llmStart)
	mux.HandleFunc("POST /api/llm/stop", s.llmStop)
	mux.HandleFunc("POST /api/llm/config", s.llmConfig)
	mux.HandleFunc("DELETE /api/llm/models/{file}", s.llmDelete)
	mux.HandleFunc("GET /api/sessions", s.sessions)
	mux.HandleFunc("GET /api/users", s.users)
	mux.HandleFunc("GET /api/logs", s.logs)
	mux.HandleFunc("GET /api/live", s.live)
	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/gaps", s.gaps)
	mux.HandleFunc("GET /api/dashboard", s.dashboard)
	mux.HandleFunc("GET /api/auth", s.authStatus)
	mux.HandleFunc("POST /api/auth/setup", s.authSetup)
	mux.HandleFunc("POST /api/auth/login", s.authLogin)
	mux.HandleFunc("POST /api/auth/password", s.authPassword)
	mux.HandleFunc("POST /api/auth/logout", s.authLogout)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		b, _ := webFS.ReadFile("web/index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(b)
	})
	return s.withAuth(mux)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

// ---------- устройства ----------

type deviceOut struct {
	registry.Device
	Online bool `json:"online"`
}

func (s *Server) devices(w http.ResponseWriter, r *http.Request) {
	list := s.Reg.List()
	out := make([]deviceOut, len(list))
	for i, d := range list {
		out[i] = deviceOut{d, time.Since(d.LastSeen) < 5*time.Minute}
	}
	writeJSON(w, out)
}

func (s *Server) updateDevice(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name  *string `json:"name"`
		Group *string `json:"group"`
		Known *bool   `json:"known"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	d, ok := s.Reg.Update(r.PathValue("id"), body.Name, body.Group, body.Known)
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, d)
}

// ---------- логи ----------

type entryOut struct {
	TS     string `json:"ts"`
	Dev    string `json:"dev"`
	Name   string `json:"name"`
	Sev    int    `json:"sev"`
	Host   string `json:"host,omitempty"`
	Topics string `json:"topics,omitempty"`
	Msg    string `json:"msg"`
	Raw    string `json:"raw"`
}

func (s *Server) names() map[string]string {
	m := map[string]string{}
	for _, d := range s.Reg.List() {
		m[d.ID] = d.Name
	}
	return m
}

func toOut(e model.Entry, names map[string]string) entryOut {
	p := syslog.Parse(e.Raw)
	n := names[e.Device]
	if n == "" {
		n = e.Device
	}
	return entryOut{TS: e.TS.Format(time.RFC3339Nano), Dev: e.Device, Name: n, Sev: e.Sev,
		Host: p.Host, Topics: p.Topics, Msg: p.Msg, Raw: e.Raw}
}

func parseDur(s string) (time.Duration, bool) {
	if s == "" {
		return 0, false
	}
	mult := map[byte]time.Duration{'d': 24 * time.Hour, 'w': 7 * 24 * time.Hour}
	if m, ok := mult[s[len(s)-1]]; ok {
		n, err := strconv.Atoi(s[:len(s)-1])
		return time.Duration(n) * m, err == nil && n > 0
	}
	d, err := time.ParseDuration(s)
	return d, err == nil && d > 0
}

func devList(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func maxSev(v string) int {
	if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 7 {
		return n
	}
	return 7
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	now := time.Now()
	q := store.Query{
		Devices: devList(v.Get("dev")),
		Text:    v.Get("q"),
		MaxSev:  maxSev(v.Get("sev")),
		To:      now.Add(time.Minute),
		From:    now.Add(-24 * time.Hour),
	}
	if d, ok := parseDur(v.Get("range")); ok {
		q.From = now.Add(-d)
	}
	if t, err := time.Parse(time.RFC3339Nano, v.Get("from")); err == nil {
		q.From = t
	}
	if t, err := time.Parse(time.RFC3339Nano, v.Get("to")); err == nil {
		q.To = t
	}
	if t, err := time.Parse(time.RFC3339Nano, v.Get("before")); err == nil && t.Before(q.To) {
		q.To = t
	}
	if n, err := strconv.Atoi(v.Get("limit")); err == nil {
		q.Limit = n
	}
	res, err := s.St.Query(q)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	names := s.names()
	out := make([]entryOut, len(res))
	for i, e := range res {
		out[i] = toOut(e, names)
	}
	next := ""
	lim := q.Limit
	if lim <= 0 {
		lim = 500
	}
	if len(res) >= lim && len(res) > 0 {
		next = res[len(res)-1].TS.Format(time.RFC3339Nano)
	}
	writeJSON(w, map[string]any{"entries": out, "next": next})
}

func (s *Server) live(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	v := r.URL.Query()
	want := map[string]bool{}
	for _, d := range devList(v.Get("dev")) {
		want[d] = true
	}
	sev := maxSev(v.Get("sev"))
	text := strings.ToLower(v.Get("q"))

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	ch := s.Hub.Subscribe()
	defer s.Hub.Unsubscribe(ch)
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	fmt.Fprint(w, ": ok\n\n")
	fl.Flush()
	names := s.names()
	refresh := time.Now()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case e := <-ch:
			if len(want) > 0 && !want[e.Device] {
				continue
			}
			if e.Sev >= 0 && e.Sev > sev {
				continue
			}
			if text != "" && !strings.Contains(strings.ToLower(e.Raw), text) {
				continue
			}
			if time.Since(refresh) > 30*time.Second {
				names, refresh = s.names(), time.Now()
			}
			b, _ := json.Marshal(toOut(e, names))
			fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		}
	}
}

// ---------- статистика и пропуски ----------

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	st := s.St.Stats()
	bytes, days := s.St.Usage()
	devs := s.Reg.List()
	online := 0
	for _, d := range devs {
		if time.Since(d.LastSeen) < 5*time.Minute {
			online++
		}
	}
	var head any
	if h, ok := seal.HeadOf(s.LogsDir); ok {
		head = h
	}
	writeJSON(w, map[string]any{
		"seal_head": head, "llm": s.LLM.Configured(),
		"written": st.Written, "dropped": st.Dropped, "write_errors": st.WriteErrors,
		"queue": st.QueueLen, "rejected_unknown": s.Reg.Rejected(),
		"disk_bytes": bytes, "days": days, "retention_days": s.Retention,
		"devices": len(devs), "online": online,
		"uptime_sec": int(time.Since(s.Started).Seconds()),
	})
}

func (s *Server) gaps(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	d, ok := parseDur(r.URL.Query().Get("range"))
	if !ok {
		d = 7 * 24 * time.Hour
	}
	type g struct {
		From string `json:"from"`
		To   string `json:"to"`
		Sec  int    `json:"sec"`
	}
	out := []g{}
	for _, x := range s.St.Gaps(now.Add(-d), now, 45*time.Second) {
		out = append(out, g{x.From.Format(time.RFC3339), x.To.Format(time.RFC3339), int(x.To.Sub(x.From).Seconds())})
	}
	writeJSON(w, out)
}

// ---------- удаление устройства ----------

func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	removed := 0
	if r.URL.Query().Get("purge") == "1" {
		removed = s.St.PurgeDevice(id)
		s.Ev.PurgeDevice(id)
	}
	if !s.Reg.Delete(id) {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, map[string]any{"removed_files": removed})
}

// ---------- события, сессии, пользователи ----------

func (s *Server) period(r *http.Request) (from, to time.Time) {
	v := r.URL.Query()
	now := time.Now()
	to = now.Add(time.Minute)
	from = now.Add(-24 * time.Hour)
	if d, ok := parseDur(v.Get("range")); ok {
		from = now.Add(-d)
	}
	if t, err := time.Parse(time.RFC3339Nano, v.Get("from")); err == nil {
		from = t
	}
	if t, err := time.Parse(time.RFC3339Nano, v.Get("to")); err == nil {
		to = t
	}
	if t, err := time.Parse(time.RFC3339Nano, v.Get("before")); err == nil && t.Before(to) {
		to = t
	}
	return
}

type eventOut struct {
	events.Event
	Name string `json:"name"`
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	if v.Get("ids") != "" {
		s.eventsByIDs(w, r)
		return
	}
	from, to := s.period(r)
	q := events.Query{
		Devices: devList(v.Get("dev")), User: v.Get("user"), Kinds: devList(v.Get("kind")),
		MinRisk: v.Get("risk"), From: from, To: to,
	}
	if n, err := strconv.Atoi(v.Get("limit")); err == nil {
		q.Limit = n
	}
	res := s.Ev.Query(q)
	names := s.names()
	out := make([]eventOut, len(res))
	for i, e := range res {
		n := names[e.Device]
		if n == "" {
			n = e.Device
		}
		out[i] = eventOut{e, n}
	}
	writeJSON(w, map[string]any{"events": out})
}

type sessionOut struct {
	events.Session
	Name string `json:"name"`
}

func (s *Server) sessions(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	from, to := s.period(r)
	evs := s.Ev.Load(devList(v.Get("dev")), from, to)
	all := events.BuildSessions(evs)
	user := v.Get("user")
	names := s.names()
	out := []sessionOut{}
	for i := len(all) - 1; i >= 0; i-- { // новые сверху
		if user != "" && all[i].User != user {
			continue
		}
		n := names[all[i].Device]
		if n == "" {
			n = all[i].Device
		}
		out = append(out, sessionOut{all[i], n})
	}
	writeJSON(w, map[string]any{"sessions": out})
}

type userOut struct {
	events.Admin
	DeviceNames []string `json:"device_names"`
}

func (s *Server) users(w http.ResponseWriter, r *http.Request) {
	from, to := s.period(r)
	evs := s.Ev.Load(devList(r.URL.Query().Get("dev")), from, to)
	list := events.Summarize(evs, events.BuildSessions(evs))
	names := s.names()
	out := make([]userOut, len(list))
	for i, a := range list {
		out[i] = userOut{Admin: a}
		for _, d := range a.Devices {
			n := names[d]
			if n == "" {
				n = d
			}
			out[i].DeviceNames = append(out[i].DeviceNames, n)
		}
	}
	writeJSON(w, map[string]any{"users": out})
}
