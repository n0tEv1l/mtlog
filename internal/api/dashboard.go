package api

import (
	"net/http"
	"sort"
	"time"

	"mtlog/internal/detect"
	"mtlog/internal/events"
	"mtlog/internal/seal"
	"mtlog/internal/store"
	"mtlog/internal/syslog"
)

type dashGap struct {
	From string `json:"from"`
	To   string `json:"to"`
	Sec  int    `json:"sec"`
}

type dashCrit struct {
	TS   string `json:"ts"`
	Name string `json:"name"`
	Sev  int    `json:"sev"`
	Msg  string `json:"msg"`
	Raw  string `json:"raw"`
}

type dashDevCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// dashboard — сводка для главной вкладки: состояние сбора, потери связи и
// критические записи журнала. Дублирует часть подвала и вкладки
// «Пользователи», но в одном месте и с акцентом на инциденты.
func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	d, ok := parseDur(r.URL.Query().Get("range"))
	if !ok {
		d = 7 * 24 * time.Hour
	}
	from := now.Add(-d)
	devs := devList(r.URL.Query().Get("dev"))

	st := s.St.Stats()
	bytes, days := s.St.Usage()
	list := s.Reg.List()
	online := 0
	for _, x := range list {
		if time.Since(x.LastSeen) < 5*time.Minute {
			online++
		}
	}

	gaps := []dashGap{}
	gapSec := 0
	for _, x := range s.St.Gaps(from, now, 45*time.Second) {
		sec := int(x.To.Sub(x.From).Seconds())
		gapSec += sec
		if len(gaps) < 200 {
			gaps = append(gaps, dashGap{x.From.Format(time.RFC3339), x.To.Format(time.RFC3339), sec})
		}
	}

	// Критические записи: syslog severity 0..2 (emerg/alert/crit).
	// Проход по сырым логам дорогой, поэтому для периодов больше 7 дней
	// смотрим только последнюю неделю — для инцидентов этого достаточно.
	critFrom := from
	if d > 7*24*time.Hour {
		critFrom = now.Add(-7 * 24 * time.Hour)
	}
	crit, err := s.St.Query(store.Query{
		Devices: devs, MaxSev: 2, From: critFrom, To: now.Add(time.Minute), Limit: 5000,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	names := s.names()
	byDev := map[string]int{}
	items := []dashCrit{}
	for _, e := range crit {
		if e.Sev < 0 || e.Sev > 2 { // неизвестная важность не считается критической
			continue
		}
		byDev[e.Device]++
		if len(items) < 50 {
			p := syslog.Parse(e.Raw)
			items = append(items, dashCrit{
				TS: e.TS.Format(time.RFC3339Nano), Name: s.devName(names, e.Device),
				Sev: e.Sev, Msg: p.Msg, Raw: e.Raw,
			})
		}
	}
	critTotal := 0
	for _, n := range byDev {
		critTotal += n
	}
	critDevs := make([]dashDevCount, 0, len(byDev))
	for id, n := range byDev {
		critDevs = append(critDevs, dashDevCount{Name: s.devName(names, id), Count: n})
	}
	sort.Slice(critDevs, func(i, j int) bool {
		if critDevs[i].Count != critDevs[j].Count {
			return critDevs[i].Count > critDevs[j].Count
		}
		return critDevs[i].Name < critDevs[j].Name
	})

	evs := s.Ev.Load(devs, from, now.Add(time.Minute))
	failures, highRisk := 0, 0
	for _, e := range evs {
		switch {
		case e.Kind == events.KindFailure:
			failures++
		case e.Kind == events.KindChange && e.Risk == "high":
			highRisk++
		}
	}
	users := events.Summarize(evs, nil)

	// Отклонения от нормы: раньше это была отдельная вкладка «Оповещения»,
	// теперь — короткая сводка на дашборде (норма строится по 30 дням до периода).
	hist := s.Ev.Load(devs, from.AddDate(0, 0, -30), from)
	alerts := detect.Run(hist, evs, time.Local)
	alertItems := []alertOut{}
	for _, a := range alerts {
		if len(alertItems) >= 8 {
			break
		}
		alertItems = append(alertItems, alertOut{a, s.devName(names, a.Device)})
	}

	var head any
	if h, ok := seal.HeadOf(s.LogsDir); ok {
		head = h
	}

	writeJSON(w, map[string]any{
		"stats": map[string]any{
			"devices": len(list), "online": online,
			"written": st.Written, "dropped": st.Dropped, "write_errors": st.WriteErrors,
			"queue": st.QueueLen, "rejected_unknown": s.Reg.Rejected(),
			"disk_bytes": bytes, "days": days, "retention_days": s.Retention,
			"uptime_sec": int(time.Since(s.Started).Seconds()),
			"llm":        s.LLM.Configured(),
		},
		"seal_head": head,
		"gaps":      gaps,
		"gap_sec":   gapSec,
		"critical": map[string]any{
			"total": critTotal, "by_device": critDevs, "items": items,
			"from": critFrom.Format(time.RFC3339), "capped": critFrom.After(from),
		},
		"failures":  failures,
		"high_risk": highRisk,
		"users":     len(users),
		"alerts": map[string]any{
			"total": len(alerts), "items": alertItems, "history_events": len(hist),
		},
	})
}
