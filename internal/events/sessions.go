package events

import (
	"sort"
	"time"
)

// Session — сессия администратора на устройстве.
//
// Winbox открывает несколько соединений на один вход (в логе 3–4 строки
// "logged in" подряд и столько же "logged out"), поэтому считаем соединения:
// сессия открывается первым login и закрывается, когда число открытых
// соединений дошло до нуля. Лишние logout сразу после закрытия — дубли.
type Session struct {
	Device       string    `json:"dev"`
	User         string    `json:"user"`
	IP           string    `json:"ip"`
	Method       string    `json:"method"`
	Start        time.Time `json:"start"`
	End          time.Time `json:"end"`
	Open         bool      `json:"open"`          // нет logout в логах
	StartUnknown bool      `json:"start_unknown"` // есть logout без login (вход был до начала сбора)
	Logins       int       `json:"logins"`        // число соединений
	Changes      int       `json:"changes"`
	HighRisk     int       `json:"high_risk"`
	MaxRisk      string    `json:"max_risk"`
}

// BuildSessions принимает события в порядке возрастания времени.
func BuildSessions(evs []Event) []Session {
	type st struct {
		cur       *Session
		open      int
		lastClose time.Time
	}
	states := map[string]*st{}
	var out []*Session

	for _, e := range evs {
		if e.Kind != KindLogin && e.Kind != KindLogout {
			continue
		}
		key := e.Device + "|" + e.User + "|" + e.IP + "|" + e.Method
		s := states[key]
		if s == nil {
			s = &st{}
			states[key] = s
		}
		switch e.Kind {
		case KindLogin:
			if s.cur == nil {
				s.cur = &Session{Device: e.Device, User: e.User, IP: e.IP, Method: e.Method, Start: e.TS}
				out = append(out, s.cur)
			}
			s.cur.Logins++
			s.open++
		case KindLogout:
			switch {
			case s.cur != nil:
				s.open--
				if s.open <= 0 {
					s.cur.End = e.TS
					s.cur, s.open, s.lastClose = nil, 0, e.TS
				}
			case !s.lastClose.IsZero() && e.TS.Sub(s.lastClose) <= 10*time.Second:
				// дубль logout от того же закрытия
			default:
				out = append(out, &Session{Device: e.Device, User: e.User, IP: e.IP, Method: e.Method,
					Start: e.TS, End: e.TS, StartUnknown: true})
				s.lastClose = e.TS
			}
		}
	}
	for _, s := range states {
		if s.cur != nil {
			s.cur.Open = true
		}
	}

	// Привязка изменений к сессиям (по устройству, пользователю и IP).
	// Индекс по ключу: иначе O(изменения × сессии) на длинных периодах.
	byKey := map[string][]*Session{}
	for _, s := range out {
		if !s.StartUnknown {
			k := s.Device + "|" + s.User + "|" + s.IP
			byKey[k] = append(byKey[k], s)
		}
	}
	for _, e := range evs {
		if e.Kind != KindChange {
			continue
		}
		var best *Session
		for _, s := range byKey[e.Device+"|"+e.User+"|"+e.IP] {
			if e.TS.Before(s.Start) || (!s.Open && e.TS.After(s.End)) {
				continue
			}
			if best == nil || s.Start.After(best.Start) {
				best = s
			}
		}
		if best != nil {
			best.Changes++
			if e.Risk == "high" {
				best.HighRisk++
			}
			if RiskRank(e.Risk) > RiskRank(best.MaxRisk) {
				best.MaxRisk = e.Risk
			}
		}
	}

	res := make([]Session, len(out))
	for i, s := range out {
		res[i] = *s
	}
	sort.SliceStable(res, func(i, j int) bool { return res[i].Start.Before(res[j].Start) })
	return res
}

// Admin — сводка по пользователю за период.
type Admin struct {
	User     string    `json:"user"`
	Sessions int       `json:"sessions"`
	Logins   int       `json:"logins"`
	Failures int       `json:"failures"`
	Changes  int       `json:"changes"`
	HighRisk int       `json:"high_risk"`
	Devices  []string  `json:"devices"`
	IPs      []string  `json:"ips"`
	LastSeen time.Time `json:"last_seen"`
}

func Summarize(evs []Event, sessions []Session) []Admin {
	by := map[string]*Admin{}
	devs := map[string]map[string]bool{}
	ips := map[string]map[string]bool{}
	get := func(u string) *Admin {
		a := by[u]
		if a == nil {
			a = &Admin{User: u}
			by[u] = a
			devs[u], ips[u] = map[string]bool{}, map[string]bool{}
		}
		return a
	}
	for _, e := range evs {
		a := get(e.User)
		switch e.Kind {
		case KindLogin:
			a.Logins++
		case KindFailure:
			a.Failures++
		case KindChange:
			a.Changes++
			if e.Risk == "high" {
				a.HighRisk++
			}
		}
		devs[e.User][e.Device] = true
		if e.IP != "" {
			ips[e.User][e.IP] = true
		}
		if e.TS.After(a.LastSeen) {
			a.LastSeen = e.TS
		}
	}
	for _, s := range sessions {
		get(s.User).Sessions++
	}
	out := make([]Admin, 0, len(by))
	for u, a := range by {
		for d := range devs[u] {
			a.Devices = append(a.Devices, d)
		}
		for ip := range ips[u] {
			a.IPs = append(a.IPs, ip)
		}
		sort.Strings(a.Devices)
		sort.Strings(a.IPs)
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}
