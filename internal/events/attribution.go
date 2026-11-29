package events

import "time"

// Attribution — на каком основании действие приписывается учётной записи:
// найдена ли сессия (login) с тем же устройством, пользователем и IP, и не
// видна ли одновременная работа этой же учётки с других адресов
// (признак общего пользования или компрометации).
type Attribution struct {
	Level       string    `json:"level"` // session | no_login
	LoginTS     time.Time `json:"login_ts"`
	LoginMethod string    `json:"login_method,omitempty"`
	Conns       int       `json:"conns,omitempty"`
	Concurrent  []string  `json:"concurrent_ips,omitempty"`
	UserIPs     int       `json:"user_ips"` // сколько разных IP у учётки в окне анализа
}

type Attributor struct {
	sessions []Session
	byKey    map[string][]int
	byUser   map[string][]int
	ips      map[string]map[string]bool
}

// NewAttributor строится по событиям в порядке возрастания времени.
func NewAttributor(evs []Event) *Attributor {
	a := &Attributor{sessions: BuildSessions(evs), byKey: map[string][]int{}, byUser: map[string][]int{}, ips: map[string]map[string]bool{}}
	for i, s := range a.sessions {
		if !s.StartUnknown {
			k := s.Device + "|" + s.User + "|" + s.IP
			a.byKey[k] = append(a.byKey[k], i)
		}
		a.byUser[s.User] = append(a.byUser[s.User], i)
	}
	for _, e := range evs {
		if e.IP == "" {
			continue
		}
		m := a.ips[e.User]
		if m == nil {
			m = map[string]bool{}
			a.ips[e.User] = m
		}
		m[e.IP] = true
	}
	return a
}

func (a *Attributor) For(e Event) Attribution {
	res := Attribution{Level: "no_login", UserIPs: len(a.ips[e.User])}
	var best *Session
	for _, i := range a.byKey[e.Device+"|"+e.User+"|"+e.IP] {
		s := &a.sessions[i]
		if e.TS.Before(s.Start) || (!s.Open && e.TS.After(s.End)) {
			continue
		}
		if best == nil || s.Start.After(best.Start) {
			best = s
		}
	}
	if best != nil {
		res.Level, res.LoginTS, res.LoginMethod, res.Conns = "session", best.Start, best.Method, best.Logins
	}
	seen := map[string]bool{}
	for _, i := range a.byUser[e.User] {
		s := a.sessions[i]
		if s.IP == e.IP || s.StartUnknown || e.TS.Before(s.Start) || (!s.Open && e.TS.After(s.End)) {
			continue
		}
		if !seen[s.IP] {
			seen[s.IP] = true
			res.Concurrent = append(res.Concurrent, s.IP)
		}
	}
	return res
}
