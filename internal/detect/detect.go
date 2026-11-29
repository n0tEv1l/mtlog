// Package detect — профиль «нормы» администратора и детекторы отклонений.
//
// Всё детерминированное: норма строится по истории (HistoryDays до анализируемого
// периода), отклонения — правила и счётчики. LLM лишь объясняет найденное.
package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"mtlog/internal/events"
)

type Alert struct {
	Kind     string    `json:"kind"`
	Severity string    `json:"severity"` // high | medium | low
	User     string    `json:"user"`
	Device   string    `json:"dev,omitempty"`
	IP       string    `json:"ip,omitempty"`
	TS       time.Time `json:"ts"`
	Title    string    `json:"title"`
	Detail   string    `json:"detail"`
	EventIDs []string  `json:"event_ids,omitempty"`
}

type profile struct {
	events, logins int
	hours          [24]int
	ips, devs      map[string]bool
	cats           map[string]bool
}

func newProfile() *profile {
	return &profile{ips: map[string]bool{}, devs: map[string]bool{}, cats: map[string]bool{}}
}

type cluster struct{ from, to int }

// clusters находит группы подряд идущих событий: >= n штук в пределах win.
func clusters(ts []time.Time, win time.Duration, n int) []cluster {
	var out []cluster
	for i := 0; i < len(ts); {
		j := i
		for j+1 < len(ts) && ts[j+1].Sub(ts[i]) <= win {
			j++
		}
		if j-i+1 >= n {
			out = append(out, cluster{i, j})
			i = j + 1
		} else {
			i++
		}
	}
	return out
}

func ids(evs []events.Event, max int) []string {
	var out []string
	for i, e := range evs {
		if i >= max {
			break
		}
		out = append(out, e.ID)
	}
	return out
}

func times(evs []events.Event) []time.Time {
	t := make([]time.Time, len(evs))
	for i, e := range evs {
		t[i] = e.TS
	}
	return t
}

// Run: hist — события до периода (для нормы), win — анализируемый период. Оба по возрастанию времени.
func Run(hist, win []events.Event, loc *time.Location) []Alert {
	return run(hist, win, nil, loc)
}

// RunWithCrit — то же, но дополнительно по критическим строкам журнала
// (перезагрузки, падение интерфейсов, остановка HotSpot и т.п.).
func RunWithCrit(hist, win []events.Event, crit []events.CritLine, loc *time.Location) []Alert {
	return run(hist, win, crit, loc)
}

func run(hist, win []events.Event, crit []events.CritLine, loc *time.Location) []Alert {
	if loc == nil {
		loc = time.Local
	}
	var out []Alert
	add := func(a Alert) { out = append(out, a) }

	profs := map[string]*profile{}
	for _, e := range hist {
		p := profs[e.User]
		if p == nil {
			p = newProfile()
			profs[e.User] = p
		}
		p.events++
		if e.IP != "" {
			p.ips[e.IP] = true
		}
		p.devs[e.Device] = true
		if e.Kind == events.KindLogin {
			p.logins++
			p.hours[e.TS.In(loc).Hour()]++
		}
		if e.Kind == events.KindChange && e.Category != "" {
			p.cats[e.Category] = true
		}
	}

	if len(hist) == 0 && len(win) > 0 {
		add(Alert{Kind: "no_history", Severity: "low", TS: win[0].TS, Title: "Нет истории для построения нормы",
			Detail: "До анализируемого периода нет событий, поэтому отклонения от нормы (новый IP, нетипичное время и т.п.) не оцениваются. Сработают только абсолютные правила."})
	} else {
		seen := map[string]bool{}
		ipAlert := map[string]int{}
		for _, e := range win {
			p := profs[e.User]
			once := func(k string) bool {
				if seen[k] {
					return false
				}
				seen[k] = true
				return true
			}
			if p == nil || p.events == 0 {
				if once("nu|" + e.User) {
					add(Alert{Kind: "new_user", Severity: "medium", User: e.User, Device: e.Device, IP: e.IP, TS: e.TS,
						Title:  "Учётная запись без истории",
						Detail: fmt.Sprintf("«%s» раньше не встречалась в журнале (первое событие: %s).", e.User, e.Kind), EventIDs: []string{e.ID}})
				}
				continue
			}
			if e.IP != "" && !p.ips[e.IP] {
				k := "ip|" + e.User + "|" + e.IP
				if idx, ok := ipAlert[k]; ok {
					// рискованное действие с нового адреса повышает важность уже созданного оповещения
					if e.Risk == "high" {
						out[idx].Severity = "high"
						if len(out[idx].EventIDs) < 8 {
							out[idx].EventIDs = append(out[idx].EventIDs, e.ID)
						}
					}
				} else {
					sev := "medium"
					if e.Risk == "high" {
						sev = "high"
					}
					ipAlert[k] = len(out)
					add(Alert{Kind: "new_ip", Severity: sev, User: e.User, Device: e.Device, IP: e.IP, TS: e.TS,
						Title:  "Новый IP-адрес для учётной записи",
						Detail: fmt.Sprintf("«%s» ранее не заходила с %s (известных адресов: %d).", e.User, e.IP, len(p.ips)), EventIDs: []string{e.ID}})
				}
			}
			if !p.devs[e.Device] && once("dv|"+e.User+"|"+e.Device) {
				add(Alert{Kind: "new_device", Severity: "medium", User: e.User, Device: e.Device, IP: e.IP, TS: e.TS,
					Title:  "Работа на устройстве, где учётка раньше не была",
					Detail: fmt.Sprintf("«%s» ранее действовала на %d устройствах, это устройство среди них не встречалось.", e.User, len(p.devs)), EventIDs: []string{e.ID}})
			}
			if e.Kind == events.KindLogin && p.logins >= 20 {
				h := e.TS.In(loc).Hour()
				if p.hours[h]*100/p.logins < 3 && once(fmt.Sprintf("oh|%s|%s|%d", e.User, e.TS.In(loc).Format("2006-01-02"), h)) {
					add(Alert{Kind: "off_hours", Severity: "medium", User: e.User, Device: e.Device, IP: e.IP, TS: e.TS,
						Title:  "Вход в нетипичное время",
						Detail: fmt.Sprintf("«%s» вошла с %02d:00 до %02d:59, на этот час приходится менее 3%% её обычных входов.", e.User, h, h), EventIDs: []string{e.ID}})
				}
			}
			if e.Kind == events.KindChange && e.Risk == "high" && p.events >= 5 && !p.cats[e.Category] && once("cat|"+e.User+"|"+e.Category) {
				add(Alert{Kind: "new_category", Severity: "medium", User: e.User, Device: e.Device, IP: e.IP, TS: e.TS,
					Title:  "Рискованное изменение нового для учётки типа",
					Detail: fmt.Sprintf("«%s» раньше не меняла раздел «%s» (%s).", e.User, e.Category, e.Cmd), EventIDs: []string{e.ID}})
			}
		}
	}

	// --- подбор пароля: по IP и по имени учётки
	byIP, byUser := map[string][]events.Event{}, map[string][]events.Event{}
	var logins []events.Event
	for _, e := range win {
		switch e.Kind {
		case events.KindFailure:
			byIP[e.IP] = append(byIP[e.IP], e)
			byUser[e.User] = append(byUser[e.User], e)
		case events.KindLogin:
			logins = append(logins, e)
		}
	}
	for ip, fs := range byIP {
		for _, c := range clusters(times(fs), 10*time.Minute, 5) {
			part := fs[c.from : c.to+1]
			last := part[len(part)-1]
			sev := "medium"
			if len(part) >= 10 {
				sev = "high"
			}
			a := Alert{Kind: "failure_burst", Severity: sev, IP: ip, TS: last.TS, Device: last.Device, User: last.User,
				Title:    "Серия неудачных входов с одного адреса",
				Detail:   fmt.Sprintf("%d неудачных входов с %s за %s.", len(part), ip, last.TS.Sub(part[0].TS).Round(time.Second)),
				EventIDs: ids(part, 8)}
			for _, l := range logins {
				if l.IP == ip && l.TS.After(last.TS) && l.TS.Sub(last.TS) <= 30*time.Minute {
					a.Kind, a.Severity, a.User = "failure_then_success", "high", l.User
					a.Title = "Подбор пароля закончился успешным входом"
					a.Detail += fmt.Sprintf(" Затем успешный вход «%s» с того же адреса.", l.User)
					a.EventIDs = append(a.EventIDs, l.ID)
					break
				}
			}
			add(a)
		}
	}
	for u, fs := range byUser {
		for _, c := range clusters(times(fs), 10*time.Minute, 5) {
			part := fs[c.from : c.to+1]
			add(Alert{Kind: "failure_burst_user", Severity: "medium", User: u, TS: part[len(part)-1].TS, Device: part[0].Device,
				Title:    "Серия неудачных входов под одним именем",
				Detail:   fmt.Sprintf("%d неудачных входов под именем «%s» за 10 минут.", len(part), u),
				EventIDs: ids(part, 8)})
		}
	}

	// --- всплески изменений и подрыв журналирования
	chBy, hiBy := map[string][]events.Event{}, map[string][]events.Event{}
	for _, e := range win {
		if e.Kind != events.KindChange {
			continue
		}
		chBy[e.User] = append(chBy[e.User], e)
		if e.Risk == "high" {
			hiBy[e.User] = append(hiBy[e.User], e)
		}
		cmd := strings.ToLower(e.Cmd)
		if e.Category == "Логирование" && (e.Verb == "removed" || strings.Contains(cmd, "disabled=yes") || strings.Contains(cmd, " remove ") || strings.Contains(cmd, " disable ")) {
			add(Alert{Kind: "logging_tamper", Severity: "high", User: e.User, Device: e.Device, IP: e.IP, TS: e.TS,
				Title: "Отключено или удалено правило журналирования", Detail: e.Cmd, EventIDs: []string{e.ID}})
		}
	}
	for u, cs := range hiBy {
		for _, c := range clusters(times(cs), 10*time.Minute, 10) {
			part := cs[c.from : c.to+1]
			add(Alert{Kind: "high_risk_burst", Severity: "high", User: u, Device: part[0].Device, TS: part[len(part)-1].TS,
				Title:    "Много рискованных изменений подряд",
				Detail:   fmt.Sprintf("%d изменений высокого риска под «%s» за 10 минут.", len(part), u),
				EventIDs: ids(part, 8)})
		}
	}
	for u, cs := range chBy {
		for _, c := range clusters(times(cs), 10*time.Minute, 20) {
			part := cs[c.from : c.to+1]
			add(Alert{Kind: "change_burst", Severity: "medium", User: u, Device: part[0].Device, TS: part[len(part)-1].TS,
				Title:    "Всплеск изменений конфигурации",
				Detail:   fmt.Sprintf("%d изменений под «%s» за 10 минут.", len(part), u),
				EventIDs: ids(part, 8)})
		}
	}

	// --- одна учётка одновременно с разных адресов
	ss := events.BuildSessions(win)
	byU := map[string][]events.Session{}
	for _, s := range ss {
		if !s.StartUnknown {
			byU[s.User] = append(byU[s.User], s)
		}
	}
	for u, list := range byU {
		pairs := map[string]bool{}
		for i := range list {
			for j := i + 1; j < len(list); j++ {
				a, b := list[i], list[j]
				endA := a.End
				if a.Open {
					endA = time.Now()
				}
				if a.IP == b.IP || b.Start.After(endA) {
					continue
				}
				k := u + "|" + a.IP + "|" + b.IP
				if pairs[k] {
					continue
				}
				pairs[k] = true
				add(Alert{Kind: "concurrent_ips", Severity: "medium", User: u, IP: b.IP, Device: b.Device, TS: b.Start,
					Title:  "Одна учётная запись одновременно с разных адресов",
					Detail: fmt.Sprintf("«%s» одновременно работала с %s (с %s) и с %s (с %s): возможна общая учётка или компрометация.", u, a.IP, a.Start.In(loc).Format("02.01 15:04"), b.IP, b.Start.In(loc).Format("02.01 15:04"))})
			}
		}
	}

	// --- изменения без найденного входа
	all := append(append([]events.Event{}, hist...), win...)
	att := events.NewAttributor(all)
	noLogin := map[string][]events.Event{}
	for _, e := range win {
		if e.Kind == events.KindChange && att.For(e).Level == "no_login" {
			noLogin[e.User] = append(noLogin[e.User], e)
		}
	}
	for u, es := range noLogin {
		add(Alert{Kind: "no_login_changes", Severity: "low", User: u, TS: es[len(es)-1].TS, Device: es[0].Device,
			Title:    "Изменения без найденной записи о входе",
			Detail:   fmt.Sprintf("%d изменений под «%s», для которых в журнале нет входа с тем же устройством и IP: вход мог быть до начала сбора логов либо через канал без записи о входе.", len(es), u),
			EventIDs: ids(es, 8)})
	}

	// --- критичные строки журнала: перезагрузки, падение интерфейсов, остановка HotSpot
	out = append(out, critAlerts(win, crit, loc)...)

	rank := map[string]int{"high": 3, "medium": 2, "low": 1}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Severity] != rank[out[j].Severity] {
			return rank[out[i].Severity] > rank[out[j].Severity]
		}
		return out[i].TS.After(out[j].TS)
	})
	return out
}

// ---------- детекторы по критическим строкам журнала ----------

type critRule struct {
	kind, sev, title string
	pat              *regexp.Regexp
	neg              *regexp.Regexp // если совпало — правило не срабатывает
}

var critRules []critRule

func mkCrit(kind, sev, title, pat string, neg ...string) {
	r := critRule{kind: kind, sev: sev, title: title, pat: regexp.MustCompile(`(?i)` + pat)}
	if len(neg) > 0 {
		r.neg = regexp.MustCompile(`(?i)` + strings.Join(neg, "|"))
	}
	critRules = append(critRules, r)
}

func init() {
	mkCrit("device_reboot", "high", "Перезагрузка устройства",
		`system started after unexpected reboot|routerboot|mikrotik is starting|version booting`)
	mkCrit("hotspot_down", "high", "HotSpot остановлен или выключен",
		`hotspot.*(stopped|disabled|closed|removed)|hotspot server .* (stopped|disabled)`,
		`started|enabled|listening`)
	mkCrit("interface_down", "medium", "Интерфейс упал / линия потеряна",
		`interface .* (changed to state down|lost link)|(\beht?er[0-9./]+\b|wlan[0-9./]+|sfp[0-9./]+).* (link down|no longer exists)|watchdog.*timeout`)
	mkCrit("log_service_stopped", "high", "Отключена отправка журналов (syslog)",
		`(remote logging|syslog).*(stopped|failed|error|unreachable)|could not send.*log`)
	mkCrit("auth_server_down", "medium", "Сервер авторизации недоступен",
		`(radius|eap).*(timeout|no response|unreachable|failure)`)
	mkCrit("clock_change", "medium", "Сдвиг системного времени",
		`time .* (jumped|changed)|clock was set`)
	mkCrit("factory_reset", "high", "Признаки сброса конфигурации",
		`configuration (was )?reset|factory(default)? configuration`)
	mkCrit("critical_error", "medium", "Критическая ошибка системы",
		`out of memory|disk (is )?(full|error)|filesystem.*corrupt|kernel panic`)
}

// critAlerts группирует совпадения правил по устройству (серия за 10 минут = одно оповещение).
func critAlerts(win []events.Event, crit []events.CritLine, loc *time.Location) []Alert {
	if len(crit) == 0 {
		return nil
	}
	var out []Alert
	for _, r := range critRules {
		type grp struct {
			dev   string
			lines []events.CritLine
		}
		byDev := map[string][]events.CritLine{}
		for _, c := range crit {
			msg := c.Msg + " " + c.Raw
			if !r.pat.MatchString(msg) || (r.neg != nil && r.neg.MatchString(msg)) {
				continue
			}
			byDev[c.Device] = append(byDev[c.Device], c)
		}
		for dev, list := range byDev {
			sort.SliceStable(list, func(i, j int) bool { return list[i].TS.Before(list[j].TS) })
			for i := 0; i < len(list); {
				j := i
				for j+1 < len(list) && list[j+1].TS.Sub(list[i].TS) <= 10*time.Minute {
					j++
				}
				part := list[i : j+1]
				last := part[len(part)-1]
				sev := r.sev
				detail := cutStr(last.Msg, 200)
				if len(part) > 1 {
					detail = fmt.Sprintf("%d похожих записей за %s. Последняя: %s",
						len(part), last.TS.Sub(part[0].TS).Round(time.Second), detail)
				}
				a := Alert{Kind: r.kind, Severity: sev, Device: dev, TS: last.TS, Title: r.title, Detail: detail}
				// связываем с действиями администраторов незадолго до события:
				// кто мог перезагрузить/выключить hotspot вручную
				from := part[0].TS.Add(-30 * time.Minute)
				for _, e := range win {
					if e.Device == dev && !e.TS.Before(from) && !e.TS.After(last.TS.Add(time.Minute)) &&
						(e.Kind == events.KindChange || e.Kind == events.KindLogin || e.Kind == events.KindFailure) {
						if len(a.EventIDs) < 4 {
							a.EventIDs = append(a.EventIDs, e.ID)
						}
						if e.Kind == events.KindChange && !strings.Contains(a.Detail, "команда") {
							a.Detail += " | рядом была команда: " + cutStr(e.Cmd, 120)
						}
					}
				}
				out = append(out, a)
				i = j + 1
			}
		}
	}
	return out
}

func cutStr(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}
