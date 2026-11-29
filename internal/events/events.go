// Package events превращает сырые syslog-строки в типизированные события
// действий администраторов: вход, выход, неудачный вход, изменение конфигурации.
//
// Разбор детерминированный (регулярные выражения + справочник риска),
// без LLM. Уже разобранные события нужны и для UI, и как «факты» для ИИ-слоя.
package events

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"mtlog/internal/syslog"
)

const (
	KindLogin   = "login"
	KindLogout  = "logout"
	KindFailure = "login_failure"
	KindChange  = "change"
)

type Event struct {
	ID       string    `json:"id"` // устройство@наносекунды — ссылка на событие
	TS       time.Time `json:"ts"`
	Device   string    `json:"dev"`
	Kind     string    `json:"kind"`
	User     string    `json:"user"`
	IP       string    `json:"ip,omitempty"`
	Method   string    `json:"method,omitempty"` // winbox, ssh, web, api ...
	Via      string    `json:"via,omitempty"`    // terminal и т.п.
	Verb     string    `json:"verb,omitempty"`   // added/changed/removed/moved
	Object   string    `json:"object,omitempty"` // "filter rule", "hotspot server server1"
	Cmd      string    `json:"cmd,omitempty"`    // полная команда RouterOS, если есть в логе
	Item     string    `json:"item,omitempty"`   // внутренний id объекта (*8)
	Category string    `json:"category,omitempty"`
	Risk     string    `json:"risk,omitempty"` // high | medium | low | ""
	Raw      string    `json:"raw"`
}

var (
	reLogin  = regexp.MustCompile(`^user (\S+) logged (in|out)(?: from (\S+))? via (\S+)$`)
	reFail   = regexp.MustCompile(`^login failure for user (\S+)(?: from (\S+))? via (\S+)$`)
	reChange = regexp.MustCompile(`(?s)^(.+?) (added|changed|removed|moved) by (\S+)(?: \((.*)\))?$`)
	reItem   = regexp.MustCompile(`^(\*[0-9A-Fa-f]+) = (.*)$`)
	reParen  = regexp.MustCompile(`\(([^)]+)\)`)
)

// Parse пытается распознать строку как действие администратора.
// Нераспознанные строки (dhcp, интерфейсы и т.д.) возвращают ok=false.
func Parse(device string, ts time.Time, raw string) (Event, bool) {
	msg := syslog.Parse(raw).Msg
	ev := Event{ID: fmt.Sprintf("%s@%d", device, ts.UnixNano()), TS: ts.UTC(), Device: device, Raw: raw}

	if m := reLogin.FindStringSubmatch(msg); m != nil {
		ev.User, ev.IP, ev.Method = m[1], m[3], m[4]
		if m[2] == "in" {
			ev.Kind = KindLogin
		} else {
			ev.Kind = KindLogout
		}
		return ev, true
	}
	if m := reFail.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.User, ev.IP, ev.Method = KindFailure, m[1], m[2], m[3]
		ev.Risk = "medium"
		return ev, true
	}
	if m := reChange.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.Object, ev.Verb = KindChange, strings.TrimSpace(m[1]), m[2]
		parseActor(&ev, m[3])
		detail := strings.TrimSpace(m[4])
		if im := reItem.FindStringSubmatch(detail); im != nil {
			ev.Item, ev.Cmd = im[1], im[2]
		} else {
			ev.Cmd = detail
		}
		ev.Category, ev.Risk = classify(ev.Cmd)
		return ev, true
	}
	return Event{}, false
}

// parseActor разбирает "tcp-msg(winbox):admin@192.168.0.2/terminal" или просто "admin".
func parseActor(ev *Event, actor string) {
	at := strings.LastIndex(actor, "@")
	if at < 0 {
		ev.User = actor
		return
	}
	left, right := actor[:at], actor[at+1:]
	if i := strings.Index(right, "/"); i >= 0 {
		ev.IP, ev.Via = right[:i], right[i+1:]
	} else {
		ev.IP = right
	}
	channel := ""
	if i := strings.LastIndex(left, ":"); i >= 0 {
		channel, ev.User = left[:i], left[i+1:]
	} else {
		ev.User = left
	}
	if m := reParen.FindStringSubmatch(channel); m != nil {
		ev.Method = m[1]
	} else {
		ev.Method = channel
	}
}

// ---------- справочник риска ----------
//
// Черновая таблица: более специфичные префиксы идут раньше. Правится под
// вашу политику — это единственное место, где задаётся «что опасно».

type rule struct{ prefix, category, risk string }

var rules = []rule{
	{"/user ssh-keys", "Пользователи", "high"},
	{"/user", "Пользователи", "high"},
	{"/ip firewall address-list", "Firewall (address-list)", "medium"},
	{"/ip firewall", "Firewall", "high"},
	{"/ip service", "Сервисы", "high"},
	{"/ip ssh", "Сервисы", "high"},
	{"/system logging", "Логирование", "high"},
	{"/system script", "Скрипты", "high"},
	{"/system scheduler", "Планировщик", "high"},
	{"/system reset-configuration", "Сброс конфигурации", "high"},
	{"/system reboot", "Перезагрузка", "medium"},
	{"/system backup", "Бэкап", "medium"},
	{"/system identity", "Система", "low"},
	{"/system", "Система", "medium"},
	{"/certificate", "Сертификаты", "high"},
	{"/interface", "Интерфейсы", "medium"},
	{"/ip address", "IP-адреса", "medium"},
	{"/ip route", "Маршруты", "medium"},
	{"/ip dhcp-server", "DHCP", "medium"},
	{"/ip dns", "DNS", "medium"},
	{"/ip hotspot", "Hotspot", "medium"},
	{"/ppp", "PPP", "medium"},
	{"/tool", "Инструменты", "medium"},
	{"/file", "Файлы", "medium"},
	{"/queue", "Очереди", "low"},
}

func classify(cmd string) (category, risk string) {
	c := strings.ToLower(strings.TrimSpace(cmd))
	for _, r := range rules {
		if c == r.prefix || strings.HasPrefix(c, r.prefix+" ") {
			return r.category, r.risk
		}
	}
	return "Прочее", "low"
}

func RiskRank(r string) int {
	switch r {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}
