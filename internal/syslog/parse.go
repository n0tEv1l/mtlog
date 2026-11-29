// Package syslog — устойчивый к «диалектам» разбор строк MikroTik.
//
// Парсер best-effort: он никогда не отбрасывает строку и не паникует,
// а лишь извлекает то, что смог распознать. Исходная строка хранится отдельно.
package syslog

import (
	"regexp"
	"strconv"
	"strings"
)

// Parsed — результат разбора одной строки.
type Parsed struct {
	Pri, Fac, Sev int // -1, если не определены
	DevTime       string
	Host          string
	Topics        string
	Msg           string
}

var (
	reBSD  = regexp.MustCompile(`(?s)^([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) (.*)$`)
	reISO  = regexp.MustCompile(`(?s)^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*) (.*)$`)
	re5424 = regexp.MustCompile(`(?s)^\d{1,2} (\S+) (\S+) (\S+) (\S+) (\S+) (?:-|(?:\[[^\]]*\])+) ?(.*)$`)
)

var severityWords = map[string]int{
	"emergency": 0, "alert": 1, "critical": 2, "error": 3,
	"warning": 4, "notice": 5, "info": 6, "debug": 7,
}

// Часто встречающиеся topics RouterOS. Одиночное слово считается topic'ом
// только если оно здесь есть, иначе это скорее hostname.
var knownTopics = map[string]bool{
	"system": true, "info": true, "error": true, "warning": true, "critical": true,
	"debug": true, "account": true, "firewall": true, "interface": true,
	"dhcp": true, "wireless": true, "ssh": true, "web-proxy": true, "script": true,
	"ovpn": true, "l2tp": true, "pppoe": true, "ppp": true, "ipsec": true,
	"route": true, "bgp": true, "ospf": true, "dns": true, "ntp": true,
	"snmp": true, "hotspot": true, "caps": true, "event": true, "manager": true,
	"read": true, "write": true, "bridge": true, "stp": true, "container": true,
	"wireguard": true, "backup": true, "certificate": true, "radius": true,
}

// Parse разбирает строку. Поддерживает: RFC5424, BSD (RFC3164), ISO-timestamp,
// формат без заголовка (только "topics сообщение") и случай, когда вместо
// hostname пришло слово уровня важности.
func Parse(raw string) Parsed {
	p := Parsed{Pri: -1, Fac: -1, Sev: -1}
	s := strings.TrimSpace(raw)

	if strings.HasPrefix(s, "<") {
		if i := strings.IndexByte(s, '>'); i > 1 && i <= 4 {
			if n, err := strconv.Atoi(s[1:i]); err == nil && n >= 0 && n < 192 {
				p.Pri, p.Fac, p.Sev = n, n>>3, n&7
				s = s[i+1:]
			}
		}
	}

	if m := re5424.FindStringSubmatch(s); m != nil {
		p.DevTime = m[1]
		if m[2] != "-" {
			p.Host = m[2]
		}
		s = m[6]
		return finish(p, s)
	}

	hasTS := false
	if m := reBSD.FindStringSubmatch(s); m != nil {
		p.DevTime, s, hasTS = m[1], m[2], true
	} else if m := reISO.FindStringSubmatch(s); m != nil {
		p.DevTime, s, hasTS = m[1], m[2], true
	}

	tok, rest := cut(s)
	if hasTS && tok != "" && rest != "" && !isSeverityWord(tok) && !topicsLike(tok) {
		p.Host = tok
		s = rest
	}
	return finish(p, s)
}

func finish(p Parsed, s string) Parsed {
	tok, rest := cut(s)
	if topicsLike(tok) {
		p.Topics = strings.TrimSuffix(tok, ":")
		s = rest
	}
	p.Msg = strings.TrimSpace(s)
	if p.Sev < 0 {
		p.Sev = sevFromTopics(p.Topics)
	}
	return p
}

func cut(s string) (tok, rest string) {
	s = strings.TrimLeft(s, " ")
	if i := strings.IndexByte(s, ' '); i >= 0 {
		return s[:i], strings.TrimLeft(s[i+1:], " ")
	}
	return s, ""
}

func isSeverityWord(t string) bool {
	_, ok := severityWords[strings.ToLower(strings.TrimSuffix(t, ":"))]
	return ok
}

func topicsLike(t string) bool {
	t = strings.TrimSuffix(t, ":")
	if t == "" {
		return false
	}
	for _, r := range t {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == ',' || r == '_' || r == '-') {
			return false
		}
	}
	return strings.Contains(t, ",") || knownTopics[t]
}

func sevFromTopics(topics string) int {
	best := -1
	for _, t := range strings.Split(topics, ",") {
		if v, ok := severityWords[t]; ok && (best < 0 || v < best) {
			best = v
		}
	}
	return best
}
