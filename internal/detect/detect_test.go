package detect

import (
	"fmt"
	"testing"
	"time"

	"mtlog/internal/events"
)

var t0 = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

func ev(min int, kind, user, ip, dev string) events.Event {
	return events.Event{ID: fmt.Sprintf("%s@%d", dev, min), TS: t0.Add(time.Duration(min) * time.Minute), Device: dev, Kind: kind, User: user, IP: ip, Method: "winbox"}
}

func kinds(as []Alert) map[string]Alert {
	m := map[string]Alert{}
	for _, a := range as {
		m[a.Kind] = a
	}
	return m
}

func TestDetectors(t *testing.T) {
	var hist []events.Event
	for i := 0; i < 30; i++ { // обычная работа moder1 с 10.0.0.5 на R1
		hist = append(hist, ev(-60*24*5+i, events.KindLogin, "moder1", "10.0.0.5", "R1"))
	}
	var win []events.Event
	for i := 0; i < 6; i++ { // подбор с чужого адреса
		win = append(win, ev(i, events.KindFailure, "root", "198.51.100.7", "R1"))
	}
	win = append(win, ev(12, events.KindLogin, "moder1", "198.51.100.7", "R1")) // успех с того же адреса
	c := ev(15, events.KindChange, "moder1", "198.51.100.7", "R1")
	c.Category, c.Risk, c.Verb, c.Cmd = "Логирование", "high", "removed", "/system logging remove *9"
	win = append(win, c)

	got := kinds(Run(hist, win, time.UTC))
	if a, ok := got["failure_then_success"]; !ok || a.Severity != "high" || a.User != "moder1" {
		t.Errorf("failure_then_success: %+v", got)
	}
	if a, ok := got["new_ip"]; !ok || a.IP != "198.51.100.7" || a.Severity != "high" {
		t.Errorf("new_ip должен быть high из-за рискованного изменения: %+v", got["new_ip"])
	}
	if _, ok := got["logging_tamper"]; !ok {
		t.Error("logging_tamper не найден")
	}

	// без истории норма не оценивается, но есть предупреждение и абсолютные правила
	got = kinds(Run(nil, win, time.UTC))
	if _, ok := got["no_history"]; !ok {
		t.Error("no_history")
	}
	if _, ok := got["new_ip"]; ok {
		t.Error("без истории new_ip срабатывать не должен")
	}
	if _, ok := got["logging_tamper"]; !ok {
		t.Error("абсолютные правила должны работать без истории")
	}
}

func TestConcurrent(t *testing.T) {
	win := []events.Event{
		ev(0, events.KindLogin, "u", "10.0.0.1", "R1"),
		ev(5, events.KindLogin, "u", "10.0.0.2", "R2"),
		ev(20, events.KindLogout, "u", "10.0.0.1", "R1"),
		ev(25, events.KindLogout, "u", "10.0.0.2", "R2"),
	}
	if _, ok := kinds(Run(win, win, time.UTC))["concurrent_ips"]; !ok {
		t.Error("одновременные сессии с разных IP не найдены")
	}
}
