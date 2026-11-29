package assist

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"mtlog/internal/events"
)

func TestMakePlan(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.Local)
	devs := map[string]string{"d1": "R1-офис", "d2": "Склад"}
	p := MakePlan("Проанализируй действия moder1 за 3 дня на R1-офис, искал «address-list»", now, []string{"moder", "moder1", "admin"}, devs)
	if p.User != "moder1" { // длинное имя приоритетнее префикса
		t.Errorf("user=%q", p.User)
	}
	if d := now.Sub(p.From); d != 72*time.Hour {
		t.Errorf("период %v", d)
	}
	if len(p.Devices) != 1 || p.Devices[0] != "d1" || p.Text != "address-list" {
		t.Errorf("plan=%+v", p)
	}
	if p := MakePlan("что делал admin вчера", now, []string{"admin"}, devs); p.User != "admin" || p.From.Day() != 27 || p.To.Day() != 28 {
		t.Errorf("вчера: %+v", p)
	}
	if p := MakePlan("administrator что-то делал", now, []string{"admin"}, devs); p.User != "" {
		t.Errorf("admin не должен находиться внутри слова administrator: %q", p.User)
	}
}

func TestSanitize(t *testing.T) {
	known := map[string]Evidence{"E1": {}, "E2": {}, "A1": {}}
	out, cited, unknown := Sanitize("Изменил правило [E1], затем [E2, E9] и ещё [E7]; оповещение [A1].", known)
	if out != "Изменил правило [E1], затем [E2,E9→?] и ещё [?]; оповещение [A1]." && !strings.Contains(out, "[?]") {
		t.Fatalf("out=%q", out)
	}
	if strings.Contains(out, "E9") || strings.Contains(out, "E7") {
		t.Fatalf("выдуманные ссылки остались: %q", out)
	}
	if len(cited) != 3 || len(unknown) != 2 {
		t.Fatalf("cited=%v unknown=%v", cited, unknown)
	}
}

func TestChatMock(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path=%s", r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(`{"choices":[{"message":{"content":" ответ [E1] "}}]}`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL+"/", "m", 5*time.Second)
	out, err := c.Chat(context.Background(), "sys", "usr")
	if err != nil || out != "ответ [E1]" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	msgs := got["messages"].([]any)
	if len(msgs) != 2 || got["model"] != "m" || got["temperature"].(float64) > 0.2 {
		t.Fatalf("запрос: %v", got)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) }))
	defer bad.Close()
	if _, err := NewClient(bad.URL, "", time.Second).Chat(context.Background(), "s", "u"); err == nil {
		t.Fatal("ошибка сервера должна возвращаться")
	}
}

func bigFacts() Facts {
	base := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	var evs []events.Event
	for i := 0; i < 70; i++ {
		e := events.Event{ID: "dev@" + string(rune('a'+i%26)) + time.Duration(i).String(), TS: base.Add(time.Duration(i) * time.Minute), Device: "R1",
			Kind: events.KindChange, User: "moder1", IP: "192.168.0.14", Method: "winbox", Verb: "changed", Object: "filter rule",
			Cmd: "/ip firewall filter set *3 disabled=yes comment=очень длинный комментарий к правилу номер " + time.Duration(i).String(), Risk: "low"}
		if i == 5 {
			e.Risk = "high"
		}
		evs = append(evs, e)
	}
	return Facts{Plan: Plan{Period: "7 дней", From: base, To: base.Add(24 * time.Hour)}, Events: evs}
}

func TestBuildPromptFitShrinksToBudget(t *testing.T) {
	f := bigFacts()
	full, _, fi := BuildPromptFit(f, 0)
	if fi.Shrunk || fi.Shown != maxChanges || fi.Total != 70 {
		t.Fatalf("без ограничения: %+v", fi)
	}
	budget := 3000
	p, ev, info := BuildPromptFit(f, budget)
	if utf8.RuneCountInString(p) > budget || utf8.RuneCountInString(p) >= utf8.RuneCountInString(full) {
		t.Fatalf("промпт не сокращён: %d рун при бюджете %d", utf8.RuneCountInString(p), budget)
	}
	if !info.Shrunk || info.Shown >= maxChanges || info.Shown < 2 || info.Total != 70 {
		t.Fatalf("info: %+v", info)
	}
	n := 0
	for r := range ev {
		if r[0] == 'E' {
			n++
		}
	}
	if n != info.Shown {
		t.Fatalf("доказательств %d, событий в промпте %d: ссылки должны совпадать", n, info.Shown)
	}
	found := false
	for _, e := range ev {
		if strings.Contains(e.Text, "риск: high") {
			found = true
		}
	}
	if !found {
		t.Fatal("изменение высокого риска должно остаться в сокращённой выборке")
	}
}

func TestChatContextError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		w.Write([]byte(`{"error":{"code":400,"message":"request (11156 tokens) exceeds the available context size (4096 tokens)","type":"exceed_context_size_error","n_prompt_tokens":11156,"n_ctx":4096}}`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "", time.Second)
	_, err := c.Chat(context.Background(), "s", "u")
	ce, ok := err.(*ContextError)
	if !ok || ce.Prompt != 11156 || ce.Ctx != 4096 || c.Ctx() != 4096 {
		t.Fatalf("err=%v ctx=%d", err, c.Ctx())
	}
	c.SetURL(srv.URL)
	if c.Ctx() != 0 {
		t.Fatal("после смены адреса (перезапуск модели) прежнее окно должно забываться")
	}
}
