package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"mtlog/internal/assist"
	"mtlog/internal/detect"
	"mtlog/internal/events"
)

func mkAlert() detect.Alert {
	return detect.Alert{Kind: "hotspot_down", Severity: "high", Device: "R1", TS: time.Now(),
		Title: "HotSpot остановлен или выключен", Detail: "hotspot server1 stopped", EventIDs: []string{"R1@1"}}
}

func mkEvents() []events.Event {
	t := time.Now()
	return []events.Event{
		{ID: "R1@1", TS: t.Add(-time.Minute), Device: "R1", Kind: events.KindChange, User: "admin", IP: "10.0.0.5",
			Verb: "changed", Object: "hotspot server server1", Cmd: "/ip hotspot set [find name=server1] disabled=yes", Risk: "medium"},
	}
}

func TestBuildFacts(t *testing.T) {
	a := mkAlert()
	facts, ev := buildFacts(a, mkEvents(), nil, func(id string) string { return "Маршрутизатор" }, time.UTC)
	if _, ok := ev["E1"]; !ok {
		t.Fatalf("нет ссылки E1: %s", facts)
	}
	if len(facts) > 4000 {
		t.Errorf("слишком длинный блок фактов: %d", len(facts))
	}
}

func TestParseNormalize(t *testing.T) {
	known := map[string]assist.Evidence{"E1": {Ref: "E1"}}
	out := "```json\n{\"level\":\"crit\",\"confidence\":90,\"summary\":\"HotSpot был выключен штатной командой администратора с его обычного адреса. Угроза не подтвердилась.\",\"reason\":\"см. E1\",\"evidence\":[\"E1\",\"E9\"]}\n```"
	rv, err := parseAnswer(out)
	if err != nil {
		t.Fatal(err)
	}
	v := normalize(rv, known, "qwen")
	if v == nil || v.Level != LevelCrit || v.Conf != 90 {
		t.Fatalf("%+v", v)
	}
	if len(v.Evidence) != 1 || v.Evidence[0] != "E1" {
		t.Errorf("ссылки: %+v", v.Evidence)
	}
	// непригодный ответ
	if normalize(&rawVerdict{Level: "MAYBE", Summary: "что-то"}, known, "") != nil {
		t.Error("неизвестный уровень должен отклоняться")
	}
	if normalize(&rawVerdict{Level: "CRIT", Summary: "ок"}, known, "") != nil {
		t.Error("слишком короткий summary должен отклоняться")
	}
}

func fakeLLM(answer string) (*assist.Client, *httptest.Server) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": answer}}}}
		json.NewEncoder(w).Encode(resp)
	}))
	return assist.NewClient(srv.URL, "test", 5*time.Second), srv
}

func TestAnalyzeCache(t *testing.T) {
	dir := t.TempDir()
	ans, _ := json.Marshal(map[string]any{"level": "CRIT", "confidence": 80,
		"summary": "Подбор пароля завершился успешным входом с нового адреса, затем отключено логирование."})
	llm, srv := fakeLLM(string(ans))
	defer srv.Close()
	a := New(dir+"/triage.jsonl", llm)
	id := AlertID(mkAlert())
	facts, ev := buildFacts(mkAlert(), mkEvents(), nil, nil, time.UTC)
	v := a.Analyze(context.Background(), id, facts, mkAlert().Title, ev)
	if v == nil || v.Level != LevelCrit {
		t.Fatalf("%+v", v)
	}
	// второй вызов — из кэша, даже после перезапуска процесса (новое состояние)
	a2 := New(dir+"/triage.jsonl", llm)
	if p := a2.Peek(id); p == nil || p.Level != LevelCrit {
		t.Errorf("кэш не пережил перезапуск: %+v", p)
	}
}

func TestAnalyzeBadJSONIsWarn(t *testing.T) {
	llm, srv := fakeLLM("извините, не могу")
	defer srv.Close()
	a := New(t.TempDir()+"/t.jsonl", llm)
	v := a.Analyze(context.Background(), "x|y|z|1", "facts", "title", nil)
	if v == nil || v.Level != LevelWarn || v.Err == "" {
		t.Fatalf("%+v", v)
	}
}

func TestEnrichSortsCritFirst(t *testing.T) {
	a := New("", assist.NewClient("", "", time.Second))
	warn := detect.Alert{Kind: "new_ip", Severity: "medium", User: "u", TS: time.Unix(100, 0)}
	crit := detect.Alert{Kind: "logging_tamper", Severity: "low", User: "v", TS: time.Unix(50, 0)}
	// подложим вердикты напрямую
	a.cached[cacheKey(AlertID(crit))] = &Verdict{Level: LevelCrit, Summary: fmt.Sprint("x"), Conf: 70}
	out := a.Enrich([]detect.Alert{warn, crit}, nil)
	if out[0].Alert.Kind != "logging_tamper" {
		t.Errorf("CRIT должен идти первым: %+v", out)
	}
}
