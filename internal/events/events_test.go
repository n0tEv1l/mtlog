package events

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// loadFixture читает реальный лог тестового MikroTik (формат файлов mtlog).
func loadFixture(t *testing.T) []Event {
	t.Helper()
	f, err := os.Open("testdata/192-168-0-124.log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.SplitN(sc.Text(), "\t", 3)
		ns, _ := strconv.ParseInt(p[0], 10, 64)
		if e, ok := Parse("192-168-0-124", time.Unix(0, ns), p[2]); ok {
			out = append(out, e)
		}
	}
	return out
}

func TestParseRealLog(t *testing.T) {
	evs := loadFixture(t)
	cnt := map[string]int{}
	for _, e := range evs {
		cnt[e.Kind]++
	}
	want := map[string]int{KindLogin: 8, KindLogout: 6, KindFailure: 2, KindChange: 10}
	for k, v := range want {
		if cnt[k] != v {
			t.Errorf("kind %s: got %d want %d (%v)", k, cnt[k], v, cnt)
		}
	}

	first := evs[0]
	if first.Kind != KindChange || first.User != "admin" || first.IP != "192.168.0.2" ||
		first.Method != "winbox" || first.Via != "terminal" || first.Item != "*8" ||
		first.Cmd != "/system logging add action=mtlog topics=system" ||
		first.Category != "Логирование" || first.Risk != "high" || first.Verb != "added" || first.Object != "log rule" {
		t.Errorf("first change: %+v", first)
	}

	var rm, fw Event
	for _, e := range evs {
		if e.Cmd == "/ip hotspot remove *1" {
			rm = e
		}
		if e.Cmd == "/ip firewall filter set *3 disabled=yes" {
			fw = e
		}
	}
	if rm.Verb != "removed" || rm.Object != "hotspot server server1" || rm.Item != "" || rm.Risk != "medium" || rm.Via != "" {
		t.Errorf("hotspot remove: %+v", rm)
	}
	if fw.User != "notEvil" || fw.Risk != "high" || fw.Verb != "changed" {
		t.Errorf("firewall: %+v", fw)
	}
}

func TestSessionsRealLog(t *testing.T) {
	s := BuildSessions(loadFixture(t))
	if len(s) != 3 {
		t.Fatalf("sessions=%d: %+v", len(s), s)
	}
	// admin: 1 соединение, закрыто; 2 лишних logout — дубли
	if s[0].User != "admin" || s[0].Logins != 1 || s[0].Open || s[0].End.Sub(s[0].Start) < 150*time.Second {
		t.Errorf("s0: %+v", s[0])
	}
	// admin: 3 соединения Winbox → одна сессия
	if s[1].User != "admin" || s[1].Logins != 3 || s[1].Open {
		t.Errorf("s1: %+v", s[1])
	}
	// notEvil: 4 соединения, не закрыта, 2 изменения firewall (high)
	if s[2].User != "notEvil" || s[2].Logins != 4 || !s[2].Open || s[2].Changes != 2 || s[2].HighRisk != 2 || s[2].MaxRisk != "high" {
		t.Errorf("s2: %+v", s[2])
	}
}

func TestSummarize(t *testing.T) {
	evs := loadFixture(t)
	ad := Summarize(evs, BuildSessions(evs))
	by := map[string]Admin{}
	for _, a := range ad {
		by[a.User] = a
	}
	if a := by["admin"]; a.Sessions != 2 || a.Logins != 4 || a.Changes != 8 {
		t.Errorf("admin: %+v", a)
	}
	if a := by["ntvl"]; a.Failures != 2 || a.Sessions != 0 {
		t.Errorf("ntvl: %+v", a)
	}
	if a := by["notEvil"]; a.Sessions != 1 || a.HighRisk != 2 {
		t.Errorf("notEvil: %+v", a)
	}
}

func TestParseOther(t *testing.T) {
	for _, raw := range []string{
		"system,info dhcp1 assigned 192.168.88.5 to AA:BB",
		"hello", "",
	} {
		if _, ok := Parse("d", time.Now(), raw); ok {
			t.Errorf("must not parse: %q", raw)
		}
	}
	e, ok := Parse("d", time.Now(), "system,info address list entry added by moder1")
	if !ok || e.User != "moder1" || e.Kind != KindChange {
		t.Errorf("simple actor: %+v", e)
	}
	e, ok = Parse("d", time.Now(), "system,info,account user bob logged in via local")
	if !ok || e.User != "bob" || e.IP != "" || e.Method != "local" {
		t.Errorf("local login: %+v", e)
	}
}

func TestStorage(t *testing.T) {
	st, _ := Open(t.TempDir())
	evs := loadFixture(t)
	if err := st.AddMany(evs); err != nil {
		t.Fatal(err)
	}
	from, to := time.Unix(0, 0), time.Now().Add(time.Hour)
	if got := st.Load(nil, from, to); len(got) != len(evs) {
		t.Fatalf("load=%d", len(got))
	}
	hi := st.Query(Query{From: from, To: to, MinRisk: "high"})
	if len(hi) == 0 || hi[0].TS.Before(hi[len(hi)-1].TS) {
		t.Fatalf("high-risk query: %d", len(hi))
	}
	if n := len(st.Query(Query{From: from, To: to, User: "ntvl"})); n != 2 {
		t.Fatalf("user query: %d", n)
	}
	st.PurgeDevice("192-168-0-124")
	if got := st.Load(nil, from, to); len(got) != 0 {
		t.Fatalf("after purge: %d", len(got))
	}
}
