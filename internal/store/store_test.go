package store

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mtlog/internal/model"
)

func open(t *testing.T, ret int) *Store {
	t.Helper()
	s, err := Open(Config{Dir: t.TempDir(), RetentionDays: ret})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestQueryFilters(t *testing.T) {
	s := open(t, 0)
	now := time.Now().UTC()
	for i := 0; i < 10; i++ {
		s.Add(model.Entry{TS: now.Add(time.Duration(i-20) * time.Second), Device: "a", Sev: 6, Raw: fmt.Sprintf("a line %d\twith tab", i)})
		s.Add(model.Entry{TS: now.Add(time.Duration(i-20) * time.Second), Device: "b", Sev: 3, Raw: fmt.Sprintf("B Error %d", i)})
	}
	all, _ := s.Query(Query{MaxSev: 7})
	if len(all) != 20 {
		t.Fatalf("all=%d", len(all))
	}
	for i := 1; i < len(all); i++ {
		if all[i].TS.After(all[i-1].TS) {
			t.Fatal("not sorted desc")
		}
	}
	a, _ := s.Query(Query{Devices: []string{"a"}, MaxSev: 7})
	if len(a) != 10 || a[0].Raw != "a line 9\twith tab" {
		t.Fatalf("a=%d %q", len(a), a[0].Raw)
	}
	e, _ := s.Query(Query{MaxSev: 3})
	if len(e) != 10 || e[0].Device != "b" {
		t.Fatalf("sev filter: %d", len(e))
	}
	x, _ := s.Query(Query{Text: "b error 4", MaxSev: 7})
	if len(x) != 1 || x[0].Raw != "B Error 4" {
		t.Fatalf("text: %+v", x)
	}
	// курсор: To = TS последней записи страницы
	p1, _ := s.Query(Query{MaxSev: 7, Limit: 8})
	p2, _ := s.Query(Query{MaxSev: 7, Limit: 8, To: p1[len(p1)-1].TS})
	if len(p1) != 8 || len(p2) == 0 || !p2[0].TS.Before(p1[len(p1)-1].TS) {
		t.Fatalf("paging: %d %d", len(p1), len(p2))
	}
}

func TestMaintainCompactAndRetention(t *testing.T) {
	s := open(t, 30)
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -5)
	s.Add(model.Entry{TS: old, Device: "a", Sev: 6, Raw: "old but kept"})
	s.Add(model.Entry{TS: now, Device: "a", Sev: 6, Raw: "today"})
	s.Flush()
	// имитируем очень старый день
	vd := filepath.Join(s.cfg.Dir, now.AddDate(0, 0, -100).Format(dayFmt))
	os.MkdirAll(vd, 0o755)
	os.WriteFile(filepath.Join(vd, "a.log"), []byte("1\t6\tx\n"), 0o644)

	c, r, err := s.Maintain(now)
	if err != nil || c != 1 || r != 1 {
		t.Fatalf("compacted=%d removed=%d err=%v", c, r, err)
	}
	res, _ := s.Query(Query{From: now.AddDate(0, 0, -6), MaxSev: 7})
	if len(res) != 2 || res[1].Raw != "old but kept" {
		t.Fatalf("after compact: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(s.cfg.Dir, old.Format(dayFmt), "a.log.gz")); err != nil {
		t.Fatal("gz not created")
	}
}

func TestGaps(t *testing.T) {
	s := open(t, 0)
	base := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, off := range []int{0, 15, 30, 600, 615} { // дыра 30с..600с
		s.Heartbeat(base.Add(time.Duration(off) * time.Second))
	}
	g := s.Gaps(base.Add(-time.Minute), time.Now(), 45*time.Second)
	if len(g) < 1 || g[0].To.Sub(g[0].From) != 570*time.Second {
		t.Fatalf("gaps: %+v", g)
	}
}

func TestEscapeRoundTrip(t *testing.T) {
	in := "a\\b\nc\rd\te"
	if got := unesc([]byte(esc(in))); got != in {
		t.Fatalf("%q != %q", got, in)
	}
}

func TestPurgeAndScanAll(t *testing.T) {
	s := open(t, 0)
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		s.Add(model.Entry{TS: now.Add(time.Duration(i) * time.Second), Device: "keep", Sev: 6, Raw: "k"})
		s.Add(model.Entry{TS: now.Add(time.Duration(i) * time.Second), Device: "gone", Sev: 6, Raw: "g"})
	}
	n := 0
	s.ScanAll(func(e model.Entry) { n++ })
	if n != 10 {
		t.Fatalf("scanall=%d", n)
	}
	if removed := s.PurgeDevice("gone"); removed != 1 {
		t.Fatalf("removed=%d", removed)
	}
	res, _ := s.Query(Query{MaxSev: 7})
	if len(res) != 5 || res[0].Device != "keep" {
		t.Fatalf("after purge: %d", len(res))
	}
	// запись после purge снова создаёт файл (устройство «вернулось»)
	s.Add(model.Entry{TS: now, Device: "gone", Sev: 6, Raw: "again"})
	if res, _ = s.Query(Query{Devices: []string{"gone"}, MaxSev: 7}); len(res) != 1 {
		t.Fatalf("re-add: %d", len(res))
	}
}

// Быстрый путь (чтение с конца) обязан давать тот же результат, что полный проход.
func TestTailEqualsForward(t *testing.T) {
	s := open(t, 0)
	base := time.Now().UTC().Truncate(time.Hour)
	rnd := uint32(12345)
	next := func(n int) int { rnd = rnd*1664525 + 1013904223; return int(rnd>>8) % n }
	ts := base
	for i := 0; i < 6000; i++ {
		ts = ts.Add(time.Duration(1+next(5000)) * time.Millisecond)
		raw := fmt.Sprintf("line %d word%d some\ttab and \\ slash %s", i, next(7), string(make([]byte, next(300))))
		s.Add(model.Entry{TS: ts, Device: "d", Sev: next(9) - 1, Raw: raw})
	}
	s.Flush()
	path := filepath.Join(s.cfg.Dir, base.Format(dayFmt), "d.log")
	for i := 0; i < 300; i++ {
		from := base.Add(time.Duration(next(20000)) * time.Second)
		to := from.Add(time.Duration(next(30000)) * time.Second)
		q := Query{From: from, To: to, MaxSev: next(8), Limit: 1 + next(800)}
		needle := ""
		if next(3) == 0 {
			needle = fmt.Sprintf("word%d", next(7))
		}
		fw, _ := scanFile(path, "d", q, needle)
		tl, _ := scanFileTail(path, "d", q, needle)
		if len(fw) != len(tl) {
			t.Fatalf("case %d: forward=%d tail=%d (q=%+v needle=%q)", i, len(fw), len(tl), q, needle)
		}
		for j := range fw { // forward: по возрастанию, tail: по убыванию
			if !fw[j].TS.Equal(tl[len(tl)-1-j].TS) || fw[j].Raw != tl[len(tl)-1-j].Raw {
				t.Fatalf("case %d: mismatch at %d", i, j)
			}
		}
	}
}

// Одинаковое время приёма у разных устройств не должно приводить к потере записей на границе страниц.
func TestPagingWithIdenticalTimestamps(t *testing.T) {
	s := open(t, 0)
	ts := time.Now().UTC().Add(-time.Minute)
	for i := 0; i < 1000; i++ {
		s.Add(model.Entry{TS: ts, Device: fmt.Sprintf("dev%d", i%25), Sev: 6, Raw: fmt.Sprintf("n=%d", i)})
	}
	seen := map[string]bool{}
	var to time.Time
	for page := 0; page < 20; page++ {
		res, _ := s.Query(Query{MaxSev: 7, Limit: 100, To: to})
		if len(res) == 0 {
			break
		}
		for _, e := range res {
			if seen[e.Raw] {
				t.Fatalf("дубль %s", e.Raw)
			}
			seen[e.Raw] = true
		}
		to = res[len(res)-1].TS
	}
	if len(seen) != 1000 {
		t.Fatalf("получено %d из 1000", len(seen))
	}
}
