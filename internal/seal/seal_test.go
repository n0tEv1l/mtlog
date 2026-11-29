package seal

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mkday(t *testing.T, logs, day, dev, content string) {
	t.Helper()
	os.MkdirAll(filepath.Join(logs, day), 0o755)
	if err := os.WriteFile(filepath.Join(logs, day, dev+".log"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func kinds(r Report) map[string]int {
	m := map[string]int{}
	for _, p := range r.Problems {
		m[p.Kind]++
	}
	return m
}

func TestSealChain(t *testing.T) {
	logs := t.TempDir()
	mkday(t, logs, "2026-11-01", "a", "1\t6\tx\n")
	mkday(t, logs, "2026-11-02", "a", "2\t6\ty\n")
	mkday(t, logs, "2026-11-03", "a", "3\t6\tz\n")
	now := time.Date(2026, 11, 3, 0, 5, 0, 0, time.UTC) // 11-02 ещё не закрыт (запас 10 мин)
	if n, _ := SealPending(logs, now, nil); n != 1 {
		t.Fatalf("sealed=%d, ожидался только день 11-01", n)
	}
	now = time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)
	if n, _ := SealPending(logs, now, nil); n != 2 {
		t.Fatalf("sealed=%d", n)
	}
	if r := Verify(logs, nil, nil); len(r.Problems) != 0 || r.OK != 3 {
		t.Fatalf("чистая проверка: %+v", r)
	}

	// сжатие после запечатывания не должно ломать печать
	src := filepath.Join(logs, "2026-11-01", "a.log")
	b, _ := os.ReadFile(src)
	f, _ := os.Create(src + ".gz")
	gz := gzip.NewWriter(f)
	gz.Write(b)
	gz.Close()
	f.Close()
	os.Remove(src)
	if r := Verify(logs, nil, []string{"2026-11-01"}); len(r.Problems) != 0 {
		t.Fatalf("после gzip: %+v", r.Problems)
	}

	// правка, удаление, добавление
	os.WriteFile(filepath.Join(logs, "2026-11-02", "a.log"), []byte("2\t6\tPODMENA\n"), 0o644)
	os.Remove(filepath.Join(logs, "2026-11-03", "a.log"))
	mkday(t, logs, "2026-11-01", "evil", "9\t6\tinjected\n")
	k := kinds(Verify(logs, nil, nil))
	if k["modified"] != 1 || k["missing"] != 1 || k["added"] != 1 {
		t.Fatalf("подделка не обнаружена: %v", k)
	}
}

func TestChainBreakAndKey(t *testing.T) {
	logs := t.TempDir()
	for i, d := range []string{"2026-11-01", "2026-11-02", "2026-11-03"} {
		mkday(t, logs, d, "a", string(rune('a'+i))+"\n")
	}
	key := []byte("0123456789abcdef-secret")
	SealPending(logs, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), key)
	if r := Verify(logs, key, nil); len(r.Problems) != 0 {
		t.Fatalf("с ключом: %+v", r.Problems)
	}
	// без правильного ключа печати не сходятся: пересчитать цепочку после подделки нельзя
	if k := kinds(Verify(logs, []byte("wrong-key-wrong-key"), nil)); k["seal_corrupt"] != 3 {
		t.Fatalf("неверный ключ: %v", k)
	}
	// удалили среднюю печать: связь 11-03 → 11-02 рвётся
	os.Remove(filepath.Join(logs, "_seals", "2026-11-02.json"))
	if k := kinds(Verify(logs, key, nil)); k["chain_broken"] != 1 {
		t.Fatalf("разрыв цепочки не найден: %v", k)
	}
}
