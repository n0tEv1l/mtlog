// Package seal — цепочка «печатей» над сырыми логами (tamper-evidence).
//
// Когда день закрыт (прошла полночь UTC + запас), для него считается SHA-256
// каждого файла устройства (по НЕсжатому содержимому, так что последующее сжатие
// хэши не меняет) и общий хэш печати, включающий хэш предыдущей печати. Правка,
// удаление или добавление данных задним числом ломает хэш дня и/или цепочку.
//
// Если задан ключ (-seal-key-file), вместо SHA-256 используется HMAC-SHA256: без
// ключа печати нельзя пересчитать после подделки логов.
// ВАЖНО: человек с полным доступом к диску и без ключа может пересчитать всю
// цепочку, поэтому «голову» (последний хэш, показывается в интерфейсе) стоит
// периодически записывать вне сервера (почта, тикет, бумага) или использовать ключ.
package seal

import (
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const dayFmt = "2006-01-02"

type DaySeal struct {
	Day      string            `json:"day"`
	Prev     string            `json:"prev"`
	Files    map[string]string `json:"files"` // имя без .gz → sha256 несжатого содержимого
	Hash     string            `json:"hash"`
	Keyed    bool              `json:"keyed"`
	SealedAt time.Time         `json:"sealed_at"`
}

type Problem struct {
	Day    string `json:"day"`
	Kind   string `json:"kind"` // modified | missing | added | chain_broken | seal_corrupt
	File   string `json:"file,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type Head struct {
	Day   string `json:"day"`
	Hash  string `json:"hash"`
	Keyed bool   `json:"keyed"`
}

type Report struct {
	Checked  int       `json:"checked"`
	OK       int       `json:"ok"`
	Problems []Problem `json:"problems"`
	Head     *Head     `json:"head,omitempty"`
}

func sealsDir(logs string) string { return filepath.Join(logs, "_seals") }

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return "", err
		}
		defer gz.Close()
		r = gz
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func compute(prev, day string, files map[string]string, key []byte) string {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var sb strings.Builder
	sb.WriteString(prev + "\n" + day)
	for _, n := range names {
		sb.WriteString("\n" + n + "=" + files[n])
	}
	if len(key) > 0 {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(sb.String()))
		return hex.EncodeToString(m.Sum(nil))
	}
	sum := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(sum[:])
}

func listSeals(logs string) []DaySeal {
	ents, _ := os.ReadDir(sealsDir(logs))
	var out []DaySeal
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(sealsDir(logs), e.Name()))
		if err != nil {
			continue
		}
		var s DaySeal
		if json.Unmarshal(b, &s) == nil {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Day < out[j].Day })
	return out
}

func dayFiles(dir string) map[string]string {
	ents, _ := os.ReadDir(dir)
	files := map[string]string{}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasSuffix(n, ".log") && !strings.HasSuffix(n, ".log.gz") {
			continue
		}
		h, err := hashFile(filepath.Join(dir, n))
		if err != nil {
			files[strings.TrimSuffix(n, ".gz")] = "ERROR:" + err.Error()
			continue
		}
		files[strings.TrimSuffix(n, ".gz")] = h
	}
	return files
}

// SealPending запечатывает все закрытые дни (старше полуночи UTC + 10 минут), у которых ещё нет печати.
func SealPending(logs string, now time.Time, key []byte) (sealed int, err error) {
	ents, err := os.ReadDir(logs)
	if err != nil {
		return 0, err
	}
	var days []string
	for _, e := range ents {
		if _, perr := time.Parse(dayFmt, e.Name()); perr == nil && e.IsDir() {
			days = append(days, e.Name())
		}
	}
	sort.Strings(days)
	seals := listSeals(logs)
	have := map[string]bool{}
	prev := ""
	for _, s := range seals {
		have[s.Day] = true
	}
	if err := os.MkdirAll(sealsDir(logs), 0o755); err != nil {
		return 0, err
	}
	for _, d := range days {
		if have[d] {
			continue
		}
		dt, _ := time.Parse(dayFmt, d)
		if now.UTC().Before(dt.Add(24*time.Hour + 10*time.Minute)) {
			continue
		}
		// предыдущая печать — последняя среди дней, предшествующих d
		prev = ""
		for _, s := range seals {
			if s.Day < d {
				prev = s.Hash
			}
		}
		files := dayFiles(filepath.Join(logs, d))
		if len(files) == 0 {
			continue
		}
		s := DaySeal{Day: d, Prev: prev, Files: files, Keyed: len(key) > 0, SealedAt: now.UTC()}
		s.Hash = compute(prev, d, files, key)
		b, _ := json.MarshalIndent(s, "", "  ")
		tmp := filepath.Join(sealsDir(logs), d+".json.tmp")
		if err := os.WriteFile(tmp, b, 0o644); err != nil {
			return sealed, err
		}
		if err := os.Rename(tmp, filepath.Join(sealsDir(logs), d+".json")); err != nil {
			return sealed, err
		}
		seals = append(seals, s)
		sort.Slice(seals, func(i, j int) bool { return seals[i].Day < seals[j].Day })
		sealed++
	}
	return sealed, nil
}

// HeadOf возвращает последнюю печать.
func HeadOf(logs string) (Head, bool) {
	s := listSeals(logs)
	if len(s) == 0 {
		return Head{}, false
	}
	l := s[len(s)-1]
	return Head{Day: l.Day, Hash: l.Hash, Keyed: l.Keyed}, true
}

// Verify проверяет печати. only — список дней для проверки (пусто = все).
// Цепочка проверяется по всем печатям, проблемы отдаются только для выбранных дней.
func Verify(logs string, key []byte, only []string) Report {
	want := map[string]bool{}
	for _, d := range only {
		want[d] = true
	}
	rep := Report{Problems: []Problem{}}
	prevHash, havePrev := "", false
	for _, s := range listSeals(logs) {
		selected := len(want) == 0 || want[s.Day]
		var probs []Problem
		if compute(s.Prev, s.Day, s.Files, key) != s.Hash {
			probs = append(probs, Problem{s.Day, "seal_corrupt", "", "хэш печати не совпадает (печать изменена или другой ключ)"})
		}
		if havePrev && s.Prev != prevHash {
			probs = append(probs, Problem{s.Day, "chain_broken", "", "ссылка на предыдущую печать не совпадает: между днями удалена или подменена печать"})
		}
		if selected {
			dir := filepath.Join(logs, s.Day)
			cur := dayFiles(dir)
			for n, h := range s.Files {
				ch, ok := cur[n]
				switch {
				case !ok:
					probs = append(probs, Problem{s.Day, "missing", n, "файл удалён"})
				case ch != h:
					probs = append(probs, Problem{s.Day, "modified", n, "содержимое изменено после запечатывания"})
				}
			}
			for n := range cur {
				if _, ok := s.Files[n]; !ok {
					probs = append(probs, Problem{s.Day, "added", n, fmt.Sprintf("файл добавлен после запечатывания")})
				}
			}
			rep.Checked++
			if len(probs) == 0 {
				rep.OK++
			}
			rep.Problems = append(rep.Problems, probs...)
		}
		prevHash, havePrev = s.Hash, true
	}
	if h, ok := HeadOf(logs); ok {
		rep.Head = &h
	}
	return rep
}

// DayStatus: "ok" (печать есть и сходится), "broken", "unsealed".
func DayStatus(logs, day string, key []byte) string {
	for _, s := range listSeals(logs) {
		if s.Day == day {
			if r := Verify(logs, key, []string{day}); len(r.Problems) > 0 {
				return "broken"
			}
			return "ok"
		}
	}
	return "unsealed"
}
