package events

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Store хранит события по дням: <dir>/<YYYY-MM-DD>.jsonl. Объём небольшой
// (только действия админов), поэтому retention для событий не применяется.
type Store struct {
	dir string
	mu  sync.Mutex
}

const dayFmt = "2006-01-02"

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

func (s *Store) Add(e Event) error { return s.AddMany([]Event{e}) }

func (s *Store) AddMany(evs []Event) error {
	if len(evs) == 0 {
		return nil
	}
	byDay := map[string][]Event{}
	for _, e := range evs {
		d := e.TS.UTC().Format(dayFmt)
		byDay[d] = append(byDay[d], e)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for d, list := range byDay {
		f, err := os.OpenFile(filepath.Join(s.dir, d+".jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		w := bufio.NewWriter(f)
		for _, e := range list {
			b, _ := json.Marshal(e)
			w.Write(b)
			w.WriteByte('\n')
		}
		if err := w.Flush(); err != nil {
			f.Close()
			return err
		}
		f.Close()
	}
	return nil
}

func dayStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

func readFile(path string, fn func(Event)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			fn(e)
		}
	}
	return sc.Err()
}

// Load возвращает события периода [from, to) по возрастанию времени.
// devices пуст — все устройства.
func (s *Store) Load(devices []string, from, to time.Time) []Event {
	want := map[string]bool{}
	for _, d := range devices {
		want[d] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Event
	for d := dayStart(from); !d.After(dayStart(to)); d = d.AddDate(0, 0, 1) {
		readFile(filepath.Join(s.dir, d.Format(dayFmt)+".jsonl"), func(e Event) {
			if e.TS.Before(from) || !e.TS.Before(to) || (len(want) > 0 && !want[e.Device]) {
				return
			}
			out = append(out, e)
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS.Before(out[j].TS) })
	return out
}

type Query struct {
	Devices  []string
	User     string
	Kinds    []string
	MinRisk  string
	Text     string // подстрока в исходной строке (команда, объект, IP), без учёта регистра
	Item     string // внутренний id объекта RouterOS, например *3
	From, To time.Time
	Limit    int
}

// Query возвращает события от новых к старым.
func (s *Store) Query(q Query) []Event {
	if q.Limit <= 0 || q.Limit > 5000 {
		q.Limit = 500
	}
	kinds := map[string]bool{}
	for _, k := range q.Kinds {
		kinds[k] = true
	}
	text := strings.ToLower(q.Text)
	all := s.Load(q.Devices, q.From, q.To)
	var out []Event
	for i := len(all) - 1; i >= 0 && len(out) < q.Limit; i-- {
		e := all[i]
		if q.User != "" && e.User != q.User {
			continue
		}
		if len(kinds) > 0 && !kinds[e.Kind] {
			continue
		}
		if q.MinRisk != "" && RiskRank(e.Risk) < RiskRank(q.MinRisk) {
			continue
		}
		if q.Item != "" && e.Item != q.Item {
			continue
		}
		if text != "" && !strings.Contains(strings.ToLower(e.Raw), text) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// Reset удаляет все события (используется перед -reindex).
func (s *Store) Reset() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fs, _ := os.ReadDir(s.dir)
	for _, f := range fs {
		if strings.HasSuffix(f.Name(), ".jsonl") {
			if err := os.Remove(filepath.Join(s.dir, f.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// PurgeDevice удаляет события устройства.
func (s *Store) PurgeDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fs, _ := os.ReadDir(s.dir)
	for _, f := range fs {
		if !strings.HasSuffix(f.Name(), ".jsonl") {
			continue
		}
		path := filepath.Join(s.dir, f.Name())
		var keep []Event
		readFile(path, func(e Event) {
			if e.Device != id {
				keep = append(keep, e)
			}
		})
		tmp := path + ".tmp"
		out, err := os.Create(tmp)
		if err != nil {
			return err
		}
		w := bufio.NewWriter(out)
		for _, e := range keep {
			b, _ := json.Marshal(e)
			w.Write(b)
			w.WriteByte('\n')
		}
		w.Flush()
		out.Close()
		if len(keep) == 0 {
			os.Remove(tmp)
			os.Remove(path)
		} else if err := os.Rename(tmp, path); err != nil {
			return err
		}
	}
	return nil
}

// ByIDs возвращает события по их ID (устройство@наносекунды) по возрастанию времени.
func (s *Store) ByIDs(ids []string) []Event {
	want, days := map[string]bool{}, map[string]bool{}
	for _, id := range ids {
		i := strings.LastIndex(id, "@")
		if i < 0 {
			continue
		}
		ns, err := strconv.ParseInt(id[i+1:], 10, 64)
		if err != nil {
			continue
		}
		want[id] = true
		days[time.Unix(0, ns).UTC().Format(dayFmt)] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Event
	for d := range days {
		readFile(filepath.Join(s.dir, d+".jsonl"), func(e Event) {
			if want[e.ID] {
				out = append(out, e)
			}
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS.Before(out[j].TS) })
	return out
}
