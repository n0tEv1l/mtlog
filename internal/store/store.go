// Package store — append-only хранилище сырых syslog-записей.
//
// Раскладка: <dir>/<YYYY-MM-DD>/<device>.log  (день по UTC).
// Строка: <unix_ns>\t<severity>\t<raw с экранированными \\ \n \r \t>
// Старые дни сжимаются в .log.gz, retention = удаление каталога дня.
package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mtlog/internal/model"
)

const (
	dayFmt  = "2006-01-02"
	metaDir = "_meta"
)

type Config struct {
	Dir           string
	RetentionDays int // 0 = не удалять
	QueueSize     int
}

type Store struct {
	cfg      Config
	in       chan model.Entry
	flushReq chan chan struct{}
	quit     chan struct{}
	ctl      chan func()
	wg       sync.WaitGroup
	written  atomic.Uint64
	dropped  atomic.Uint64
	werrors  atomic.Uint64
	files    map[string]*seg // принадлежит горутине-писателю
	lastTS   int64           // принадлежит горутине-писателю
}

type seg struct {
	f   *os.File
	w   *bufio.Writer
	day string
}

type Stats struct {
	Written, Dropped, WriteErrors uint64
	QueueLen                      int
}

func Open(cfg Config) (*Store, error) {
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 65536
	}
	if err := os.MkdirAll(cfg.Dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		cfg:      cfg,
		in:       make(chan model.Entry, cfg.QueueSize),
		flushReq: make(chan chan struct{}),
		quit:     make(chan struct{}),
		ctl:      make(chan func()),
		files:    map[string]*seg{},
	}
	s.wg.Add(1)
	go s.loop()
	return s, nil
}

func (s *Store) Close() {
	close(s.quit)
	s.wg.Wait()
}

// Add не блокируется: при переполнении очереди запись считается потерянной
// (счётчик Dropped виден в UI).
func (s *Store) Add(e model.Entry) bool {
	select {
	case s.in <- e:
		return true
	default:
		s.dropped.Add(1)
		return false
	}
}

func (s *Store) Stats() Stats {
	return Stats{s.written.Load(), s.dropped.Load(), s.werrors.Load(), len(s.in)}
}

// Flush дожидается записи всего, что уже принято.
func (s *Store) Flush() {
	ch := make(chan struct{})
	select {
	case s.flushReq <- ch:
		<-ch
	case <-s.quit:
	}
}

func (s *Store) loop() {
	defer s.wg.Done()
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case e := <-s.in:
			s.write(e)
		case <-t.C:
			s.flushAll(false)
		case ch := <-s.flushReq:
			s.drain()
			s.flushAll(false)
			close(ch)
		case fn := <-s.ctl:
			fn()
		case <-s.quit:
			s.drain()
			s.flushAll(true)
			return
		}
	}
}

func (s *Store) drain() {
	for {
		select {
		case e := <-s.in:
			s.write(e)
		default:
			return
		}
	}
}

var escaper = strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\r", "\\r", "\t", "\\t")

func esc(s string) string {
	if !strings.ContainsAny(s, "\\\n\r\t") {
		return s
	}
	return escaper.Replace(s)
}

func unesc(b []byte) string {
	if bytes.IndexByte(b, '\\') < 0 {
		return string(b)
	}
	var sb strings.Builder
	for i := 0; i < len(b); i++ {
		if b[i] == '\\' && i+1 < len(b) {
			i++
			switch b[i] {
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			default:
				sb.WriteByte(b[i])
			}
		} else {
			sb.WriteByte(b[i])
		}
	}
	return sb.String()
}

func (s *Store) write(e model.Entry) {
	// Метки времени в хранилище строго возрастают: это нужно и для бинарного поиска,
	// и чтобы курсор пагинации (ts < before) не терял записи с одинаковым временем.
	// Небольшой беспорядок (< 1 с) выравниваем на +1 нс; настоящий скачок часов принимаем как есть.
	ns := e.TS.UnixNano()
	if d := s.lastTS - ns; d >= 0 && d < int64(time.Second) {
		ns = s.lastTS + 1
	}
	s.lastTS = ns
	e.TS = time.Unix(0, ns).UTC()
	day := e.TS.UTC().Format(dayFmt)
	path := filepath.Join(s.cfg.Dir, day, e.Device+".log")
	sg := s.files[path]
	if sg == nil {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			s.werrors.Add(1)
			return
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			s.werrors.Add(1)
			return
		}
		sg = &seg{f: f, w: bufio.NewWriterSize(f, 64<<10), day: day}
		s.files[path] = sg
	}
	w := sg.w
	w.WriteString(strconv.FormatInt(e.TS.UnixNano(), 10))
	w.WriteByte('\t')
	w.WriteString(strconv.Itoa(e.Sev))
	w.WriteByte('\t')
	w.WriteString(esc(e.Raw))
	if err := w.WriteByte('\n'); err != nil {
		s.werrors.Add(1)
		return
	}
	s.written.Add(1)
}

func (s *Store) flushAll(closeAll bool) {
	today := time.Now().UTC().Format(dayFmt)
	for p, sg := range s.files {
		if err := sg.w.Flush(); err != nil {
			s.werrors.Add(1)
		}
		if closeAll || sg.day != today {
			sg.f.Close()
			delete(s.files, p)
		}
	}
}

// ---------- чтение ----------

type Query struct {
	Devices []string  // пусто = все
	From    time.Time // включительно
	To      time.Time // исключая; используется и как курсор «before»
	Text    string    // подстрока, без учёта регистра (ASCII)
	MaxSev  int       // показывать записи с severity <= MaxSev (отрицательное = все); неизвестная (-1) проходит всегда
	Limit   int
}

func dayStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// Query возвращает записи от новых к старым.
func (s *Store) Query(q Query) ([]model.Entry, error) {
	s.Flush()
	if q.Limit <= 0 {
		q.Limit = 500
	}
	if q.Limit > 5000 {
		q.Limit = 5000
	}
	if q.To.IsZero() {
		q.To = time.Now().Add(time.Minute)
	}
	if q.From.IsZero() {
		q.From = q.To.Add(-24 * time.Hour)
	}
	if q.MaxSev < 0 || q.MaxSev > 7 {
		q.MaxSev = 7
	}
	want := map[string]bool{}
	for _, d := range q.Devices {
		want[d] = true
	}
	needle := asciiLower(q.Text)

	var out []model.Entry
	first := dayStart(q.From)
	for d := dayStart(q.To); !d.Before(first); d = d.AddDate(0, 0, -1) {
		dir := filepath.Join(s.cfg.Dir, d.Format(dayFmt))
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var day []model.Entry
		var dmu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, runtime.GOMAXPROCS(0))
		for _, de := range ents {
			name := de.Name()
			dev := strings.TrimSuffix(strings.TrimSuffix(name, ".gz"), ".log")
			if dev == name || (len(want) > 0 && !want[dev]) {
				continue
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(name, dev string) {
				defer wg.Done()
				defer func() { <-sem }()
				var r []model.Entry
				var err error
				if strings.HasSuffix(name, ".log") {
					r, err = scanFileTail(filepath.Join(dir, name), dev, q, needle)
				} else {
					r, err = scanFile(filepath.Join(dir, name), dev, q, needle) // .gz: читаем целиком
				}
				if err == nil && len(r) > 0 {
					dmu.Lock()
					day = append(day, r...)
					dmu.Unlock()
				}
			}(name, dev)
		}
		wg.Wait()
		sort.Slice(day, func(i, j int) bool { return day[i].TS.After(day[j].TS) })
		if len(day) > q.Limit {
			day = day[:q.Limit]
		}
		out = append(out, day...)
		if len(out) >= q.Limit {
			out = out[:q.Limit]
			break
		}
	}
	return out, nil
}

func scanFile(path, dev string, q Query, needle string) ([]model.Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		r = gz
	}
	fromNs, toNs := q.From.UnixNano(), q.To.UnixNano()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	var res []model.Entry
	for sc.Scan() {
		line := sc.Bytes()
		i := bytes.IndexByte(line, '\t')
		if i < 0 {
			continue
		}
		j := bytes.IndexByte(line[i+1:], '\t')
		if j < 0 {
			continue
		}
		j += i + 1
		ts, err := strconv.ParseInt(string(line[:i]), 10, 64)
		if err != nil || ts < fromNs || ts >= toNs {
			continue
		}
		sev, err := strconv.Atoi(string(line[i+1 : j]))
		if err != nil {
			continue
		}
		if sev >= 0 && sev > q.MaxSev {
			continue
		}
		rawb := line[j+1:]
		if needle != "" && !containsFold(rawb, needle) {
			continue
		}
		res = append(res, model.Entry{TS: time.Unix(0, ts).UTC(), Device: dev, Sev: sev, Raw: unesc(rawb)})
		if len(res) >= 2*q.Limit {
			res = append(res[:0], res[len(res)-q.Limit:]...)
		}
	}
	if len(res) > q.Limit {
		res = res[len(res)-q.Limit:]
	}
	return res, sc.Err()
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func containsFold(hay []byte, needle string) bool {
	n := len(needle)
	for i := 0; i+n <= len(hay); i++ {
		j := 0
		for ; j < n; j++ {
			c := hay[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				break
			}
		}
		if j == n {
			return true
		}
	}
	return n == 0
}

// ---------- обслуживание ----------

// Maintain сжимает дни старше вчерашнего и удаляет дни глубже retention.
func (s *Store) Maintain(now time.Time) (compacted, removed int, err error) {
	today := dayStart(now)
	ents, err := os.ReadDir(s.cfg.Dir)
	if err != nil {
		return
	}
	cutoff := time.Time{}
	if s.cfg.RetentionDays > 0 {
		cutoff = today.AddDate(0, 0, -s.cfg.RetentionDays)
	}
	for _, de := range ents {
		name := de.Name()
		if name == metaDir && de.IsDir() {
			mes, _ := os.ReadDir(filepath.Join(s.cfg.Dir, metaDir))
			for _, m := range mes {
				if d, e := time.Parse(dayFmt, strings.TrimSuffix(m.Name(), ".hb")); e == nil && !cutoff.IsZero() && d.Before(cutoff) {
					os.Remove(filepath.Join(s.cfg.Dir, metaDir, m.Name()))
				}
			}
			continue
		}
		d, e := time.Parse(dayFmt, name)
		if e != nil || !de.IsDir() {
			continue
		}
		dir := filepath.Join(s.cfg.Dir, name)
		if !cutoff.IsZero() && d.Before(cutoff) {
			if os.RemoveAll(dir) == nil {
				removed++
			}
			continue
		}
		if d.Before(today.AddDate(0, 0, -1)) {
			fs, _ := os.ReadDir(dir)
			for _, f := range fs {
				if strings.HasSuffix(f.Name(), ".log") {
					if compress(filepath.Join(dir, f.Name())) == nil {
						compacted++
					}
				}
			}
		}
	}
	return
}

func compress(path string) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	tmp := path + ".gz.tmp"
	out, err := os.Create(tmp)
	if err != nil {
		in.Close()
		return err
	}
	gz := gzip.NewWriter(out)
	_, err = io.Copy(gz, in)
	in.Close()
	if err == nil {
		err = gz.Close()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if err = os.Rename(tmp, path+".gz"); err != nil {
		return err
	}
	return os.Remove(path)
}

// Usage — суммарный размер хранилища и число дней.
func (s *Store) Usage() (bytes int64, days int) {
	ents, _ := os.ReadDir(s.cfg.Dir)
	for _, de := range ents {
		if _, e := time.Parse(dayFmt, de.Name()); e == nil && de.IsDir() {
			days++
		}
	}
	filepath.WalkDir(s.cfg.Dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if fi, e := d.Info(); e == nil {
				bytes += fi.Size()
			}
		}
		return nil
	})
	return
}

// ---------- пропуски сбора ----------

// Heartbeat фиксирует «сборщик жив». По дырам между отметками UI показывает
// периоды, когда логи не принимались (и отсутствие записей ничего не значит).
func (s *Store) Heartbeat(t time.Time) error {
	dir := filepath.Join(s.cfg.Dir, metaDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, t.UTC().Format(dayFmt)+".hb"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(strconv.FormatInt(t.Unix(), 10) + "\n")
	return err
}

type Gap struct{ From, To time.Time }

func (s *Store) Gaps(from, to time.Time, threshold time.Duration) []Gap {
	var marks []int64
	for d := dayStart(from).AddDate(0, 0, -1); !d.After(dayStart(to)); d = d.AddDate(0, 0, 1) {
		b, err := os.ReadFile(filepath.Join(s.cfg.Dir, metaDir, d.Format(dayFmt)+".hb"))
		if err != nil {
			continue
		}
		for _, ln := range strings.Fields(string(b)) {
			if v, e := strconv.ParseInt(ln, 10, 64); e == nil {
				marks = append(marks, v)
			}
		}
	}
	sort.Slice(marks, func(i, j int) bool { return marks[i] < marks[j] })
	var gaps []Gap
	add := func(a, b time.Time) {
		if b.After(from) && a.Before(to) {
			gaps = append(gaps, Gap{a, b})
		}
	}
	for i := 1; i < len(marks); i++ {
		if time.Duration(marks[i]-marks[i-1])*time.Second > threshold {
			add(time.Unix(marks[i-1], 0).UTC(), time.Unix(marks[i], 0).UTC())
		}
	}
	if n := len(marks); n > 0 {
		if last := time.Unix(marks[n-1], 0).UTC(); time.Since(last) > threshold {
			add(last, time.Now().UTC())
		}
	}
	return gaps
}

// ---------- служебные операции ----------

// run выполняет fn в горутине-писателе (единственном владельце открытых файлов).
func (s *Store) run(fn func()) {
	done := make(chan struct{})
	select {
	case s.ctl <- func() { fn(); close(done) }:
		<-done
	case <-s.quit:
	}
}

// PurgeDevice удаляет все сырые логи устройства. Возвращает число удалённых файлов.
func (s *Store) PurgeDevice(id string) (removed int) {
	s.run(func() {
		s.drain()
		for p, sg := range s.files {
			if filepath.Base(p) == id+".log" {
				sg.w.Flush()
				sg.f.Close()
				delete(s.files, p)
			}
		}
		ents, _ := os.ReadDir(s.cfg.Dir)
		for _, de := range ents {
			if _, err := time.Parse(dayFmt, de.Name()); err != nil || !de.IsDir() {
				continue
			}
			for _, suf := range []string{".log", ".log.gz"} {
				if os.Remove(filepath.Join(s.cfg.Dir, de.Name(), id+suf)) == nil {
					removed++
				}
			}
		}
	})
	return
}

// ScanAll вызывает fn для всех записей: дни по возрастанию, внутри дня — по файлам устройств.
func (s *Store) ScanAll(fn func(model.Entry)) error {
	s.Flush()
	ents, err := os.ReadDir(s.cfg.Dir)
	if err != nil {
		return err
	}
	var days []string
	for _, de := range ents {
		if _, e := time.Parse(dayFmt, de.Name()); e == nil && de.IsDir() {
			days = append(days, de.Name())
		}
	}
	sort.Strings(days)
	for _, d := range days {
		fs, _ := os.ReadDir(filepath.Join(s.cfg.Dir, d))
		for _, f := range fs {
			name := f.Name()
			dev := strings.TrimSuffix(strings.TrimSuffix(name, ".gz"), ".log")
			if dev == name {
				continue
			}
			if err := readAll(filepath.Join(s.cfg.Dir, d, name), dev, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

func readAll(path, dev string, fn func(model.Entry)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Bytes()
		i := bytes.IndexByte(line, '\t')
		if i < 0 {
			continue
		}
		j := bytes.IndexByte(line[i+1:], '\t')
		if j < 0 {
			continue
		}
		j += i + 1
		ts, err1 := strconv.ParseInt(string(line[:i]), 10, 64)
		sev, err2 := strconv.Atoi(string(line[i+1 : j]))
		if err1 != nil || err2 != nil {
			continue
		}
		fn(model.Entry{TS: time.Unix(0, ts).UTC(), Device: dev, Sev: sev, Raw: unesc(line[j+1:])})
	}
	return sc.Err()
}

// ---------- чтение с конца (быстрый путь для «последние N записей») ----------
//
// Файл дня упорядочен по времени приёма, поэтому границу "To" находим бинарным
// поиском по смещениям, а дальше читаем блоками назад, пока не наберём Limit
// записей или не дойдём до From. Стоимость ~ O(Limit), а не O(размер файла).

const tailBlock = 64 << 10

// lineStart — смещение начала первой строки, начинающейся в позиции >= off.
func lineStart(f *os.File, size, off int64) int64 {
	if off <= 0 {
		return 0
	}
	if off >= size {
		return size
	}
	buf := make([]byte, 4096)
	for pos := off - 1; pos < size; {
		n, _ := f.ReadAt(buf, pos)
		if n <= 0 {
			return size
		}
		if i := bytes.IndexByte(buf[:n], '\n'); i >= 0 {
			return pos + int64(i) + 1
		}
		pos += int64(n)
	}
	return size
}

func tsAt(f *os.File, start, size int64) (int64, bool) {
	if start >= size {
		return 0, false
	}
	var buf [32]byte
	n, _ := f.ReadAt(buf[:], start)
	i := bytes.IndexByte(buf[:n], '\t')
	if i < 0 {
		return 0, false
	}
	v, err := strconv.ParseInt(string(buf[:i]), 10, 64)
	return v, err == nil
}

// endBefore возвращает смещение, левее которого все строки имеют ts < toNs.
func endBefore(f *os.File, size, toNs int64) int64 {
	lo, hi := int64(0), size
	for lo < hi {
		mid := lo + (hi-lo)/2
		ts, ok := tsAt(f, lineStart(f, size, mid), size)
		if !ok || ts >= toNs {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lineStart(f, size, lo)
}

// completeEnd — смещение сразу после последнего '\n' (отсекает недописанную строку).
func completeEnd(f *os.File, size int64) int64 {
	for pos := size; pos > 0; {
		n := int64(tailBlock)
		if pos < n {
			n = pos
		}
		buf := make([]byte, n)
		f.ReadAt(buf, pos-n)
		if i := bytes.LastIndexByte(buf, '\n'); i >= 0 {
			return pos - n + int64(i) + 1
		}
		pos -= n
	}
	return 0
}

var tailPool = sync.Pool{New: func() any { return make([]byte, tailBlock+tailCarryMax) }}

const tailCarryMax = 1 << 20 // строки длиннее 1 МБ при чтении с конца пропускаются

func atoi64(b []byte) (int64, bool) {
	if len(b) == 0 || len(b) > 19 {
		return 0, false
	}
	var v int64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int64(c-'0')
	}
	return v, true
}

func scanFileTail(path, dev string, q Query, needle string) ([]model.Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := fi.Size()
	end := endBefore(f, size, q.To.UnixNano())
	if ce := completeEnd(f, size); end > ce {
		end = ce
	}
	fromNs, toNs := q.From.UnixNano(), q.To.UnixNano()

	buf := tailPool.Get().([]byte)
	defer tailPool.Put(buf)
	var res []model.Entry
	carryLen := 0
	pos := end

	// process возвращает true, когда сканирование нужно закончить.
	process := func(line []byte) bool {
		if len(line) == 0 {
			return false
		}
		a := bytes.IndexByte(line, '\t')
		if a < 0 {
			return false
		}
		b := bytes.IndexByte(line[a+1:], '\t')
		if b < 0 {
			return false
		}
		b += a + 1
		ts, ok1 := atoi64(line[:a])
		if !ok1 {
			return false
		}
		if ts < fromNs {
			return true // файл упорядочен по времени: дальше только старее
		}
		if ts >= toNs {
			return false
		}
		sev := -1
		if sb := line[a+1 : b]; len(sb) == 1 && sb[0] >= '0' && sb[0] <= '7' {
			sev = int(sb[0] - '0')
		} else if !(len(sb) == 2 && sb[0] == '-' && sb[1] == '1') {
			return false
		}
		if sev > q.MaxSev {
			return false
		}
		rawb := line[b+1:]
		if needle != "" && !containsFold(rawb, needle) {
			return false
		}
		res = append(res, model.Entry{TS: time.Unix(0, ts).UTC(), Device: dev, Sev: sev, Raw: unesc(rawb)})
		return len(res) >= q.Limit
	}

	for pos > 0 {
		n := int64(tailBlock)
		if pos < n {
			n = pos
		}
		start := pos - n
		// Блок читаем вплотную перед «хвостом» недочитанной строки: данные идут подряд.
		if _, err := f.ReadAt(buf[tailBlock-int(n):tailBlock], start); err != nil {
			return res, err
		}
		data := buf[tailBlock-int(n) : tailBlock+carryLen]
		hi := len(data)
		for {
			i := bytes.LastIndexByte(data[:hi], '\n')
			if i < 0 {
				if start == 0 {
					if process(data[:hi]) {
						return res, nil
					}
				} else if hi <= tailCarryMax {
					copy(buf[tailBlock:], data[:hi]) // memmove, области могут пересекаться
					carryLen = hi
				} else {
					carryLen = 0
				}
				break
			}
			if process(data[i+1 : hi]) {
				return res, nil
			}
			hi = i
		}
		pos = start
	}
	return res, nil
}
