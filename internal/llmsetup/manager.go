// Package llmsetup — установка и запуск локальной модели «в один клик».
//
// Что делает: скачивает llama-server (релизы llama.cpp на GitHub) и GGUF-модель
// (Hugging Face), проверяет целостность, запускает llama-server как дочерний
// процесс на 127.0.0.1 и сообщает приложению его адрес.
//
// Сеть используется только по явной команде пользователя и только для скачивания
// двух артефактов; данные журналов никуда не отправляются. Для изолированных сетей
// предусмотрен ручной вариант: положить .gguf в <data>/llm/models.
package llmsetup

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Model struct {
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	Repo     string  `json:"repo"`
	File     string  `json:"file"`
	SizeGB   float64 `json:"size_gb"`
	MinRAMGB int     `json:"min_ram_gb"`
	License  string  `json:"license"`
	Note     string  `json:"note"`
}

// Builtin — проверенные одиночные GGUF-файлы (официальный репозиторий Qwen режет 7B на части,
// поэтому берём репозитории с цельным файлом). Контрольная сумма запрашивается у Hugging Face
// в момент загрузки: в этих репозиториях файлы перезаливались, вшитый хэш устарел бы.
// Свои модели добавляются в <data>/llm/catalog.json (массив объектов с теми же полями).
var Builtin = []Model{
	{ID: "qwen2.5-3b", Title: "Qwen2.5 3B Instruct (Q4_K_M)", Repo: "bartowski/Qwen2.5-3B-Instruct-GGUF",
		File: "Qwen2.5-3B-Instruct-Q4_K_M.gguf", SizeGB: 1.93, MinRAMGB: 6,
		License: "Qwen Research License (возможны ограничения коммерческого использования, проверьте условия на странице модели)",
		Note:    "Для серверов с 8 ГБ RAM: быстрее, но слабее."},
	{ID: "qwen2.5-7b", Title: "Qwen2.5 7B Instruct (Q4_K_M)", Repo: "bartowski/Qwen2.5-7B-Instruct-GGUF",
		File: "Qwen2.5-7B-Instruct-Q4_K_M.gguf", SizeGB: 4.68, MinRAMGB: 12,
		License: "Apache 2.0", Note: "Для 16 ГБ RAM: лучшее качество из предложенных."},
}

type Config struct {
	Threads   int    `json:"threads"`
	Ctx       int    `json:"ctx"`
	Port      int    `json:"port"`
	AutoStart bool   `json:"autostart"`
	Model     string `json:"model"`   // файл последней запущенной модели
	Variant   string `json:"variant"` // cpu | vulkan
}

type RuntimeInfo struct {
	Tag     string `json:"tag"`
	Variant string `json:"variant"`
	Dir     string `json:"dir"`
	Exe     string `json:"exe"`
}

type Job struct {
	mu          sync.Mutex
	State       string // running | done | error | canceled
	Step, Note  string
	Err         string
	Done, Total int64
	cancel      context.CancelFunc
	lastDone    int64
	lastT       time.Time
	speed       int64
}

type JobView struct {
	State string `json:"state"`
	Step  string `json:"step"`
	Note  string `json:"note"`
	Err   string `json:"err"`
	Done  int64  `json:"done"`
	Total int64  `json:"total"`
	Speed int64  `json:"speed_bps"`
}

func (j *Job) set(step string) { j.mu.Lock(); j.Step = step; j.Done, j.Total = 0, 0; j.mu.Unlock() }
func (j *Job) view() JobView {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	if now.Sub(j.lastT) >= 700*time.Millisecond {
		if !j.lastT.IsZero() && j.Done >= j.lastDone {
			j.speed = int64(float64(j.Done-j.lastDone) / now.Sub(j.lastT).Seconds())
		}
		j.lastDone, j.lastT = j.Done, now
	}
	return JobView{j.State, j.Step, j.Note, j.Err, j.Done, j.Total, j.speed}
}

type ModelStatus struct {
	Model
	Installed   bool  `json:"installed"`
	Bytes       int64 `json:"bytes"`
	Recommended bool  `json:"recommended"`
	Enough      bool  `json:"enough_ram"`
}
type LocalFile struct {
	File  string `json:"file"`
	Bytes int64  `json:"bytes"`
}
type ServerView struct {
	State string `json:"state"` // stopped | starting | ready | crashed
	Model string `json:"model"`
	URL   string `json:"url"`
	Err   string `json:"err"`
	Ctx   int    `json:"ctx"` // окно контекста, с которым запущен llama-server (0, если не запущен)
}
type Status struct {
	OS       string        `json:"os"`
	Arch     string        `json:"arch"`
	RAMGB    float64       `json:"ram_gb"`
	Runtime  *RuntimeInfo  `json:"runtime"`
	Models   []ModelStatus `json:"models"`
	Local    []LocalFile   `json:"local"`
	Job      *JobView      `json:"job"`
	Server   ServerView    `json:"server"`
	Config   Config        `json:"config"`
	Variants []string      `json:"variants"`
}

type Manager struct {
	dir    string
	logf   func(string, ...any)
	onURL  func(string)
	HTTP   *http.Client
	GHAPI  string // https://api.github.com
	GHBase string // https://github.com
	HFBase string // https://huggingface.co
	goos   string
	goarch string

	mu       sync.Mutex
	cfg      Config
	catalog  []Model
	job      *Job
	cmd      *exec.Cmd
	srvState string
	srvModel string
	srvCtx   int
	srvURL   string
	srvErr   string
}

func New(dir string, logf func(string, ...any), onURL func(string)) (*Manager, error) {
	// Держим каталог данных абсолютным: иначе относительный путь к llama-server
	// ломается, когда у дочернего процесса задан свой рабочий каталог.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(filepath.Join(dir, "models"), 0o755); err != nil {
		return nil, err
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if onURL == nil {
		onURL = func(string) {}
	}
	m := &Manager{
		dir: dir, logf: logf, onURL: onURL, goos: runtime.GOOS, goarch: runtime.GOARCH,
		GHAPI: "https://api.github.com", GHBase: "https://github.com", HFBase: "https://huggingface.co",
		HTTP: &http.Client{Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 20 * time.Second, ResponseHeaderTimeout: 60 * time.Second,
			DialContext: (&net.Dialer{Timeout: 20 * time.Second}).DialContext,
		}},
		srvState: "stopped",
		cfg:      Config{Threads: runtime.NumCPU(), Ctx: 8192, Port: 8081, Variant: "cpu"},
	}
	var saved Config
	if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil && json.Unmarshal(b, &saved) == nil {
		if saved.Threads > 0 {
			m.cfg.Threads = saved.Threads
		}
		if saved.Ctx >= 1024 {
			m.cfg.Ctx = saved.Ctx
		}
		if saved.Port > 0 {
			m.cfg.Port = saved.Port
		}
		m.cfg.AutoStart, m.cfg.Model = saved.AutoStart, saved.Model
		if saved.Variant != "" {
			m.cfg.Variant = saved.Variant
		}
	}
	m.catalog = append([]Model(nil), Builtin...)
	if b, err := os.ReadFile(filepath.Join(dir, "catalog.json")); err == nil {
		var extra []Model
		if json.Unmarshal(b, &extra) == nil {
			for _, e := range extra {
				if e.ID == "" || e.Repo == "" || e.File == "" {
					continue
				}
				replaced := false
				for i := range m.catalog {
					if m.catalog[i].ID == e.ID {
						m.catalog[i], replaced = e, true
					}
				}
				if !replaced {
					m.catalog = append(m.catalog, e)
				}
			}
		}
	}
	return m, nil
}

func (m *Manager) modelsDir() string { return filepath.Join(m.dir, "models") }
func (m *Manager) saveCfg() {
	b, _ := json.MarshalIndent(m.cfg, "", "  ")
	os.WriteFile(filepath.Join(m.dir, "config.json"), b, 0o644)
}

func (m *Manager) runtimeInfo() (*RuntimeInfo, bool) {
	b, err := os.ReadFile(filepath.Join(m.dir, "runtime", "current.json"))
	if err != nil {
		return nil, false
	}
	var r RuntimeInfo
	if json.Unmarshal(b, &r) != nil {
		return nil, false
	}
	if _, err := os.Stat(r.Exe); err != nil {
		return nil, false
	}
	return &r, true
}

func (m *Manager) Variants() []string {
	switch {
	case m.goos == "windows" && m.goarch == "amd64", m.goos == "linux" && m.goarch == "amd64":
		return []string{"cpu", "vulkan"}
	}
	return []string{"cpu"}
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	ram := float64(totalRAM()) / (1 << 30)
	st := Status{OS: m.goos, Arch: m.goarch, RAMGB: ram, Config: m.cfg, Variants: m.Variants(), Local: []LocalFile{}, Models: []ModelStatus{},
		Server: ServerView{m.srvState, m.srvModel, m.srvURL, m.srvErr, m.srvCtx}}
	if r, ok := m.runtimeInfo(); ok {
		st.Runtime = r
	}
	known := map[string]bool{}
	best := -1
	for i, mod := range m.catalog {
		ms := ModelStatus{Model: mod, Enough: ram == 0 || ram >= float64(mod.MinRAMGB)}
		if fi, err := os.Stat(filepath.Join(m.modelsDir(), mod.File)); err == nil {
			ms.Installed, ms.Bytes = true, fi.Size()
		}
		known[mod.File] = true
		if ms.Enough && (best < 0 || mod.MinRAMGB > m.catalog[best].MinRAMGB) {
			best = i
		}
		st.Models = append(st.Models, ms)
	}
	if best >= 0 {
		st.Models[best].Recommended = true
	}
	ents, _ := os.ReadDir(m.modelsDir())
	for _, e := range ents {
		if strings.HasSuffix(strings.ToLower(e.Name()), ".gguf") && !known[e.Name()] {
			if fi, err := e.Info(); err == nil {
				st.Local = append(st.Local, LocalFile{e.Name(), fi.Size()})
			}
		}
	}
	if m.job != nil {
		v := m.job.view()
		st.Job = &v
	}
	return st
}

func (m *Manager) SetConfig(threads, ctx int, autostart bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if threads > 0 && threads <= 256 {
		m.cfg.Threads = threads
	}
	if ctx >= 1024 && ctx <= 131072 {
		m.cfg.Ctx = ctx
	}
	m.cfg.AutoStart = autostart
	m.saveCfg()
}

// ---------- загрузка файлов ----------

type countWriter struct {
	w   io.Writer
	job *Job
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.job.mu.Lock()
	c.job.Done += int64(n)
	c.job.mu.Unlock()
	return n, err
}

// download скачивает url в dest с докачкой (.part), проверяет размер, магическое число и SHA-256.
// verified=true, если хэш был известен и совпал.
func (m *Manager) download(ctx context.Context, url, dest string, wantSize int64, wantSHA string, magic string, job *Job) (verified bool, err error) {
	if _, e := hex.DecodeString(wantSHA); e != nil || len(wantSHA) != 64 {
		wantSHA = "" // некорректный или отсутствующий хэш от сервера считаем неизвестным
	}
	part := dest + ".part"
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return false, err
	}
	var off int64
	if fi, e := os.Stat(part); e == nil {
		off = fi.Size()
	}
	if wantSize > 0 && off > wantSize {
		os.Remove(part)
		off = 0
	}
	if wantSize > 0 && off == wantSize {
		goto verify
	}
	{
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		req.Header.Set("User-Agent", "mtlog")
		if off > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", off))
		}
		resp, derr := m.HTTP.Do(req)
		if derr != nil {
			return false, derr
		}
		defer resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK:
			off = 0
		case http.StatusPartialContent:
		default:
			return false, fmt.Errorf("сервер ответил HTTP %d для %s", resp.StatusCode, url)
		}
		flags := os.O_CREATE | os.O_WRONLY
		if off == 0 {
			flags |= os.O_TRUNC
		} else {
			flags |= os.O_APPEND
		}
		f, ferr := os.OpenFile(part, flags, 0o644)
		if ferr != nil {
			return false, ferr
		}
		job.mu.Lock()
		job.Done, job.Total = off, 0
		if resp.ContentLength > 0 {
			job.Total = off + resp.ContentLength
		}
		job.mu.Unlock()
		_, cerr := io.CopyBuffer(&countWriter{f, job}, resp.Body, make([]byte, 256<<10))
		if clerr := f.Close(); cerr == nil {
			cerr = clerr
		}
		if cerr != nil {
			return false, fmt.Errorf("загрузка прервана (%v); при повторе продолжится с места остановки", cerr)
		}
	}
verify:
	job.set("Проверка файла…")
	fi, err := os.Stat(part)
	if err != nil {
		return false, err
	}
	if wantSize > 0 && fi.Size() != wantSize {
		return false, fmt.Errorf("размер файла %d не совпал с ожидаемым %d", fi.Size(), wantSize)
	}
	f, err := os.Open(part)
	if err != nil {
		return false, err
	}
	if magic != "" {
		hdr := make([]byte, len(magic))
		if _, err := io.ReadFull(f, hdr); err != nil || string(hdr) != magic {
			f.Close()
			os.Remove(part)
			return false, fmt.Errorf("скачанный файл не похож на ожидаемый формат (%s): возможно, сервер вернул страницу с ошибкой", magic)
		}
		f.Seek(0, io.SeekStart)
	}
	if wantSHA != "" {
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			f.Close()
			return false, err
		}
		if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, wantSHA) {
			f.Close()
			os.Remove(part)
			return false, fmt.Errorf("контрольная сумма не совпала (получено %s…, ожидалось %s…): файл удалён", got[:12], strings.ToLower(wantSHA)[:12])
		}
		verified = true
	}
	f.Close()
	return verified, os.Rename(part, dest)
}

// hfMeta запрашивает у Hugging Face ожидаемый SHA-256 и размер файла (заголовки X-Linked-*).
func (m *Manager) hfMeta(ctx context.Context, mod Model) (sha string, size int64, err error) {
	cl := &http.Client{Transport: m.HTTP.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, "HEAD", m.HFBase+"/"+mod.Repo+"/resolve/main/"+mod.File, nil)
	req.Header.Set("User-Agent", "mtlog")
	resp, err := cl.Do(req)
	if err != nil {
		return "", 0, err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 && (resp.StatusCode < 300 || resp.StatusCode > 399) {
		return "", 0, fmt.Errorf("файл модели недоступен: HTTP %d (%s/%s)", resp.StatusCode, mod.Repo, mod.File)
	}
	sha = strings.Trim(strings.TrimPrefix(resp.Header.Get("X-Linked-ETag"), "W/"), `"`)
	if len(sha) != 64 {
		sha = ""
	}
	size, _ = strconv.ParseInt(resp.Header.Get("X-Linked-Size"), 10, 64)
	return sha, size, nil
}

// ---------- llama.cpp (runtime) ----------

type release struct {
	Tag, Name, URL, SHA string
	Size                int64
}

func (m *Manager) assetToken(variant string) (string, string, error) {
	switch {
	case m.goos == "windows" && m.goarch == "amd64" && variant == "cpu":
		return "win-cpu-x64.zip", "zip", nil
	case m.goos == "windows" && m.goarch == "amd64" && variant == "vulkan":
		return "win-vulkan-x64.zip", "zip", nil
	case m.goos == "windows" && m.goarch == "arm64":
		return "win-cpu-arm64.zip", "zip", nil
	case m.goos == "linux" && m.goarch == "amd64" && variant == "vulkan":
		return "ubuntu-vulkan-x64.tar.gz", "tgz", nil
	case m.goos == "linux" && m.goarch == "amd64":
		return "ubuntu-x64.tar.gz", "tgz", nil
	case m.goos == "linux" && m.goarch == "arm64":
		return "ubuntu-arm64.tar.gz", "tgz", nil
	}
	return "", "", fmt.Errorf("для %s/%s готовой сборки llama.cpp нет: установите llama-server вручную", m.goos, m.goarch)
}

// pinnedTag — последняя известная сборка llama.cpp с готовыми бинарниками.
// Нужна только как резерв, если GitHub API недоступен или исчерпан лимит запросов.
const pinnedTag = "b12835"

type ghAsset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
}

type ghRelease struct {
	Tag    string    `json:"tag_name"`
	Assets []ghAsset `json:"assets"`
}

// listReleases запрашивает последние релизы llama.cpp. Нельзя использовать
// /releases/latest: там сейчас отдаётся «v1.1.0» без бинарников (только
// nightly-tag.txt), а нужные ночные сборки помечены как prerelease. Поэтому
// перебираем список и ищем релиз, в котором есть подходящий ассет.
func (m *Manager) listReleases(ctx context.Context) ([]ghRelease, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", m.GHAPI+"/repos/ggml-org/llama.cpp/releases?per_page=30", nil)
	req.Header.Set("User-Agent", "mtlog")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := m.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API: HTTP %d", resp.StatusCode)
	}
	var rels []ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&rels); err != nil {
		return nil, err
	}
	return rels, nil
}

func pickRelease(rels []ghRelease, tok string) (release, bool) {
	for _, rel := range rels {
		for _, a := range rel.Assets {
			if strings.HasPrefix(a.Name, "llama-") && strings.HasSuffix(a.Name, "-bin-"+tok) {
				return release{rel.Tag, a.Name, a.URL, strings.TrimPrefix(a.Digest, "sha256:"), a.Size}, true
			}
		}
	}
	return release{}, false
}

// isNightlyTag сообщает, похож ли тег на ночную сборку llama.cpp (b12345).
// Релиз «v1.1.0» выглядит иначе и бинарников не содержит.
func isNightlyTag(tag string) bool {
	if len(tag) < 2 || tag[0] != 'b' {
		return false
	}
	for _, r := range tag[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// latestNightlyTag — запасной путь, когда GitHub API ограничил запросы:
// берём тег из редиректа /releases/latest, но только если это ночная сборка.
func (m *Manager) latestNightlyTag(ctx context.Context) (string, error) {
	cl := &http.Client{Transport: m.HTTP.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, "HEAD", m.GHBase+"/ggml-org/llama.cpp/releases/latest", nil)
	req.Header.Set("User-Agent", "mtlog")
	resp, err := cl.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	tag := loc[strings.LastIndex(loc, "/")+1:]
	if !isNightlyTag(tag) {
		return "", fmt.Errorf("последний релиз %q не содержит бинарников", tag)
	}
	return tag, nil
}

func (m *Manager) resolveRelease(ctx context.Context, variant string) (release, string, error) {
	tok, kind, err := m.assetToken(variant)
	if err != nil {
		return release{}, "", err
	}
	rels, lerr := m.listReleases(ctx)
	if lerr != nil {
		m.logf("llm: список релизов GitHub недоступен (%v)", lerr)
	} else if r, ok := pickRelease(rels, tok); ok {
		return r, kind, nil
	} else if len(rels) > 0 {
		m.logf("llm: в релизах llama.cpp (последний %s) нет ассета -bin-%s", rels[0].Tag, tok)
	}
	// Запасной путь 1: тег из редиректа /releases/latest, если это bNNNN.
	if tag, err := m.latestNightlyTag(ctx); err == nil {
		name := "llama-" + tag + "-bin-" + tok
		return release{Tag: tag, Name: name, URL: m.GHBase + "/ggml-org/llama.cpp/releases/download/" + tag + "/" + name}, kind, nil
	} else {
		m.logf("llm: резервный тег не подошёл (%v)", err)
	}
	// Запасной путь 2: закреплённая сборка. Нужен, если API ограничил запросы,
	// а /releases/latest отдаёт релиз без бинарников.
	m.logf("llm: использую закреплённую сборку %s", pinnedTag)
	name := "llama-" + pinnedTag + "-bin-" + tok
	return release{Tag: pinnedTag, Name: name, URL: m.GHBase + "/ggml-org/llama.cpp/releases/download/" + pinnedTag + "/" + name}, kind, nil
}

func within(dest, target string) bool {
	return target == dest || strings.HasPrefix(target, dest+string(os.PathSeparator))
}

func extract(archive, kind, dest string) error {
	os.RemoveAll(dest)
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	dest, _ = filepath.Abs(dest)
	safe := func(name string) (string, error) {
		t := filepath.Join(dest, filepath.FromSlash(name))
		if !within(dest, t) {
			return "", fmt.Errorf("небезопасный путь в архиве: %q", name)
		}
		return t, nil
	}
	if kind == "zip" {
		zr, err := zip.OpenReader(archive)
		if err != nil {
			return err
		}
		defer zr.Close()
		for _, f := range zr.File {
			t, err := safe(f.Name)
			if err != nil {
				return err
			}
			if f.FileInfo().IsDir() {
				os.MkdirAll(t, 0o755)
				continue
			}
			if f.Mode()&os.ModeSymlink != 0 {
				continue
			}
			os.MkdirAll(filepath.Dir(t), 0o755)
			rc, err := f.Open()
			if err != nil {
				return err
			}
			out, err := os.OpenFile(t, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
			if err != nil {
				rc.Close()
				return err
			}
			_, err = io.Copy(out, rc)
			rc.Close()
			out.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		t, err := safe(h.Name)
		if err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			os.MkdirAll(t, 0o755)
		case tar.TypeReg:
			os.MkdirAll(filepath.Dir(t), 0o755)
			out, err := os.OpenFile(t, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(h.Mode)&0o777|0o644)
			if err != nil {
				return err
			}
			_, err = io.Copy(out, tr)
			out.Close()
			if err != nil {
				return err
			}
		case tar.TypeSymlink:
			if filepath.IsAbs(h.Linkname) || !within(dest, filepath.Join(filepath.Dir(t), h.Linkname)) {
				continue
			}
			os.MkdirAll(filepath.Dir(t), 0o755)
			os.Remove(t)
			os.Symlink(h.Linkname, t)
		}
	}
}

func findExe(dir, goos string) string {
	name := "llama-server"
	if goos == "windows" {
		name += ".exe"
	}
	var found string
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == name && found == "" {
			found = p
		}
		return nil
	})
	return found
}

func (m *Manager) installRuntime(ctx context.Context, variant string, job *Job) error {
	job.set("Определяю версию llama.cpp…")
	rel, kind, err := m.resolveRelease(ctx, variant)
	if err != nil {
		return err
	}
	job.set("Скачивание llama.cpp " + rel.Tag + " (" + variant + ")")
	tmp := filepath.Join(m.dir, "tmp", rel.Name)
	ver, err := m.download(ctx, rel.URL, tmp, rel.Size, rel.SHA, "", job)
	if err != nil {
		return err
	}
	job.set("Распаковка…")
	dest := filepath.Join(m.dir, "runtime", rel.Tag+"-"+variant)
	if err := extract(tmp, kind, dest); err != nil {
		return err
	}
	os.Remove(tmp)
	exe := findExe(dest, m.goos)
	if exe == "" {
		return errors.New("в архиве нет llama-server")
	}
	os.Chmod(exe, 0o755)
	b, _ := json.MarshalIndent(RuntimeInfo{rel.Tag, variant, dest, exe}, "", "  ")
	if err := os.WriteFile(filepath.Join(m.dir, "runtime", "current.json"), b, 0o644); err != nil {
		return err
	}
	ents, _ := os.ReadDir(filepath.Join(m.dir, "runtime"))
	for _, e := range ents {
		if e.IsDir() && filepath.Join(m.dir, "runtime", e.Name()) != dest {
			os.RemoveAll(filepath.Join(m.dir, "runtime", e.Name()))
		}
	}
	job.mu.Lock()
	if ver {
		job.Note = "llama.cpp: SHA-256 проверен. "
	} else {
		job.Note = "llama.cpp: контрольная сумма от GitHub не получена, целостность не проверена. "
	}
	job.mu.Unlock()
	return nil
}

func (m *Manager) downloadModel(ctx context.Context, mod Model, job *Job) error {
	job.set("Запрашиваю контрольную сумму модели…")
	sha, size, err := m.hfMeta(ctx, mod)
	if err != nil {
		return err
	}
	job.set("Скачивание модели " + mod.File)
	ver, err := m.download(ctx, m.HFBase+"/"+mod.Repo+"/resolve/main/"+mod.File, filepath.Join(m.modelsDir(), mod.File), size, sha, "GGUF", job)
	if err != nil {
		return err
	}
	job.mu.Lock()
	if ver {
		job.Note += "Модель: SHA-256 совпал с Hugging Face."
	} else {
		job.Note += "Модель: Hugging Face не отдал контрольную сумму, проверены только размер и формат GGUF."
	}
	job.mu.Unlock()
	return nil
}

// Install ставит llama.cpp (если нет или другой вариант) и модель; при start — запускает.
func (m *Manager) Install(modelID, variant string, start bool) error {
	m.mu.Lock()
	if m.job != nil && m.job.State == "running" {
		m.mu.Unlock()
		return errors.New("уже идёт загрузка")
	}
	var mod *Model
	for i := range m.catalog {
		if m.catalog[i].ID == modelID {
			mod = &m.catalog[i]
		}
	}
	if mod == nil {
		m.mu.Unlock()
		return errors.New("неизвестная модель")
	}
	if variant == "" {
		variant = "cpu"
	}
	ok := false
	for _, v := range m.Variants() {
		ok = ok || v == variant
	}
	if !ok {
		m.mu.Unlock()
		return errors.New("вариант llama.cpp не поддерживается на этой платформе")
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &Job{State: "running", cancel: cancel, Step: "Подготовка…"}
	m.job = job
	mod2 := *mod
	m.cfg.Variant = variant
	m.saveCfg()
	m.mu.Unlock()

	go func() {
		fail := func(err error) {
			job.mu.Lock()
			if ctx.Err() != nil {
				job.State, job.Err = "canceled", "загрузка отменена; файл можно докачать повторным нажатием"
			} else {
				job.State, job.Err = "error", err.Error()
			}
			job.mu.Unlock()
		}
		m.mu.Lock()
		rt, have := m.runtimeInfo()
		m.mu.Unlock()
		if !have || rt.Variant != variant {
			if err := m.installRuntime(ctx, variant, job); err != nil {
				fail(err)
				return
			}
		}
		if _, err := os.Stat(filepath.Join(m.modelsDir(), mod2.File)); err != nil {
			if err := m.downloadModel(ctx, mod2, job); err != nil {
				fail(err)
				return
			}
		}
		if start {
			job.set("Запуск модели…")
			if err := m.Start(mod2.File); err != nil {
				fail(err)
				return
			}
		}
		job.mu.Lock()
		job.State, job.Step = "done", "Готово"
		job.mu.Unlock()
	}()
	return nil
}

func (m *Manager) Cancel() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.job != nil && m.job.State == "running" && m.job.cancel != nil {
		m.job.cancel()
	}
}

func (m *Manager) DeleteModel(file string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	file = filepath.Base(file)
	if m.cmd != nil && m.srvModel == file {
		return errors.New("модель запущена: сначала остановите")
	}
	if !strings.HasSuffix(strings.ToLower(file), ".gguf") {
		return errors.New("можно удалять только .gguf")
	}
	os.Remove(filepath.Join(m.modelsDir(), file+".part"))
	return os.Remove(filepath.Join(m.modelsDir(), file))
}

// ---------- запуск llama-server ----------

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func portFree(p int) bool {
	l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p))
	if err != nil {
		return false
	}
	l.Close()
	return true
}

// healthClient проверяет локальный llama-server: без прокси и с таймаутом,
// чтобы зависший /health не блокировал ожидание готовности навсегда.
var healthClient = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}

// logTail возвращает последние n байт server.log — по ним видно, почему
// llama-server завершился (нехватка памяти, неподдерживаемая инструкция CPU и т.п.).
func (m *Manager) logTail(n int64) string {
	f, err := os.Open(filepath.Join(m.dir, "server.log"))
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	off := fi.Size() - n
	if off < 0 {
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, n))
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(b))
	if len(s) > 1800 {
		s = "…" + s[len(s)-1800:]
	}
	return s
}

func (m *Manager) Start(file string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cmd != nil {
		return errors.New("модель уже запущена")
	}
	rt, ok := m.runtimeInfo()
	if !ok {
		return errors.New("llama.cpp не установлен")
	}
	file = filepath.Base(file)
	// Абсолютные пути обязательны: у дочернего процесса свой рабочий каталог,
	// и относительный путь к exe/модели в нём уже не найдётся (особенно на Linux).
	exe, err := filepath.Abs(rt.Exe)
	if err != nil {
		return fmt.Errorf("не удалось определить путь к llama-server: %v", err)
	}
	mp, err := filepath.Abs(filepath.Join(m.modelsDir(), file))
	if err != nil {
		return fmt.Errorf("не удалось определить путь к модели: %v", err)
	}
	if _, err := os.Stat(mp); err != nil {
		return errors.New("файл модели не найден: " + file)
	}
	port := m.cfg.Port
	if !portFree(port) {
		port = freePort()
	}
	args := []string{"-m", mp, "-c", strconv.Itoa(m.cfg.Ctx), "--host", "127.0.0.1", "--port", strconv.Itoa(port), "-t", strconv.Itoa(m.cfg.Threads)}
	cmd := exec.Command(exe, args...)
	cmd.Dir = filepath.Dir(exe)
	cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+filepath.Dir(exe))
	lf, err := os.OpenFile(filepath.Join(m.dir, "server.log"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err == nil {
		cmd.Stdout, cmd.Stderr = lf, lf
	}
	if err := cmd.Start(); err != nil {
		if lf != nil {
			lf.Close()
		}
		return fmt.Errorf("не удалось запустить llama-server: %v", err)
	}
	url := "http://127.0.0.1:" + strconv.Itoa(port)
	m.cmd, m.srvState, m.srvModel, m.srvURL, m.srvErr = cmd, "starting", file, url, ""
	m.srvCtx = m.cfg.Ctx
	m.cfg.Model = file
	m.saveCfg()
	m.logf("llm: запущен llama-server pid=%d модель=%s порт=%d", cmd.Process.Pid, file, port)

	go func() {
		werr := cmd.Wait()
		if lf != nil {
			lf.Close()
		}
		tail := m.logTail(4000)
		m.mu.Lock()
		if m.cmd == cmd {
			m.cmd = nil
			if m.srvState == "stopping" {
				m.srvState = "stopped"
			} else {
				msg := fmt.Sprintf("процесс завершился: %v", werr)
				if tail != "" {
					msg += "\n" + tail
				}
				msg += "\n(полный лог: " + filepath.Join(m.dir, "server.log") + ")"
				m.srvState, m.srvErr = "crashed", msg
			}
			m.srvURL = ""
			m.mu.Unlock()
			m.onURL("")
			return
		}
		m.mu.Unlock()
	}()
	go func() {
		deadline := time.Now().Add(10 * time.Minute) // загрузка 7B с диска на слабом ПК может быть долгой
		for time.Now().Before(deadline) {
			time.Sleep(500 * time.Millisecond)
			m.mu.Lock()
			alive := m.cmd == cmd
			m.mu.Unlock()
			if !alive {
				return
			}
			resp, err := healthClient.Get(url + "/health")
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode == 200 {
					m.mu.Lock()
					if m.cmd == cmd {
						m.srvState = "ready"
					}
					m.mu.Unlock()
					m.onURL(url)
					return
				}
			}
		}
		tail := m.logTail(2000)
		m.mu.Lock()
		if m.cmd == cmd && m.srvState == "starting" {
			msg := "модель не стала готова за 10 минут"
			if tail != "" {
				msg += "\n" + tail
			}
			msg += "\n(полный лог: " + filepath.Join(m.dir, "server.log") + ")"
			m.srvErr = msg
		}
		m.mu.Unlock()
	}()
	return nil
}

func (m *Manager) Stop() {
	m.mu.Lock()
	cmd := m.cmd
	if cmd != nil {
		m.srvState = "stopping"
	}
	m.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		cmd.Process.Kill()
		for i := 0; i < 50; i++ {
			time.Sleep(100 * time.Millisecond)
			m.mu.Lock()
			done := m.cmd == nil
			m.mu.Unlock()
			if done {
				break
			}
		}
	}
	m.onURL("")
}

// AutoStart запускает последнюю модель, если включён автозапуск и всё установлено.
func (m *Manager) AutoStart() {
	m.mu.Lock()
	auto, file := m.cfg.AutoStart, m.cfg.Model
	m.mu.Unlock()
	if auto && file != "" {
		if err := m.Start(file); err != nil {
			m.logf("llm autostart: %v", err)
		}
	}
}

// LocalFiles — для тестов и диагностики: имена .gguf в каталоге моделей.
func (m *Manager) LocalFiles() []string {
	var out []string
	ents, _ := os.ReadDir(m.modelsDir())
	for _, e := range ents {
		if strings.HasSuffix(strings.ToLower(e.Name()), ".gguf") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}
