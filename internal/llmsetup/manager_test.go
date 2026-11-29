package llmsetup

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Тестовый бинарь сам играет роль llama-server (его запускает Manager.Start).
func TestMain(m *testing.M) {
	if os.Getenv("FAKE_LLAMA") == "1" {
		port := ""
		for i, a := range os.Args {
			if a == "--port" && i+1 < len(os.Args) {
				port = os.Args[i+1]
			}
		}
		start := time.Now()
		mux := http.NewServeMux()
		mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
			if time.Since(start) < 700*time.Millisecond { // «модель ещё грузится»
				w.WriteHeader(503)
				return
			}
			w.Write([]byte(`{"status":"ok"}`))
		})
		http.ListenAndServe("127.0.0.1:"+port, mux)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func newMgr(t *testing.T) *Manager {
	t.Helper()
	m, err := New(t.TempDir(), t.Logf, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func hfMock(content []byte, advertisedSHA string, sawRange *atomic.Bool) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/bartowski/Test-GGUF/resolve/main/test.gguf", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			w.Header().Set("X-Linked-ETag", `"`+advertisedSHA+`"`)
			w.Header().Set("X-Linked-Size", strconv.Itoa(len(content)))
		}
		http.Redirect(w, r, "/cdn/test.gguf", http.StatusFound)
	})
	mux.HandleFunc("/cdn/test.gguf", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" && sawRange != nil {
			sawRange.Store(true)
		}
		http.ServeContent(w, r, "test.gguf", time.Time{}, bytes.NewReader(content))
	})
	return httptest.NewServer(mux)
}

var testModel = Model{ID: "t", Repo: "bartowski/Test-GGUF", File: "test.gguf"}

func TestModelDownload(t *testing.T) {
	content := append([]byte("GGUF"), bytes.Repeat([]byte("0123456789abcdef"), 20000)...)
	var saw atomic.Bool
	srv := hfMock(content, sum(content), &saw)
	defer srv.Close()

	m := newMgr(t)
	m.HFBase = srv.URL
	// докачка: часть файла уже скачана
	part := filepath.Join(m.modelsDir(), "test.gguf.part")
	os.WriteFile(part, content[:70000], 0o644)
	job := &Job{State: "running"}
	if err := m.downloadModel(context.Background(), testModel, job); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(m.modelsDir(), "test.gguf"))
	if !bytes.Equal(got, content) || !saw.Load() {
		t.Fatalf("докачка не сработала: равно=%v range=%v", bytes.Equal(got, content), saw.Load())
	}
	if !strings.Contains(job.Note, "SHA-256 совпал") {
		t.Fatalf("note=%q", job.Note)
	}
	if _, err := os.Stat(part); err == nil {
		t.Fatal(".part должен исчезнуть")
	}

	// подмена: сервер заявляет другой хэш → файл отвергнут и удалён
	bad := hfMock(content, sum([]byte("other")), nil)
	defer bad.Close()
	m2 := newMgr(t)
	m2.HFBase = bad.URL
	err := m2.downloadModel(context.Background(), testModel, &Job{State: "running"})
	if err == nil || !strings.Contains(err.Error(), "контрольная сумма") {
		t.Fatalf("ожидалась ошибка хэша: %v", err)
	}
	if _, e := os.Stat(filepath.Join(m2.modelsDir(), "test.gguf")); e == nil {
		t.Fatal("битый файл не должен остаться")
	}
	if _, e := os.Stat(filepath.Join(m2.modelsDir(), "test.gguf.part")); e == nil {
		t.Fatal(".part с неверным хэшем должен быть удалён")
	}

	// страница ошибки вместо модели (нет магического числа GGUF)
	html := []byte("<html>rate limited</html>")
	page := hfMock(html, sum(html), nil)
	defer page.Close()
	m3 := newMgr(t)
	m3.HFBase = page.URL
	if err := m3.downloadModel(context.Background(), testModel, &Job{State: "running"}); err == nil || !strings.Contains(err.Error(), "не похож") {
		t.Fatalf("ожидалась ошибка формата: %v", err)
	}
}

func tgz(files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for n, c := range files {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(c)), Typeflag: tar.TypeReg})
		tw.Write([]byte(c))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func zipb(files map[string]string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, c := range files {
		w, _ := zw.Create(n)
		w.Write([]byte(c))
	}
	zw.Close()
	return buf.Bytes()
}

func TestRuntimeInstall(t *testing.T) {
	linux := tgz(map[string]string{"build/bin/llama-server": "#!fake", "build/bin/libggml.so": "x"})
	win := zipb(map[string]string{"llama-server.exe": "MZ", "ggml.dll": "x"})
	var rateLimited atomic.Bool
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/repos/ggml-org/llama.cpp/releases", func(w http.ResponseWriter, r *http.Request) {
		if rateLimited.Load() {
			http.Error(w, `{"message":"API rate limit exceeded"}`, 403)
			return
		}
		type a struct {
			Name   string `json:"name"`
			URL    string `json:"browser_download_url"`
			Size   int64  `json:"size"`
			Digest string `json:"digest"`
		}
		// v1.1.0 — реальный «latest» без бинарников: его нужно пропустить.
		json.NewEncoder(w).Encode([]map[string]any{
			{"tag_name": "v1.1.0", "assets": []a{
				{"nightly-tag.txt", srv.URL + "/dl/nightly", 3, ""},
			}},
			{"tag_name": "b777", "assets": []a{
				{"llama-b777-bin-ubuntu-x64.tar.gz", srv.URL + "/dl/linux", int64(len(linux)), "sha256:" + sum(linux)},
				{"llama-b777-bin-win-cpu-x64.zip", srv.URL + "/dl/win", int64(len(win)), "sha256:" + sum(win)},
				{"llama-b777-bin-win-vulkan-x64.zip", srv.URL + "/dl/winvk", int64(len(win)), "sha256:" + strings.Repeat("ab", 32)}, // неверный хэш
			}},
		})
	})
	mux.HandleFunc("/dl/linux", func(w http.ResponseWriter, r *http.Request) { w.Write(linux) })
	mux.HandleFunc("/dl/win", func(w http.ResponseWriter, r *http.Request) { w.Write(win) })
	mux.HandleFunc("/dl/winvk", func(w http.ResponseWriter, r *http.Request) { w.Write(win) })
	mux.HandleFunc("/ggml-org/llama.cpp/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ggml-org/llama.cpp/releases/tag/b778", http.StatusFound)
	})
	mux.HandleFunc("/ggml-org/llama.cpp/releases/download/b778/llama-b778-bin-ubuntu-x64.tar.gz", func(w http.ResponseWriter, r *http.Request) { w.Write(linux) })
	srv = httptest.NewServer(mux)
	defer srv.Close()

	run := func(goos, arch, variant string) (*Manager, *Job, error) {
		m := newMgr(t)
		m.GHAPI, m.GHBase, m.goos, m.goarch = srv.URL, srv.URL, goos, arch
		j := &Job{State: "running"}
		return m, j, m.installRuntime(context.Background(), variant, j)
	}

	m, _, err := run("linux", "amd64", "cpu")
	if err != nil {
		t.Fatal(err)
	}
	rt, ok := m.runtimeInfo()
	if !ok || rt.Tag != "b777" || !strings.HasSuffix(filepath.ToSlash(rt.Exe), "build/bin/llama-server") {
		t.Fatalf("runtime: %+v ok=%v", rt, ok)
	}
	// Windows не хранит бит исполнения в правах файла.
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(rt.Exe); fi.Mode()&0o100 == 0 {
			t.Fatal("llama-server должен быть исполняемым")
		}
	}

	if m, _, err = run("windows", "amd64", "cpu"); err != nil {
		t.Fatal(err)
	}
	if rt, _ := m.runtimeInfo(); !strings.HasSuffix(rt.Exe, "llama-server.exe") {
		t.Fatalf("win exe: %+v", rt)
	}

	// неверный digest от GitHub → отказ
	if _, _, err = run("windows", "amd64", "vulkan"); err == nil || !strings.Contains(err.Error(), "контрольная сумма") {
		t.Fatalf("неверный digest должен отвергаться: %v", err)
	}

	// лимит анонимного API GitHub → запасной путь через редирект /releases/latest
	rateLimited.Store(true)
	m, j, err := run("linux", "amd64", "cpu")
	if err != nil {
		t.Fatal(err)
	}
	if rt, _ := m.runtimeInfo(); rt.Tag != "b778" || !strings.Contains(j.Note, "не получена") {
		t.Fatalf("fallback: %+v note=%q", rt, j.Note)
	}

	// неподдерживаемая платформа
	if _, _, err = run("darwin", "arm64", "cpu"); err == nil {
		t.Fatal("для неподдерживаемой платформы нужна понятная ошибка")
	}
}

func TestExtractRejectsPathTraversal(t *testing.T) {
	base := t.TempDir()
	zp := filepath.Join(base, "evil.zip")
	os.WriteFile(zp, zipb(map[string]string{"../evil.txt": "x"}), 0o644)
	if err := extract(zp, "zip", filepath.Join(base, "out")); err == nil {
		t.Fatal("zip-slip должен отвергаться")
	}
	tp := filepath.Join(base, "evil.tgz")
	os.WriteFile(tp, tgz(map[string]string{"../../evil.txt": "x"}), 0o644)
	if err := extract(tp, "tgz", filepath.Join(base, "out2")); err == nil {
		t.Fatal("tar-slip должен отвергаться")
	}
	if _, err := os.Stat(filepath.Join(base, "evil.txt")); err == nil {
		t.Fatal("файл не должен появиться вне каталога")
	}
}

func TestServerLifecycle(t *testing.T) {
	os.Setenv("FAKE_LLAMA", "1")
	defer os.Unsetenv("FAKE_LLAMA")
	var mu sync.Mutex
	var urls []string
	m, _ := New(t.TempDir(), t.Logf, func(u string) { mu.Lock(); urls = append(urls, u); mu.Unlock() })
	m.cfg.Port = freePort()
	os.MkdirAll(filepath.Join(m.dir, "runtime"), 0o755)
	b, _ := json.Marshal(RuntimeInfo{Tag: "t", Variant: "cpu", Dir: m.dir, Exe: os.Args[0]})
	os.WriteFile(filepath.Join(m.dir, "runtime", "current.json"), b, 0o644)
	os.WriteFile(filepath.Join(m.modelsDir(), "m.gguf"), []byte("GGUF"), 0o644)

	if err := m.Start("m.gguf"); err != nil {
		t.Fatal(err)
	}
	if m.Status().Server.State != "starting" {
		t.Fatalf("сразу после старта ожидается starting: %+v", m.Status().Server)
	}
	if err := m.Start("m.gguf"); err == nil {
		t.Fatal("повторный запуск должен отвергаться")
	}
	waitFor := func(state string) {
		t.Helper()
		for i := 0; i < 100; i++ {
			if m.Status().Server.State == state {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("не дождались %s: %+v", state, m.Status().Server)
	}
	waitFor("ready")
	mu.Lock()
	if len(urls) == 0 || urls[len(urls)-1] != m.Status().Server.URL {
		t.Fatalf("адрес не передан приложению: %v", urls)
	}
	mu.Unlock()

	m.Stop()
	if st := m.Status().Server.State; st != "stopped" {
		t.Fatalf("после Stop: %s", st)
	}
	mu.Lock()
	if urls[len(urls)-1] != "" {
		t.Fatalf("после остановки адрес должен сбрасываться: %v", urls)
	}
	mu.Unlock()

	// падение процесса без Stop → crashed, адрес сброшен
	if err := m.Start("m.gguf"); err != nil {
		t.Fatal(err)
	}
	waitFor("ready")
	m.mu.Lock()
	m.cmd.Process.Kill()
	m.mu.Unlock()
	waitFor("crashed")
}
