package api

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
)

// Управление моделью запускает скачивание и исполняемый файл на сервере, поэтому:
//  1. доступно только с самого сервера (localhost);
//  2. принимает только application/json — так чужая веб-страница в браузере не сможет
//     отправить запрос (требуется CORS-preflight, которого сервер не разрешает).
func (s *Server) localOnly(w http.ResponseWriter, r *http.Request, needJSON bool) bool {
	// Без мастер-пароля управление моделью разрешено только с localhost.
	// Если пароль задан, запрос уже прошёл проверку сессии в withAuth —
	// значит, это доверенный пользователь, и можно работать из локальной сети.
	if s.Auth == nil || !s.Auth.Enabled() {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			http.Error(w, "управление моделью доступно только с самого сервера (localhost)", http.StatusForbidden)
			return false
		}
	}
	if needJSON && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "нужен Content-Type: application/json", http.StatusUnsupportedMediaType)
		return false
	}
	return true
}

func (s *Server) llmStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.LLMM.Status())
}

func fail(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusBadRequest)
}

func (s *Server) llmInstall(w http.ResponseWriter, r *http.Request) {
	if !s.localOnly(w, r, true) {
		return
	}
	var b struct {
		Model, Variant string
		Start          bool
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&b) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if err := s.LLMM.Install(b.Model, b.Variant, b.Start); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) llmCancel(w http.ResponseWriter, r *http.Request) {
	if !s.localOnly(w, r, true) {
		return
	}
	s.LLMM.Cancel()
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) llmStart(w http.ResponseWriter, r *http.Request) {
	if !s.localOnly(w, r, true) {
		return
	}
	var b struct{ File string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&b) != nil || b.File == "" {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if err := s.LLMM.Start(b.File); err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) llmStop(w http.ResponseWriter, r *http.Request) {
	if !s.localOnly(w, r, true) {
		return
	}
	s.LLMM.Stop()
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) llmConfig(w http.ResponseWriter, r *http.Request) {
	if !s.localOnly(w, r, true) {
		return
	}
	var b struct {
		Threads, Ctx int
		Autostart    bool
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&b) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	s.LLMM.SetConfig(b.Threads, b.Ctx, b.Autostart)
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) llmDelete(w http.ResponseWriter, r *http.Request) {
	if !s.localOnly(w, r, false) {
		return
	}
	// DELETE без тела: защита от кросс-сайтовых запросов — заголовок, который браузер без preflight не отправит
	if r.Header.Get("X-Requested-With") != "mtlog" {
		http.Error(w, "нужен заголовок X-Requested-With: mtlog", http.StatusForbidden)
		return
	}
	if err := s.LLMM.DeleteModel(r.PathValue("file")); err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
