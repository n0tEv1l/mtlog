package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"mtlog/internal/auth"
)

// withAuth закрывает интерфейс мастер-паролем, если он задан.
// Пока пароль не задан, пускаем только с localhost: так сервер нельзя
// случайно открыть всей локальной сети без защиты.
func (s *Server) withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Auth == nil {
			next.ServeHTTP(w, r)
			return
		}
		p := r.URL.Path
		switch p {
		case "/api/auth", "/api/auth/login", "/api/auth/setup", "/api/auth/logout":
			next.ServeHTTP(w, r)
			return
		case "/login":
			s.serveLogin(w)
			return
		}
		if !s.Auth.Enabled() {
			if auth.IsLoopback(r) {
				next.ServeHTTP(w, r)
				return
			}
			s.serveLogin(w)
			return
		}
		if s.Auth.Authenticated(r) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(p, "/api/") {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		s.serveLogin(w)
	})
}

func (s *Server) serveLogin(w http.ResponseWriter) {
	b, err := webFS.ReadFile("web/login.html")
	if err != nil {
		http.Error(w, "login page not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(b)
}

func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	if s.Auth == nil {
		writeJSON(w, map[string]any{"enabled": false, "authenticated": true, "setup_allowed": false, "local": auth.IsLoopback(r)})
		return
	}
	writeJSON(w, map[string]any{
		"enabled":       s.Auth.Enabled(),
		"authenticated": s.Auth.Authenticated(r),
		"setup_allowed": !s.Auth.Enabled() && auth.IsLoopback(r),
		"local":         auth.IsLoopback(r),
	})
}

func (s *Server) authSetup(w http.ResponseWriter, r *http.Request) {
	if s.Auth == nil {
		http.Error(w, "авторизация не настроена", http.StatusBadRequest)
		return
	}
	if s.Auth.Enabled() {
		http.Error(w, "пароль уже задан", http.StatusConflict)
		return
	}
	if !auth.IsLoopback(r) {
		http.Error(w, "задать пароль можно только на самом сервере (localhost)", http.StatusForbidden)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "нужен Content-Type: application/json", http.StatusUnsupportedMediaType)
		return
	}
	var b struct {
		Password string `json:"password"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&b) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if err := s.Auth.SetPassword(b.Password); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	token, exp, err := s.Auth.NewSession()
	if err != nil {
		http.Error(w, "не удалось создать сессию", http.StatusInternalServerError)
		return
	}
	s.Auth.SetCookie(w, token, exp)
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	if s.Auth == nil || !s.Auth.Enabled() {
		http.Error(w, "пароль не задан", http.StatusBadRequest)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "нужен Content-Type: application/json", http.StatusUnsupportedMediaType)
		return
	}
	ip := auth.ClientIP(r)
	if !s.Auth.Allowed(ip) {
		http.Error(w, "слишком много неудачных попыток, попробуйте позже", http.StatusTooManyRequests)
		return
	}
	var b struct {
		Password string `json:"password"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&b) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if !s.Auth.Check(b.Password) {
		s.Auth.Fail(ip)
		http.Error(w, "неверный пароль", http.StatusUnauthorized)
		return
	}
	s.Auth.Success(ip)
	token, exp, err := s.Auth.NewSession()
	if err != nil {
		http.Error(w, "не удалось создать сессию", http.StatusInternalServerError)
		return
	}
	s.Auth.SetCookie(w, token, exp)
	writeJSON(w, map[string]bool{"ok": true})
}

// authPassword меняет мастер-пароль из уже открытой сессии.
func (s *Server) authPassword(w http.ResponseWriter, r *http.Request) {
	if s.Auth == nil {
		http.Error(w, "авторизация не настроена", http.StatusBadRequest)
		return
	}
	if !s.Auth.Authenticated(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "нужен Content-Type: application/json", http.StatusUnsupportedMediaType)
		return
	}
	var b struct {
		Password string `json:"password"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&b) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if err := s.Auth.SetPassword(b.Password); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// SetPassword сбрасывает все сессии, включая текущую — выдаём новую.
	token, exp, err := s.Auth.NewSession()
	if err != nil {
		http.Error(w, "не удалось создать сессию", http.StatusInternalServerError)
		return
	}
	s.Auth.SetCookie(w, token, exp)
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	if s.Auth != nil {
		s.Auth.Logout(r)
		s.Auth.ClearCookie(w)
	}
	writeJSON(w, map[string]bool{"ok": true})
}
