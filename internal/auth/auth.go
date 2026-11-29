// Package auth — простой мастер-пароль для веб-интерфейса.
//
// Пароль хранится в data/auth.json как PBKDF2-HMAC-SHA256 (соль + хэш),
// сессии — в памяти процесса. Это не полноценные учётные записи с ролями,
// а общий пароль для доступа из локальной сети: так проще и достаточно
// для закрытого сегмента.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	CookieName = "mtlog_session"
	// MinPasswordLen — минимальная длина мастер-пароля.
	MinPasswordLen = 8
	iterations     = 120000
	sessionTTL     = 7 * 24 * time.Hour
	maxFailures    = 5
	failWindow     = 10 * time.Minute
	blockFor       = 5 * time.Minute
)

type fileData struct {
	Salt       string `json:"salt"`
	Hash       string `json:"hash"`
	Iterations int    `json:"iterations"`
}

type failState struct {
	count int
	first time.Time
	until time.Time
}

type Manager struct {
	path string

	mu       sync.Mutex
	salt     []byte
	hash     []byte
	iter     int
	sessions map[string]time.Time
	fails    map[string]*failState
}

func New(path string) (*Manager, error) {
	m := &Manager{path: path, iter: iterations, sessions: map[string]time.Time{}, fails: map[string]*failState{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	var f fileData
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	salt, err := hex.DecodeString(f.Salt)
	if err != nil || len(salt) == 0 {
		return nil, errors.New("auth.json: некорректная соль")
	}
	hash, err := hex.DecodeString(f.Hash)
	if err != nil || len(hash) == 0 {
		return nil, errors.New("auth.json: некорректный хэш")
	}
	if f.Iterations < 1000 {
		f.Iterations = iterations
	}
	m.salt, m.hash, m.iter = salt, hash, f.Iterations
	return m, nil
}

func (m *Manager) Enabled() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.hash) > 0
}

// SetPassword задаёт (или меняет) мастер-пароль и сбрасывает все сессии.
func (m *Manager) SetPassword(password string) error {
	if len([]rune(password)) < MinPasswordLen {
		return errors.New("пароль должен быть не короче 8 символов")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	hash := pbkdf2SHA256([]byte(password), salt, iterations, 32)
	f := fileData{Salt: hex.EncodeToString(salt), Hash: hex.EncodeToString(hash), Iterations: iterations}
	b, _ := json.MarshalIndent(f, "", "  ")
	if err := os.MkdirAll(filepath.Dir(m.path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(m.path, b, 0o600); err != nil {
		return err
	}
	m.mu.Lock()
	m.salt, m.hash, m.iter = salt, hash, iterations
	m.sessions = map[string]time.Time{}
	m.mu.Unlock()
	return nil
}

func (m *Manager) Check(password string) bool {
	m.mu.Lock()
	salt, hash, iter := append([]byte(nil), m.salt...), append([]byte(nil), m.hash...), m.iter
	m.mu.Unlock()
	if len(hash) == 0 {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iter, len(hash))
	return subtle.ConstantTimeCompare(got, hash) == 1
}

// NewSession создаёт токен и возвращает срок его действия.
func (m *Manager) NewSession() (string, time.Time, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", time.Time{}, err
	}
	token := hex.EncodeToString(b)
	exp := time.Now().Add(sessionTTL)
	m.mu.Lock()
	m.sessions[token] = exp
	// Попутно убираем просроченные сессии.
	now := time.Now()
	for t, e := range m.sessions {
		if now.After(e) {
			delete(m.sessions, t)
		}
	}
	m.mu.Unlock()
	return token, exp, nil
}

func (m *Manager) SetCookie(w http.ResponseWriter, token string, exp time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: token, Path: "/", Expires: exp,
		MaxAge: int(time.Until(exp).Seconds()), HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (m *Manager) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (m *Manager) Authenticated(r *http.Request) bool {
	if m == nil {
		return true
	}
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.sessions[c.Value]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(m.sessions, c.Value)
		return false
	}
	return true
}

func (m *Manager) Logout(r *http.Request) {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return
	}
	m.mu.Lock()
	delete(m.sessions, c.Value)
	m.mu.Unlock()
}

// Allowed — не заблокирован ли адрес после серии неудачных попыток.
func (m *Manager) Allowed(ip string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.fails[ip]
	if f == nil {
		return true
	}
	if time.Now().Before(f.until) {
		return false
	}
	return true
}

func (m *Manager) Fail(ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	f := m.fails[ip]
	if f == nil || now.Sub(f.first) > failWindow {
		f = &failState{first: now}
		m.fails[ip] = f
	}
	f.count++
	if f.count >= maxFailures {
		f.until = now.Add(blockFor)
		f.count = 0
		f.first = now
	}
}

func (m *Manager) Success(ip string) {
	m.mu.Lock()
	delete(m.fails, ip)
	m.mu.Unlock()
}

// ClientIP возвращает адрес клиента без порта.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func IsLoopback(r *http.Request) bool {
	ip := net.ParseIP(ClientIP(r))
	return ip != nil && ip.IsLoopback()
}

// pbkdf2SHA256 — PBKDF2-HMAC-SHA256 (RFC 8018), без внешних зависимостей.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hLen := prf.Size()
	blocks := (keyLen + hLen - 1) / hLen
	dk := make([]byte, 0, blocks*hLen)
	var buf [4]byte
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		prf.Write(buf[:])
		u := prf.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}
