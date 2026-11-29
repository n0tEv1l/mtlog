// Package assist — ИИ-ассистент поверх уже разобранных фактов.
//
// Модель НЕ читает сырой лог и НЕ ищет данные сама: приложение детерминированно
// понимает вопрос (админ, устройство, период), делает выборку, формирует компактный
// набор фактов с номерами [E1], [A1] и просит модель отвечать только по ним.
// Ответ проверяется: ссылки на несуществующие номера помечаются как [?].
package assist

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"mtlog/internal/detect"
	"mtlog/internal/events"
)

const SystemPrompt = `Ты помощник по аудиту действий администраторов MikroTik. Отвечай по-русски, кратко и по делу.
Правила:
1. Используй ТОЛЬКО факты из блока «ДАННЫЕ». Ничего не выдумывай и не додумывай.
2. Каждое утверждение о действии подкрепляй ссылкой на событие в квадратных скобках, например [E3] или [E3,E7]. Ссылайся только на существующие номера.
3. Различай факты и гипотезы. Гипотезы помечай словом «возможно» и объясняй, на чём они основаны.
4. Журнал показывает, что действие выполнено под учётной записью X с адреса Y, но не доказывает, что за ней сидел конкретный человек. Если есть признаки общего пользования учётки (разные адреса одновременно, вход не найден), скажи об этом.
5. Не утверждай причинно-следственную связь между изменением и сбоем: говори только о временной близости и о совпадении объекта.
6. Если данных недостаточно, так и скажи.
7. Пиши простым деловым языком: без длинных тире, эмодзи, вступлений и оценочных фраз.`

// ---------- понимание вопроса ----------

type Plan struct {
	User        string    `json:"user"`
	Devices     []string  `json:"devices"` // id
	DeviceNames []string  `json:"device_names"`
	From        time.Time `json:"from"`
	To          time.Time `json:"to"`
	Text        string    `json:"text"`
	Period      string    `json:"period"`
}

var reSpan = regexp.MustCompile(`(\d+)\s*(часов|часа|час|дней|дня|день|дн|суток|сутки|сут|недель|недели|неделю|нед|месяцев|месяца|месяц|мес|лет|года|год)`)
var reQuoted = regexp.MustCompile("[«\"`]([^»\"`]{2,})[»\"`]")

func MakePlan(q string, now time.Time, users []string, devs map[string]string) Plan {
	p := Plan{To: now}
	lq := strings.ToLower(q)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	day := 24 * time.Hour
	switch m := reSpan.FindStringSubmatch(lq); {
	case strings.Contains(lq, "вчера"):
		p.From, p.To, p.Period = today.AddDate(0, 0, -1), today, "вчера"
	case strings.Contains(lq, "сегодня"):
		p.From, p.Period = today, "сегодня"
	case m != nil:
		n, _ := strconv.Atoi(m[1])
		u := m[2]
		var d time.Duration
		switch {
		case strings.HasPrefix(u, "час"):
			d = time.Duration(n) * time.Hour
		case strings.HasPrefix(u, "д"), strings.HasPrefix(u, "сут"):
			d = time.Duration(n) * day
		case strings.HasPrefix(u, "нед"):
			d = time.Duration(n) * 7 * day
		case strings.HasPrefix(u, "мес"):
			d = time.Duration(n) * 30 * day
		default:
			d = time.Duration(n) * 365 * day
		}
		p.From, p.Period = now.Add(-d), m[0]
	case strings.Contains(lq, "сутки") || strings.Contains(lq, "24 час"):
		p.From, p.Period = now.Add(-day), "24 часа"
	case strings.Contains(lq, "недел"):
		p.From, p.Period = now.Add(-7*day), "7 дней"
	case strings.Contains(lq, "месяц"):
		p.From, p.Period = now.Add(-30*day), "30 дней"
	case strings.Contains(lq, "год"):
		p.From, p.Period = now.Add(-365*day), "365 дней"
	default:
		p.From, p.Period = now.Add(-7*day), "7 дней (по умолчанию)"
	}
	sort.Slice(users, func(i, j int) bool { return len(users[i]) > len(users[j]) })
	for _, u := range users {
		if u == "" {
			continue
		}
		if regexp.MustCompile(`(?i)(^|[^\p{L}\p{N}_])` + regexp.QuoteMeta(u) + `([^\p{L}\p{N}_]|$)`).MatchString(q) {
			p.User = u
			break
		}
	}
	for id, name := range devs {
		if len(name) >= 2 && strings.Contains(lq, strings.ToLower(name)) {
			p.Devices = append(p.Devices, id)
			p.DeviceNames = append(p.DeviceNames, name)
		}
	}
	if m := reQuoted.FindStringSubmatch(q); m != nil {
		p.Text = m[1]
	}
	return p
}

// ---------- факты и промпт ----------

type Facts struct {
	Plan     Plan
	Admins   []events.Admin
	Events   []events.Event // по возрастанию времени, уже отфильтрованы по плану
	Alerts   []detect.Alert
	DevName  func(id string) string
	Attr     *events.Attributor
	Location *time.Location
}

type Evidence struct {
	Ref  string    `json:"ref"`
	ID   string    `json:"id,omitempty"`
	TS   time.Time `json:"ts"`
	Text string    `json:"text"`
	Raw  string    `json:"raw,omitempty"`
}

const maxChanges, maxLogins, maxAlerts = 40, 12, 8

// MaxAnswerTokens: сколько токенов окна модели резервируется под ответ.
const MaxAnswerTokens = 700

// limits: сколько фактов попадает в промпт. Уменьшается, пока промпт не влезет в окно модели.
type limits struct{ changes, logins, alerts, admins, cmd int }

var fullLimits = limits{maxChanges, maxLogins, maxAlerts, 6, 200}

func atLeast(n, min int) int {
	if n < min {
		return min
	}
	return n
}

func (l limits) shrink() limits {
	l.changes = atLeast(l.changes*3/4, 2)
	l.logins = atLeast(l.logins*3/4, 2)
	l.alerts = atLeast(l.alerts*3/4, 2)
	l.admins = atLeast(l.admins*3/4, 3)
	switch {
	case l.changes <= 6:
		l.cmd = 80
	case l.changes <= 15:
		l.cmd = 120
	}
	return l
}

// PromptInfo: сколько событий вошло в промпт из найденных и сокращался ли набор из-за размера окна модели.
type PromptInfo struct {
	Shown, Total int
	Shrunk       bool
}

// BuildPromptFit собирает промпт и сокращает набор фактов, пока он не уложится в maxRunes символов
// (0 = без ограничения). Сначала уходят менее важные события: остаются изменения высокого риска и свежие.
func BuildPromptFit(f Facts, maxRunes int) (string, map[string]Evidence, PromptInfo) {
	l := fullLimits
	for {
		p, ev, info := buildPrompt(f, l)
		info.Shrunk = l != fullLimits
		if maxRunes <= 0 || utf8.RuneCountInString(p) <= maxRunes || l.changes+l.logins <= 4 {
			return p, ev, info
		}
		l = l.shrink()
	}
}

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// BuildPrompt возвращает текст «ДАННЫЕ» и таблицу ссылок (E#/A# → доказательство).
func BuildPrompt(f Facts) (string, map[string]Evidence) {
	p, ev, _ := buildPrompt(f, fullLimits)
	return p, ev
}

func buildPrompt(f Facts, lim limits) (string, map[string]Evidence, PromptInfo) {
	loc := f.Location
	if loc == nil {
		loc = time.Local
	}
	ev := map[string]Evidence{}

	var changes, others []events.Event
	for _, e := range f.Events {
		if e.Kind == events.KindChange {
			changes = append(changes, e)
		} else if e.Kind != events.KindLogout {
			others = append(others, e)
		}
	}
	total := len(changes) + len(others)
	omitted := 0
	if len(changes) > lim.changes {
		sort.SliceStable(changes, func(i, j int) bool {
			ri, rj := events.RiskRank(changes[i].Risk), events.RiskRank(changes[j].Risk)
			if ri != rj {
				return ri > rj
			}
			return changes[i].TS.After(changes[j].TS)
		})
		omitted += len(changes) - lim.changes
		changes = changes[:lim.changes]
	}
	if len(others) > lim.logins {
		omitted += len(others) - lim.logins
		others = others[len(others)-lim.logins:]
	}
	chosen := append(changes, others...)
	sort.SliceStable(chosen, func(i, j int) bool { return chosen[i].TS.Before(chosen[j].TS) })

	ref := map[string]string{} // event id → E#
	var lines []string
	for i, e := range chosen {
		r := "E" + strconv.Itoa(i+1)
		ref[e.ID] = r
		who := e.User
		if e.IP != "" {
			who += "@" + e.IP
		}
		how := strings.Trim(e.Method+"/"+e.Via, "/")
		var what string
		switch e.Kind {
		case events.KindChange:
			what = fmt.Sprintf("изменение: %s %s | %s | риск: %s", e.Verb, e.Object, cut(e.Cmd, lim.cmd), e.Risk)
		case events.KindLogin:
			what = "вход"
		case events.KindFailure:
			what = "НЕУДАЧНЫЙ вход"
		}
		attr := ""
		if f.Attr != nil && e.Kind == events.KindChange {
			a := f.Attr.For(e)
			if a.Level == "no_login" {
				attr = " | вход не найден"
			}
			if len(a.Concurrent) > 0 {
				attr += " | одновременно с " + strings.Join(a.Concurrent, ",")
			}
		}
		dn := e.Device
		if f.DevName != nil {
			dn = f.DevName(e.Device)
		}
		lines = append(lines, fmt.Sprintf("[%s] %s | %s | %s (%s) | %s%s", r, e.TS.In(loc).Format("02.01.2006 15:04:05"), dn, who, how, what, attr))
		ev[r] = Evidence{Ref: r, ID: e.ID, TS: e.TS, Text: fmt.Sprintf("%s, %s, %s", dn, who, what), Raw: e.Raw}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "ДАННЫЕ\nПериод: с %s по %s (%s)\n", f.Plan.From.In(loc).Format("02.01.2006 15:04"), f.Plan.To.In(loc).Format("02.01.2006 15:04"), f.Plan.Period)
	if f.Plan.User != "" {
		fmt.Fprintf(&sb, "Учётная запись: %s\n", f.Plan.User)
	}
	if len(f.Plan.DeviceNames) > 0 {
		fmt.Fprintf(&sb, "Устройства: %s\n", strings.Join(f.Plan.DeviceNames, ", "))
	}
	sb.WriteString("\nСводка по учётным записям:\n")
	for i, a := range f.Admins {
		if i >= lim.admins {
			break
		}
		fmt.Fprintf(&sb, "- %s: сессий %d, входов %d, неудачных входов %d, изменений %d (высокий риск %d), IP: %s\n",
			a.User, a.Sessions, a.Logins, a.Failures, a.Changes, a.HighRisk, strings.Join(a.IPs, ", "))
	}
	if len(f.Alerts) > 0 {
		sb.WriteString("\nОповещения (отклонения от нормы):\n")
		for i, a := range f.Alerts {
			if i >= lim.alerts {
				break
			}
			r := "A" + strconv.Itoa(i+1)
			var refs []string
			for _, id := range a.EventIDs {
				if x, ok := ref[id]; ok {
					refs = append(refs, x)
				}
			}
			extra := ""
			if len(refs) > 0 {
				extra = " (события: " + strings.Join(refs, ",") + ")"
			}
			fmt.Fprintf(&sb, "[%s] (%s) %s: %s%s\n", r, a.Severity, a.Title, cut(a.Detail, 220), extra)
			ev[r] = Evidence{Ref: r, TS: a.TS, Text: a.Title + ": " + a.Detail}
		}
	}
	sb.WriteString("\nСобытия (по времени):\n")
	if len(lines) == 0 {
		sb.WriteString("(нет событий за период)\n")
	}
	sb.WriteString(strings.Join(lines, "\n"))
	if omitted > 0 {
		fmt.Fprintf(&sb, "\n(ещё %d менее важных событий не показаны)", omitted)
	}
	return sb.String(), ev, PromptInfo{Shown: len(chosen), Total: total}
}

// ---------- клиент llama-server / любого OpenAI-совместимого сервера ----------

type Client struct {
	mu    sync.RWMutex
	url   string
	ctx   int // размер окна модели в токенах, если известен (узнаётся из отказа сервера)
	Model string
	HTTP  *http.Client
}

var ErrNotConfigured = errors.New("модель не подключена")

func NewClient(url, model string, timeout time.Duration) *Client {
	return &Client{url: url, Model: model, HTTP: &http.Client{Timeout: timeout}}
}

// SetURL переключает адрес сервера модели на лету (пустая строка = модель отключена).
func (c *Client) SetURL(u string) { c.mu.Lock(); c.url = u; c.ctx = 0; c.mu.Unlock() }

// Ctx возвращает известный размер окна модели в токенах (0 = неизвестен).
func (c *Client) Ctx() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ctx
}

func (c *Client) setCtx(n int) { c.mu.Lock(); c.ctx = n; c.mu.Unlock() }

// ContextError: сервер модели отклонил запрос, потому что он не помещается в окно контекста.
type ContextError struct{ Prompt, Ctx int }

func (e *ContextError) Error() string {
	return fmt.Sprintf("запрос (%d токенов) не помещается в окно модели (%d токенов)", e.Prompt, e.Ctx)
}
func (c *Client) URL() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.url
}
func (c *Client) Configured() bool { return c.URL() != "" }

func (c *Client) Chat(ctx context.Context, system, user string) (string, error) {
	base := c.URL()
	if base == "" {
		return "", ErrNotConfigured
	}
	req := map[string]any{
		"temperature": 0.1, "max_tokens": MaxAnswerTokens,
		"messages": []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": user}},
	}
	if c.Model != "" {
		req["model"] = c.Model
	}
	b, _ := json.Marshal(req)
	hr, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(base, "/")+"/v1/chat/completions", bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(hr)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode == 400 {
		var e struct {
			Error struct {
				Type   string `json:"type"`
				Prompt int    `json:"n_prompt_tokens"`
				NCtx   int    `json:"n_ctx"`
			} `json:"error"`
		}
		if json.Unmarshal(body, &e) == nil && e.Error.Type == "exceed_context_size_error" && e.Error.NCtx > 0 {
			c.setCtx(e.Error.NCtx)
			return "", &ContextError{Prompt: e.Error.Prompt, Ctx: e.Error.NCtx}
		}
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("LLM HTTP %d: %s", resp.StatusCode, cut(string(body), 200))
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &out); err != nil || len(out.Choices) == 0 {
		return "", fmt.Errorf("неожиданный ответ LLM")
	}
	return strings.TrimSpace(out.Choices[0].Message.Content), nil
}

// ---------- проверка ссылок в ответе ----------

var reRef = regexp.MustCompile(`\[\s*([EA]\d+(?:\s*[,;]\s*[EA]\d+)*)\s*\]`)
var reOne = regexp.MustCompile(`[EA]\d+`)

// Sanitize оставляет в ссылках только существующие номера, остальные заменяет на «?».
// Возвращает чистый текст, список реально процитированных и список выдуманных ссылок.
func Sanitize(answer string, known map[string]Evidence) (clean string, cited, unknown []string) {
	seenC, seenU := map[string]bool{}, map[string]bool{}
	clean = reRef.ReplaceAllStringFunc(answer, func(m string) string {
		var keep []string
		bad := false
		for _, r := range reOne.FindAllString(m, -1) {
			if _, ok := known[r]; ok {
				keep = append(keep, r)
				if !seenC[r] {
					seenC[r] = true
					cited = append(cited, r)
				}
			} else {
				bad = true
				if !seenU[r] {
					seenU[r] = true
					unknown = append(unknown, r)
				}
			}
		}
		if bad {
			keep = append(keep, "?")
		}
		return "[" + strings.Join(keep, ",") + "]"
	})
	return
}
