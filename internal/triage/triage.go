// Package triage — ИИ-разбор обнаруженных угроз (второй уровень оценки).
//
// Детекторы (detect) детерминированно «отловливают» подозрительное; здесь это
// перепроверяет локальная нейросеть (qwen2.5 7B Q4 через llama-server или любой
// OpenAI-совместимый сервер). Итог — ровно два уровня:
//
//	CRIT — модель подтвердила угрозу по фактам (вывод написан понятным языком);
//	WARN — не подтвердилась, данных не хватает или модель недоступна.
//
// Модель никогда не читает сырой лог целиком: приложение собирает компактный
// набор фактов (оповещение + события вокруг него + критические строки журнала),
// просит ответить строго JSON и проверяет ответ (уровень из разрешённых,
// ссылки только на существующие события). Вердикты кэшируются в data/triage.jsonl,
// поэтому одно оповещение модель анализирует один раз даже между перезапусками.
package triage

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"mtlog/internal/assist"
	"mtlog/internal/detect"
	"mtlog/internal/events"
)

const (
	LevelCrit = "CRIT" // угроза подтверждена моделью
	LevelWarn = "WARN" // не подтверждена / неясно / модель не ответила
)

// Verdict — итог разбора одного оповещения нейросетью.
type Verdict struct {
	Key      string    `json:"key"`
	Level    string    `json:"level"`   // CRIT | WARN
	Conf     int       `json:"conf"`    // уверенность модели 0..100
	Summary  string    `json:"summary"` // вывод понятным языком
	Reason   string    `json:"reason,omitempty"`
	Evidence []string  `json:"evidence,omitempty"` // ссылки E#/C# на реально показанные события
	Model    string    `json:"model,omitempty"`
	Err      string    `json:"err,omitempty"` // если модель не ответила — причина (Level при этом WARN)
	TS       time.Time `json:"ts"`
}

// Analysis — оповещение детектора + вердикт модели (nil, пока анализ не выполнен).
type Analysis struct {
	detect.Alert
	Name    string   `json:"name,omitempty"`
	Verdict *Verdict `json:"verdict,omitempty"`
	AlertID string   `json:"alert_id"`
}

// AlertID — стабильный идентификатор оповещения (kind|user|device|время).
func AlertID(a detect.Alert) string {
	return fmt.Sprintf("%s|%s|%s|%d", a.Kind, a.User, a.Device, a.TS.Unix())
}

func cacheKey(id string) string {
	h := sha1.New()
	h.Write([]byte(id))
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// ---------- сборка фактов для модели ----------

const (
	maxEventsInPrompt = 12
	cmdCut            = 160
	minSummaryRunes   = 12
)

// buildFacts формирует блок «ДАННЫЕ»: оповещение, события [E#] вокруг него и
// критические строки журнала [C#]. Возвращает таблицу доказательств для
// проверки ссылок в ответе модели.
func buildFacts(a detect.Alert, win []events.Event, crit []events.CritLine, devName func(string) string, loc *time.Location) (string, map[string]assist.Evidence) {
	if loc == nil {
		loc = time.Local
	}
	want := map[string]bool{}
	for _, id := range a.EventIDs {
		want[id] = true
	}
	var chosen []events.Event
	for _, e := range win {
		if want[e.ID] {
			chosen = append(chosen, e)
		}
	}
	// контекст: что делал тот же пользователь/адрес за 30 минут до и через 10 после
	if len(chosen) < maxEventsInPrompt {
		from, to := a.TS.Add(-30*time.Minute), a.TS.Add(10*time.Minute)
		for _, e := range win {
			if len(chosen) >= maxEventsInPrompt {
				break
			}
			if want[e.ID] || e.TS.Before(from) || e.TS.After(to) {
				continue
			}
			if a.User != "" && e.User != a.User {
				continue
			}
			if a.User == "" && a.IP != "" && e.IP != a.IP {
				continue
			}
			chosen = append(chosen, e)
		}
	}
	rank := func(e events.Event) int {
		r := events.RiskRank(e.Risk)
		if r == 0 && e.Kind == events.KindChange {
			r = 1
		}
		return r
	}
	for i := 1; i < len(chosen); i++ { // время, при равенстве — риск
		for j := i; j > 0; j-- {
			x, y := chosen[j], chosen[j-1]
			if x.TS.Before(y.TS) || (x.TS.Equal(y.TS) && rank(x) > rank(y)) {
				chosen[j], chosen[j-1] = y, x
			} else {
				break
			}
		}
	}
	if len(chosen) > maxEventsInPrompt {
		chosen = chosen[len(chosen)-maxEventsInPrompt:]
	}

	ev := map[string]assist.Evidence{}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Оповещение детектора: %s\nВажность правила: %s\nВремя: %s\n",
		a.Title, a.Severity, a.TS.In(loc).Format("02.01.2006 15:04:05"))
	if a.Detail != "" {
		fmt.Fprintf(&sb, "Подробность правила: %s\n", cut(a.Detail, 300))
	}
	fmt.Fprintf(&sb, "Учётная запись: %s; устройство: %s; адрес: %s\n\nСобытия (по времени):\n",
		orNA(a.User), nameOf(devName, a.Device), orNA(a.IP))

	var lines []string
	for i, e := range chosen {
		r := "E" + strconv.Itoa(i+1)
		what := describe(e)
		lines = append(lines, fmt.Sprintf("[%s] %s | %s | %s | %s", r,
			e.TS.In(loc).Format("02.01.2006 15:04:05"), nameOf(devName, e.Device), actor(e), what))
		ev[r] = assist.Evidence{Ref: r, ID: e.ID, TS: e.TS,
			Text: nameOf(devName, e.Device) + ", " + actor(e) + ", " + what, Raw: e.Raw}
	}
	if len(lines) == 0 {
		lines = append(lines, "(событий администраторов в окне не найдено)")
	}
	nc := 0
	for _, c := range crit {
		if nc >= 4 {
			break
		}
		if a.Device != "" && c.Device != a.Device {
			continue
		}
		if c.TS.Before(a.TS.Add(-30*time.Minute)) || c.TS.After(a.TS.Add(10*time.Minute)) {
			continue
		}
		r := "C" + strconv.Itoa(nc+1)
		lines = append(lines, fmt.Sprintf("[%s] %s | %s | критическая запись журнала (syslog level %d): %s",
			r, c.TS.In(loc).Format("02.01.2006 15:04:05"), nameOf(devName, c.Device), c.Sev, cut(c.Msg, 200)))
		ev[r] = assist.Evidence{Ref: r, TS: c.TS, Text: c.Msg, Raw: c.Raw}
		nc++
	}
	sb.WriteString(strings.Join(lines, "\n"))
	return sb.String(), ev
}

func nameOf(fn func(string) string, id string) string {
	if fn != nil {
		if n := fn(id); n != "" {
			return n
		}
	}
	return orNA(id)
}

func orNA(s string) string {
	if s == "" {
		return "нет данных"
	}
	return s
}

func actor(e events.Event) string {
	s := orNA(e.User)
	if e.IP != "" {
		s += "@" + e.IP
	}
	if m := strings.Trim(e.Method+"/"+e.Via, "/"); m != "" {
		s += " (" + m + ")"
	}
	return s
}

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func describe(e events.Event) string {
	switch e.Kind {
	case events.KindLogin:
		return "вход"
	case events.KindLogout:
		return "выход"
	case events.KindFailure:
		return "НЕУДАЧНЫЙ вход"
	case events.KindChange:
		return fmt.Sprintf("изменение: %s %s | %s | риск: %s", e.Verb, e.Object, cut(e.Cmd, cmdCut), e.Risk)
	}
	return e.Kind
}

// ---------- промпт и разбор ответа ----------

const SystemPrompt = `Ты — аналитик безопасности сети MikroTik. Тебе дают оповещение автоматического детектора и факты из журнала. Реши, реальная ли это угроза или есть безобидное объяснение.
Уровни (выбирай строго один):
CRIT — угроза подтверждается фактами: подбор пароля, завершившийся вход; вход под учётной записью с нового адреса с рискованными изменениями; отключение журналирования; сброс конфигурации; изменения без записи о входе; одна учётка одновременно с разных адресов при чужих действиях; остановка HotSpot или перезагрузка устройства без следов штатных действий администратора.
WARN — угроза не подтвердилась или данных не хватает: штатные действия знакомого администратора с обычного адреса; плановая перезагрузка или выключение/перезапуск HotSpot командой администратора; смена IP у легитимного админа; одиночные неудачные входы; рутинная настройка; в журнале нет событий, подтверждающих оповещение.
Правила:
1. Опирайся ТОЛЬКО на переданные факты, ничего не придумывай.
2. В evidence указывай номера вроде E3 только из списка «События».
3. summary пиши по-русски, 1-2 простых предложения для человека без спецподготовки: что произошло и почему это угроза или не угроза. Пример: "HotSpot был выключен штатной командой администратора с его обычного адреса и через минуту включён обратно. Угроза не подтвердилась."
4. Если факты противоречат оповещению детектора — ставь WARN.`

// BuildUserPrompt — текст запроса (блок фактов + требование JSON-ответа).
func BuildUserPrompt(facts string, title string) string {
	return fmt.Sprintf(`ДАННЫЕ
%s

ЗАДАЧА: определи, подтверждается ли оповещение «%s» фактами выше. Ответь СТРОГО одним JSON-объектом без пояснений:
{"level":"CRIT","confidence":85,"summary":"что произошло простым языком, 1-2 предложения","reason":"короткое обоснование со ссылками вида E2,E5","evidence":["E2","E5"]}`, facts, title)
}

var reJSON = regexp.MustCompile(`\{[\s\S]*\}`)

type rawVerdict struct {
	Level      string   `json:"level"`
	Confidence int      `json:"confidence"`
	Summary    string   `json:"summary"`
	Reason     string   `json:"reason"`
	Evidence   []string `json:"evidence"`
}

func parseAnswer(out string) (*rawVerdict, error) {
	s := strings.TrimSpace(out)
	s = strings.TrimPrefix(s, "```json")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(strings.TrimSpace(s), "```")
	m := reJSON.FindString(s)
	if m == "" {
		return nil, fmt.Errorf("в ответе модели нет JSON")
	}
	var v rawVerdict
	if err := json.Unmarshal([]byte(m), &v); err != nil {
		return nil, fmt.Errorf("не удалось разобрать JSON ответа: %v", err)
	}
	return &v, nil
}

// normalize приводит ответ к вердикту; nil, если ответ непригоден.
func normalize(v *rawVerdict, known map[string]assist.Evidence, model string) *Verdict {
	lvl := strings.ToUpper(strings.TrimSpace(v.Level))
	switch lvl {
	case LevelCrit, "HIGH", "CONFIRMED", "TRUE":
		lvl = LevelCrit
	case LevelWarn, "MEDIUM", "LOW", "FALSE", "NOT_CONFIRMED":
		lvl = LevelWarn
	default:
		return nil
	}
	conf := v.Confidence
	if conf < 0 {
		conf = 0
	}
	if conf > 100 {
		conf = 100
	}
	summary := strings.TrimSpace(strings.ReplaceAll(v.Summary, "\n", " "))
	if utf8.RuneCountInString(summary) < minSummaryRunes {
		return nil
	}
	var refs []string
	seen := map[string]bool{}
	for _, r := range v.Evidence {
		r = strings.ToUpper(strings.TrimSpace(r))
		if _, ok := known[r]; ok && !seen[r] {
			seen[r] = true
			refs = append(refs, r)
		}
	}
	return &Verdict{Level: lvl, Conf: conf, Summary: summary, Reason: cut(strings.TrimSpace(v.Reason), 400),
		Evidence: refs, Model: model, TS: time.Now().UTC()}
}

// ---------- сервис ----------

type Analyzer struct {
	LLM   *assist.Client
	Loc   *time.Location
	Debug func(format string, args ...any)

	mu      sync.Mutex
	path    string
	cached  map[string]*Verdict
	running map[string]bool
}

// New создаёт анализатор; path — файл кэша вердиктов (data/triage.jsonl), может не существовать.
func New(path string, llm *assist.Client) *Analyzer {
	a := &Analyzer{LLM: llm, path: path, cached: map[string]*Verdict{}, running: map[string]bool{}}
	if b, err := os.ReadFile(path); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			var v Verdict
			if json.Unmarshal([]byte(line), &v) == nil && v.Key != "" && v.Level != "" {
				a.cached[v.Key] = &v
			}
		}
	}
	return a
}

// Peek возвращает уже известный вердикт (без обращения к модели).
func (a *Analyzer) Peek(alertID string) *Verdict {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cached[cacheKey(alertID)]
}

// Analyze проверяет одно оповещение: кэш → модель. Если модель недоступна или
// такой анализ уже выполняется — возвращает nil (UI продолжит показывать WARN-статус).
func (a *Analyzer) Analyze(ctx context.Context, alertID string, facts string, title string, known map[string]assist.Evidence) *Verdict {
	if !a.LLM.Configured() {
		return nil
	}
	key := cacheKey(alertID)
	a.mu.Lock()
	if v, ok := a.cached[key]; ok {
		a.mu.Unlock()
		return v
	}
	if a.running[key] {
		a.mu.Unlock()
		return nil
	}
	a.running[key] = true
	a.mu.Unlock()

	v := a.run(ctx, facts, title, known)

	a.mu.Lock()
	delete(a.running, key)
	if v != nil {
		v.Key = key
		a.cached[key] = v
		a.append(v)
	}
	a.mu.Unlock()
	return v
}

func (a *Analyzer) run(ctx context.Context, facts, title string, known map[string]assist.Evidence) *Verdict {
	now := time.Now().UTC()
	out, err := a.LLM.Chat(ctx, SystemPrompt, BuildUserPrompt(facts, title))
	if err != nil {
		return &Verdict{Level: LevelWarn, Err: cut(err.Error(), 200), TS: now,
			Summary: "Модель не смогла проверить оповещение; остаётся предупреждением до ручной проверки."}
	}
	rv, perr := parseAnswer(out)
	if perr != nil {
		return &Verdict{Level: LevelWarn, Err: cut(perr.Error(), 200), TS: now,
			Summary: "Ответ модели не разобрался; остаётся предупреждением до ручной проверки."}
	}
	v := normalize(rv, known, a.LLM.Model)
	if v == nil {
		return &Verdict{Level: LevelWarn, Err: "непонятный уровень или пустой вывод модели", TS: now,
			Summary: "Модель вернула непонятный вывод; остаётся предупреждением до ручной проверки."}
	}
	return v
}

// append дописывает вердикт в кэш-файл (jsonl).
func (a *Analyzer) append(v *Verdict) {
	if a.path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(a.path), 0o755); err != nil {
		return
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(v)
	w := bufio.NewWriter(f)
	w.Write(b)
	w.WriteByte('\n')
	w.Flush()
}

// Enrich дополняет оповещения уже известными вердиктами и сортирует:
// сначала подтверждённые угрозы (CRIT), затем неподтверждённые (WARN/ожидает),
// внутри — по важности правила и времени. Анализ модели запускает отдельно
// вызовом Analyze (из API, неблокирующе).
func (a *Analyzer) Enrich(alerts []detect.Alert, names func(string) string) []Analysis {
	out := make([]Analysis, 0, len(alerts))
	for _, al := range alerts {
		id := AlertID(al)
		an := Analysis{Alert: al, AlertID: id}
		if names != nil {
			an.Name = names(al.Device)
		}
		an.Verdict = a.Peek(id)
		out = append(out, an)
	}
	lvl := func(x Analysis) int {
		if x.Verdict == nil {
			return 1 // ещё не проверено — между CRIT и WARN
		}
		if x.Verdict.Level == LevelCrit {
			return 2
		}
		return 0
	}
	sev := map[string]int{"high": 3, "medium": 2, "low": 1}
	sortStable(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if lvl(x) != lvl(y) {
			return lvl(x) > lvl(y)
		}
		if sev[x.Severity] != sev[y.Severity] {
			return sev[x.Severity] > sev[y.Severity]
		}
		return x.TS.After(y.TS)
	})
	return out
}

func sortStable(s []Analysis, less func(i, j int) bool) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && less(j, j-1); j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// Fit ограничивает размер промпта под окно модели (грубая оценка: 2 символа на токен).
func MaxFactsRunes(ctxTokens int) int {
	if ctxTokens <= 0 {
		return 0
	}
	room := ctxTokens - assist.MaxAnswerTokens - 900 // запас на системный промпт и инструкцию
	if room < 600 {
		room = 600
	}
	return room * 2
}
