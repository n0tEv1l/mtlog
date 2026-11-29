package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"mtlog/internal/assist"
	"mtlog/internal/detect"
	"mtlog/internal/events"
	"mtlog/internal/seal"
)

func (s *Server) invQuery(r *http.Request) events.Query {
	v := r.URL.Query()
	from, to := s.period(r)
	q := events.Query{
		Devices: devList(v.Get("dev")), User: v.Get("user"), Kinds: devList(v.Get("kind")),
		MinRisk: v.Get("risk"), Text: v.Get("q"), Item: v.Get("item"), From: from, To: to, Limit: 500,
	}
	if n, err := strconv.Atoi(v.Get("limit")); err == nil {
		q.Limit = n
	}
	return q
}

func (s *Server) devName(names map[string]string, id string) string {
	if n := names[id]; n != "" {
		return n
	}
	return id
}

type invItem struct {
	eventOut
	Attr events.Attribution `json:"attr"`
}

// investigate — поиск действий (по объекту, команде, пользователю, устройству, времени) с атрибуцией.
func (s *Server) investigate(w http.ResponseWriter, r *http.Request) {
	q := s.invQuery(r)
	res := s.Ev.Query(q)
	att := events.NewAttributor(s.Ev.Load(nil, q.From.Add(-24*time.Hour), q.To))
	names := s.names()
	out := make([]invItem, len(res))
	for i, e := range res {
		out[i] = invItem{eventOut{e, s.devName(names, e.Device)}, att.For(e)}
	}
	writeJSON(w, map[string]any{"events": out})
}

func (s *Server) eventsByIDs(w http.ResponseWriter, r *http.Request) {
	res := s.Ev.ByIDs(devList(r.URL.Query().Get("ids")))
	names := s.names()
	out := make([]eventOut, len(res))
	for i, e := range res {
		out[i] = eventOut{e, s.devName(names, e.Device)}
	}
	writeJSON(w, map[string]any{"events": out})
}

func attrText(a events.Attribution, loc *time.Location) string {
	var parts []string
	if a.Level == "session" {
		parts = append(parts, fmt.Sprintf("действие выполнено в сессии, открытой %s (%s, соединений: %d)", a.LoginTS.In(loc).Format("02.01.2006 15:04:05"), a.LoginMethod, a.Conns))
	} else {
		parts = append(parts, "запись о входе с этим устройством и адресом не найдена (вход мог быть до начала сбора логов или через канал без записи о входе)")
	}
	if len(a.Concurrent) > 0 {
		parts = append(parts, "ВНИМАНИЕ: в этот момент та же учётная запись была активна ещё и с адресов: "+strings.Join(a.Concurrent, ", ")+" (возможна общая учётка или компрометация)")
	}
	if a.UserIPs > 1 {
		parts = append(parts, fmt.Sprintf("в анализируемом окне учётная запись использовалась с %d разных адресов", a.UserIPs))
	}
	return strings.Join(parts, "; ")
}

// evidence — текстовый отчёт для разбирательства: исходные строки, атрибуция, статус целостности.
func (s *Server) evidence(w http.ResponseWriter, r *http.Request) {
	q := s.invQuery(r)
	if _, ok := r.URL.Query()["limit"]; !ok {
		q.Limit = 2000
	}
	res := s.Ev.Query(q)
	for i, j := 0, len(res)-1; i < j; i, j = i+1, j-1 { // хронологический порядок
		res[i], res[j] = res[j], res[i]
	}
	att := events.NewAttributor(s.Ev.Load(nil, q.From.Add(-24*time.Hour), q.To))
	devs := map[string]string{}
	for _, d := range s.Reg.List() {
		devs[d.ID] = fmt.Sprintf("%s (%s)", d.Name, d.IP)
	}
	loc := time.Local
	now := time.Now()

	var sb strings.Builder
	sb.WriteString("ОТЧЁТ ДЛЯ РАЗБИРАТЕЛЬСТВА, mtlog\n")
	fmt.Fprintf(&sb, "Сформирован: %s (UTC %s)\n", now.In(loc).Format("02.01.2006 15:04:05 MST"), now.UTC().Format("15:04:05"))
	fmt.Fprintf(&sb, "Период: с %s по %s\n", q.From.In(loc).Format("02.01.2006 15:04:05"), q.To.In(loc).Format("02.01.2006 15:04:05"))
	var f []string
	for k, v := range map[string]string{"устройства": strings.Join(q.Devices, ","), "учётная запись": q.User, "текст": q.Text, "объект": q.Item, "минимальный риск": q.MinRisk} {
		if v != "" {
			f = append(f, k+"="+v)
		}
	}
	sort.Strings(f)
	fmt.Fprintf(&sb, "Фильтры: %s\nНайдено событий: %d\n\n", strings.Join(f, "; "), len(res))

	days := map[string]bool{}
	for _, e := range res {
		days[e.TS.UTC().Format("2006-01-02")] = true
	}
	var dl []string
	for d := range days {
		dl = append(dl, d)
	}
	sort.Strings(dl)
	sb.WriteString("ЦЕЛОСТНОСТЬ ЖУРНАЛА (по дням UTC):\n")
	for _, d := range dl {
		st := seal.DayStatus(s.LogsDir, d, s.SealKey)
		txt := map[string]string{"ok": "запечатан, хэши совпадают: данные не менялись после запечатывания",
			"broken":   "НАРУШЕНИЕ: данные дня не совпадают с печатью",
			"unsealed": "ещё не запечатан (день не закрыт или печать не создана), защита от правок задним числом не действует"}[st]
		fmt.Fprintf(&sb, "  %s: %s\n", d, txt)
	}
	if h, ok := seal.HeadOf(s.LogsDir); ok {
		fmt.Fprintf(&sb, "Голова цепочки печатей: %s %s%s\n", h.Day, h.Hash, map[bool]string{true: " (HMAC)", false: ""}[h.Keyed])
	}
	sb.WriteString("\n=== СОБЫТИЯ ===\n")
	for i, e := range res {
		a := att.For(e)
		dn := devs[e.Device]
		if dn == "" {
			dn = e.Device
		}
		fmt.Fprintf(&sb, "\n#%d  ID: %s\n", i+1, e.ID)
		fmt.Fprintf(&sb, "Время: %s (UTC %s)\n", e.TS.In(loc).Format("02.01.2006 15:04:05.000"), e.TS.UTC().Format("2006-01-02 15:04:05.000"))
		fmt.Fprintf(&sb, "Устройство: %s\nУчётная запись: %s   Адрес: %s   Способ: %s%s\n", dn, e.User, e.IP, e.Method, map[bool]string{true: " / " + e.Via, false: ""}[e.Via != ""])
		switch e.Kind {
		case events.KindChange:
			fmt.Fprintf(&sb, "Действие: %s %s   [категория: %s, риск: %s]\nКоманда: %s\n", e.Verb, e.Object, e.Category, e.Risk, e.Cmd)
		case events.KindLogin:
			sb.WriteString("Действие: вход\n")
		case events.KindLogout:
			sb.WriteString("Действие: выход\n")
		case events.KindFailure:
			sb.WriteString("Действие: НЕУДАЧНАЯ попытка входа\n")
		}
		if e.Kind == events.KindChange {
			fmt.Fprintf(&sb, "Атрибуция: %s\n", attrText(a, loc))
		}
		fmt.Fprintf(&sb, "Исходная строка журнала: %s\n", e.Raw)
	}
	sb.WriteString("\nОГРАНИЧЕНИЯ: журнал подтверждает, что действие выполнено под указанной учётной записью с указанного адреса; он не доказывает личность оператора. Связь действия со сбоем устанавливается по совпадению объекта и времени и требует подтверждения администратором.\n")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="mtlog-evidence-`+now.Format("20060102-150405")+`.txt"`)
	w.Write([]byte(sb.String()))
}

type alertOut struct {
	detect.Alert
	Name string `json:"name"`
}

func (s *Server) alerts(w http.ResponseWriter, r *http.Request) {
	from, to := s.period(r)
	devs := devList(r.URL.Query().Get("dev"))
	user := r.URL.Query().Get("user")
	win := s.Ev.Load(devs, from, to)
	hist := s.Ev.Load(devs, from.AddDate(0, 0, -30), from)
	names := s.names()
	out := []alertOut{}
	for _, a := range detect.Run(hist, win, time.Local) {
		if user == "" || a.User == user {
			out = append(out, alertOut{a, s.devName(names, a.Device)})
		}
	}
	writeJSON(w, map[string]any{"alerts": out, "history_events": len(hist)})
}

func (s *Server) sealVerify(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, seal.Verify(s.LogsDir, s.SealKey, devList(r.URL.Query().Get("day"))))
}

// ask — вопрос ассистенту: приложение собирает факты, модель их только пересказывает.
func (s *Server) ask(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Question string `json:"question"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil || strings.TrimSpace(body.Question) == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	now := time.Now()
	var users []string
	for _, a := range events.Summarize(s.Ev.Load(nil, now.AddDate(0, 0, -90), now.Add(time.Minute)), nil) {
		users = append(users, a.User)
	}
	names := s.names()
	plan := assist.MakePlan(body.Question, now, users, names)

	win := s.Ev.Load(plan.Devices, plan.From, plan.To.Add(time.Second))
	hist := s.Ev.Load(plan.Devices, plan.From.AddDate(0, 0, -30), plan.From)
	txt := strings.ToLower(plan.Text)
	var evs []events.Event
	for _, e := range win {
		if (plan.User != "" && e.User != plan.User) || (txt != "" && !strings.Contains(strings.ToLower(e.Raw), txt)) {
			continue
		}
		evs = append(evs, e)
	}
	var al []detect.Alert
	for _, a := range detect.Run(hist, win, time.Local) {
		if plan.User == "" || a.User == plan.User {
			al = append(al, a)
		}
	}
	var sess []events.Session
	for _, x := range events.BuildSessions(win) {
		if plan.User == "" || x.User == plan.User {
			sess = append(sess, x)
		}
	}
	facts := assist.Facts{
		Plan: plan, Admins: events.Summarize(evs, sess), Events: evs, Alerts: al,
		DevName:  func(id string) string { return s.devName(names, id) },
		Attr:     events.NewAttributor(s.Ev.Load(nil, plan.From.Add(-24*time.Hour), plan.To.Add(time.Second))),
		Location: time.Local,
	}
	mode, answer, warnings := "report", "", []string{}
	prompt, evMap, info := assist.BuildPromptFit(facts, 0)
	if s.LLM.Configured() {
		// Каждый запрос независим: история чата и кеш между запросами не передаются. Размер промпта
		// подгоняется под окно модели: сначала по известному размеру, затем по отказу сервера.
		sysRunes := utf8.RuneCountInString(assist.SystemPrompt)
		qRunes := utf8.RuneCountInString(body.Question) + 20
		fit := func(ctxTok int, tokPerRune float64) int {
			room := ctxTok - assist.MaxAnswerTokens - 150
			if room < 400 {
				room = 400
			}
			n := int(float64(room)/tokPerRune) - sysRunes - qRunes
			if n < 1500 {
				n = 1500
			}
			return n
		}
		ctxTok := s.llmCtx()
		maxRunes := 0
		if ctxTok > 0 {
			maxRunes = fit(ctxTok, 0.5) // консервативно: 2 символа на токен для русского текста, IP и команд
		}
		prompt, evMap, info = assist.BuildPromptFit(facts, maxRunes)
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
		defer cancel()
		out, err := s.LLM.Chat(ctx, assist.SystemPrompt, prompt+"\n\nВОПРОС: "+body.Question)
		for try := 0; try < 2 && err != nil; try++ {
			var ce *assist.ContextError
			if !errors.As(err, &ce) || ce.Prompt <= 0 {
				break
			}
			total := sysRunes + utf8.RuneCountInString(prompt) + qRunes
			ctxTok = ce.Ctx
			maxRunes = fit(ctxTok, float64(ce.Prompt)/float64(total))
			prompt, evMap, info = assist.BuildPromptFit(facts, maxRunes)
			out, err = s.LLM.Chat(ctx, assist.SystemPrompt, prompt+"\n\nВОПРОС: "+body.Question)
		}
		if err != nil {
			warnings = append(warnings, "Модель недоступна ("+err.Error()+"): показаны факты без пересказа.")
		} else {
			clean, cited, unknown := assist.Sanitize(out, evMap)
			answer, mode = clean, "llm"
			if info.Shrunk && ctxTok > 0 {
				warnings = append(warnings, fmt.Sprintf("Окно модели ограничено (%d токенов), поэтому в запрос вошли %d из %d событий: изменения высокого риска и самые свежие. Чтобы охватить больше, увеличьте «Контекст» в настройках модели или сузьте период.", ctxTok, info.Shown, info.Total))
			}
			if len(unknown) > 0 {
				warnings = append(warnings, "Модель сослалась на несуществующие номера ("+strings.Join(unknown, ", ")+"): они заменены на [?]. Проверяйте ответ по доказательствам.")
			}
			if len(cited) == 0 && len(evs) > 0 {
				warnings = append(warnings, "Модель не сослалась ни на одно событие: не доверяйте ответу без проверки.")
			}
		}
	} else {
		warnings = append(warnings, "Модель не подключена (панель «Локальная модель» выше или флаг -llm-url): показаны факты без пересказа.")
	}
	if mode == "report" {
		prompt, evMap, _ = assist.BuildPromptFit(facts, 0)
		answer = prompt
	}
	refs := make([]assist.Evidence, 0, len(evMap))
	for _, e := range evMap {
		refs = append(refs, e)
	}
	sort.Slice(refs, func(i, j int) bool {
		a, b := refs[i].Ref, refs[j].Ref
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		x, _ := strconv.Atoi(a[1:])
		y, _ := strconv.Atoi(b[1:])
		return x < y
	})
	writeJSON(w, map[string]any{"mode": mode, "answer": answer, "plan": plan, "evidence": refs,
		"warnings": warnings, "prompt_chars": len(prompt)})
}

// llmCtx возвращает размер окна модели в токенах: тот, с которым запущена встроенная модель,
// а для внешнего сервера (флаг -llm-url) то, что стало известно из его отказа. 0 = неизвестно.
func (s *Server) llmCtx() int {
	if s.LLMM != nil {
		if st := s.LLMM.Status(); (st.Server.State == "ready" || st.Server.State == "starting") && st.Server.Ctx > 0 {
			return st.Server.Ctx
		}
	}
	return s.LLM.Ctx()
}
