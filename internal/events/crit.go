package events

import (
	"fmt"
	"time"

	"mtlog/internal/model"
	"mtlog/internal/syslog"
)

// CritLine — критическая/машинная запись журнала (syslog severity 0..3),
// которую не удалось распознать как действие администратора: падение
// интерфейса, перезагрузка устройства, остановка HotSpot и т.п.
// Используется детекторами и ИИ-разбором угроз как контекст «что случилось с железом».
type CritLine struct {
	ID     string    `json:"id"`
	TS     time.Time `json:"ts"`
	Device string    `json:"dev"`
	Sev    int       `json:"sev"`
	Topics string    `json:"topics,omitempty"`
	Msg    string    `json:"msg"`
	Raw    string    `json:"raw"`
}

// CritFromEntries разбирает сырые записи и возвращает важные из них
// (severity <= maxSev). Уже разобранные действия администраторов пропускаются:
// они попадают в анализ через события.
func CritFromEntries(entries []model.Entry, maxSev int) []CritLine {
	var out []CritLine
	for _, e := range entries {
		if e.Sev < 0 || e.Sev > maxSev {
			continue
		}
		if _, ok := Parse(e.Device, e.TS, e.Raw); ok {
			continue
		}
		p := syslog.Parse(e.Raw)
		out = append(out, CritLine{
			ID: fmt.Sprintf("%s@%d", e.Device, e.TS.UnixNano()), TS: e.TS.UTC(), Device: e.Device,
			Sev: e.Sev, Topics: p.Topics, Msg: p.Msg, Raw: e.Raw,
		})
		if len(out) >= 5000 {
			break
		}
	}
	return out
}
