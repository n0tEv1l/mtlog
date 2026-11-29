// Package model содержит базовые типы, общие для всех пакетов.
package model

import "time"

// Entry — одна принятая syslog-запись. Raw хранится всегда в исходном виде;
// все разобранные поля вычисляются из Raw и могут быть пересчитаны
// после улучшения парсера.
type Entry struct {
	TS     time.Time // время приёма (UTC) — авторитетное время
	Device string    // ID устройства из реестра
	Sev    int       // syslog severity 0..7, -1 если неизвестна
	Raw    string
}
