// Package pipeline связывает приём → реестр → разбор → хранилище → live.
package pipeline

import (
	"strings"
	"sync/atomic"
	"time"

	"mtlog/internal/events"
	"mtlog/internal/hub"
	"mtlog/internal/model"
	"mtlog/internal/registry"
	"mtlog/internal/store"
	"mtlog/internal/syslog"
)

type Pipeline struct {
	Reg *registry.Registry
	St  *store.Store
	Hub *hub.Hub
	Ev  *events.Store // может быть nil

	lastNS atomic.Int64
}

// uniqueTS гарантирует строго возрастающее время приёма: на ней держатся ID событий
// (устройство@наносекунды), а на Windows точность часов может быть ниже наносекунды.
func (p *Pipeline) uniqueTS(t time.Time) time.Time {
	ns := t.UnixNano()
	for {
		last := p.lastNS.Load()
		if ns <= last && last-ns < int64(time.Second) {
			ns = last + 1
		}
		if p.lastNS.CompareAndSwap(last, ns) {
			return time.Unix(0, ns).UTC()
		}
	}
}

// Handle принимает одну сырую строку от источника src (IP).
func (p *Pipeline) Handle(src, raw string, now time.Time) {
	raw = strings.TrimRight(raw, "\r\n\x00 ")
	if raw == "" {
		return
	}
	id, ok := p.Reg.Touch(src, now)
	if !ok {
		return
	}
	e := model.Entry{TS: p.uniqueTS(now), Device: id, Sev: syslog.Parse(raw).Sev, Raw: raw}
	p.St.Add(e)
	p.Hub.Publish(e)
	if p.Ev != nil {
		if ev, ok := events.Parse(id, e.TS, raw); ok {
			p.Ev.Add(ev)
		}
	}
}
