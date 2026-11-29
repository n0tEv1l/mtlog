// Package hub — рассылка новых записей подписчикам live-режима.
package hub

import (
	"sync"

	"mtlog/internal/model"
)

type Hub struct {
	mu   sync.RWMutex
	subs map[chan model.Entry]struct{}
}

func New() *Hub { return &Hub{subs: map[chan model.Entry]struct{}{}} }

func (h *Hub) Subscribe() chan model.Entry {
	ch := make(chan model.Entry, 1024)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *Hub) Unsubscribe(ch chan model.Entry) {
	h.mu.Lock()
	delete(h.subs, ch)
	h.mu.Unlock()
}

// Publish не блокируется: медленный подписчик пропускает записи.
func (h *Hub) Publish(e model.Entry) {
	h.mu.RLock()
	for ch := range h.subs {
		select {
		case ch <- e:
		default:
		}
	}
	h.mu.RUnlock()
}
