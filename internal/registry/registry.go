// Package registry — реестр устройств. Устройство определяется по source IP
// пакета, а не по hostname из заголовка (он у MikroTik бывает подменён).
package registry

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Device struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Group     string    `json:"group"`
	IP        string    `json:"ip"`
	Known     bool      `json:"known"` // false = автообнаружен, имя ещё не назначено
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Lines     uint64    `json:"lines"`
}

type Registry struct {
	mu       sync.RWMutex
	path     string
	autoAdd  bool
	byIP     map[string]*Device
	byID     map[string]*Device
	dirty    bool
	rejected atomic.Uint64
}

type fileFmt struct {
	Devices []*Device `json:"devices"`
}

func Load(path string, autoAdd bool) (*Registry, error) {
	r := &Registry{path: path, autoAdd: autoAdd, byIP: map[string]*Device{}, byID: map[string]*Device{}}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	var f fileFmt
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	for _, d := range f.Devices {
		r.byIP[d.IP] = d
		r.byID[d.ID] = d
	}
	return r, nil
}

var idReplacer = strings.NewReplacer(".", "-", ":", "-", "%", "-", "/", "-")

func idFromIP(ip string) string { return idReplacer.Replace(ip) }

// Touch находит (или заводит) устройство по IP источника и отмечает активность.
func (r *Registry) Touch(ip string, now time.Time) (id string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d := r.byIP[ip]
	if d == nil {
		if !r.autoAdd {
			r.rejected.Add(1)
			return "", false
		}
		d = &Device{ID: idFromIP(ip), Name: ip, IP: ip, FirstSeen: now.UTC()}
		r.byIP[ip] = d
		r.byID[d.ID] = d
	}
	d.LastSeen = now.UTC()
	d.Lines++
	r.dirty = true
	return d.ID, true
}

func (r *Registry) Rejected() uint64 { return r.rejected.Load() }

func (r *Registry) List() []Device {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Device, 0, len(r.byID))
	for _, d := range r.byID {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Group != out[j].Group {
			return out[i].Group < out[j].Group
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

// Update меняет метаданные; nil-поля не трогаются.
func (r *Registry) Update(id string, name, group *string, known *bool) (Device, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d := r.byID[id]
	if d == nil {
		return Device{}, false
	}
	if name != nil {
		if n := strings.TrimSpace(*name); n != "" {
			d.Name = n
			d.Known = true
		}
	}
	if group != nil {
		d.Group = strings.TrimSpace(*group)
	}
	if known != nil {
		d.Known = *known
	}
	r.dirty = true
	return *d, true
}

// Delete убирает устройство из реестра. Если оно продолжит слать логи
// (и auto-add включён), оно появится заново как новый источник.
func (r *Registry) Delete(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	d := r.byID[id]
	if d == nil {
		return false
	}
	delete(r.byID, id)
	delete(r.byIP, d.IP)
	r.dirty = true
	return true
}

func (r *Registry) Save() error {
	r.mu.Lock()
	if !r.dirty {
		r.mu.Unlock()
		return nil
	}
	f := fileFmt{}
	for _, d := range r.byID {
		c := *d
		f.Devices = append(f.Devices, &c)
	}
	r.dirty = false
	r.mu.Unlock()
	sort.Slice(f.Devices, func(i, j int) bool { return f.Devices[i].ID < f.Devices[j].ID })
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, r.path)
}

func (r *Registry) Run(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			r.Save()
		case <-ctx.Done():
			r.Save()
			return
		}
	}
}
