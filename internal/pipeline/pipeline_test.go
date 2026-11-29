package pipeline_test

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"mtlog/internal/hub"
	"mtlog/internal/ingest"
	"mtlog/internal/pipeline"
	"mtlog/internal/registry"
	"mtlog/internal/store"
)

func TestUDPEndToEnd(t *testing.T) {
	dir := t.TempDir()
	st, _ := store.Open(store.Config{Dir: filepath.Join(dir, "logs")})
	defer st.Close()
	reg, _ := registry.Load(filepath.Join(dir, "devices.json"), true)
	p := &pipeline.Pipeline{Reg: reg, St: st, Hub: hub.New()}

	conn, err := ingest.ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ingest.ServeUDP(ctx, conn, p.Handle)

	c, _ := net.Dial("udp", conn.LocalAddr().String())
	for _, m := range []string{
		"<30>Nov 28 10:15:02 MikroTik system,info,account: user moder1 logged in from 10.0.0.5 via winbox\n",
		"<12>Nov 28 10:15:03 warning denied winbox/dude connect from 1.2.3.4",
		"<27>Nov 28 10:15:04 MikroTik system,error,critical: login failure for user x from 9.9.9.9 via ssh",
	} {
		c.Write([]byte(m))
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		res, _ := st.Query(store.Query{MaxSev: 7})
		if len(res) == 3 {
			if res[0].Device != "127-0-0-1" {
				t.Fatalf("device id: %s", res[0].Device)
			}
			if res[2].Raw[len(res[2].Raw)-1] == '\n' {
				t.Fatal("trailing newline not trimmed")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d entries", len(res))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if l := reg.List(); len(l) != 1 || l[0].Known || l[0].Lines != 3 {
		t.Fatalf("registry: %+v", l)
	}
}

func TestAutoAddOff(t *testing.T) {
	dir := t.TempDir()
	st, _ := store.Open(store.Config{Dir: filepath.Join(dir, "logs")})
	defer st.Close()
	reg, _ := registry.Load(filepath.Join(dir, "d.json"), false)
	p := &pipeline.Pipeline{Reg: reg, St: st, Hub: hub.New()}
	p.Handle("10.1.1.1", "hello", time.Now())
	if res, _ := st.Query(store.Query{MaxSev: 7}); len(res) != 0 || reg.Rejected() != 1 {
		t.Fatal("unknown source must be rejected")
	}
}
