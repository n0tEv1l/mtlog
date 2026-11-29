// Package ingest — приём syslog по UDP и TCP.
package ingest

import (
	"bufio"
	"context"
	"log"
	"net"
	"time"
)

// Sink получает IP источника, сырую строку и время приёма.
type Sink func(src, raw string, now time.Time)

func ListenUDP(addr string) (*net.UDPConn, error) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", a)
	if err != nil {
		return nil, err
	}
	// Большой буфер сокета — защита от потерь при всплесках и нагрузке на CPU.
	if err := c.SetReadBuffer(8 << 20); err != nil {
		log.Printf("udp: не удалось увеличить буфер сокета: %v", err)
	}
	return c, nil
}

func ServeUDP(ctx context.Context, c *net.UDPConn, sink Sink) {
	go func() { <-ctx.Done(); c.Close() }()
	buf := make([]byte, 64<<10)
	for {
		n, ap, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("udp read: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		sink(ap.Addr().Unmap().String(), string(buf[:n]), time.Now())
	}
}

func ServeTCP(ctx context.Context, l net.Listener, sink Sink) {
	go func() { <-ctx.Done(); l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("tcp accept: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go handleTCP(ctx, c, sink)
	}
}

func handleTCP(ctx context.Context, c net.Conn, sink Sink) {
	defer c.Close()
	go func() { <-ctx.Done(); c.Close() }()
	src := "unknown"
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		src = ta.AddrPort().Addr().Unmap().String()
	}
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		sink(src, sc.Text(), time.Now())
	}
}
