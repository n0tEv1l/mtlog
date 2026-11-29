// loadtest — имитация парка MikroTik: N «устройств» с разными source IP
// (127.1.x.y) шлют syslog по UDP с заданной суммарной скоростью.
package main

import (
	"flag"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:5140", "куда слать")
	devices := flag.Int("devices", 120, "число устройств")
	rate := flag.Int("rate", 5000, "суммарно сообщений в секунду")
	dur := flag.Duration("dur", 10*time.Second, "длительность")
	flag.Parse()

	var sent atomic.Uint64
	var wg sync.WaitGroup
	stop := time.Now().Add(*dur)
	per := float64(*rate) / float64(*devices)

	for d := 0; d < *devices; d++ {
		ip := net.IPv4(127, 1, byte(d/250), byte(d%250+1))
		raddr, _ := net.ResolveUDPAddr("udp", *addr)
		c, err := net.DialUDP("udp", &net.UDPAddr{IP: ip}, raddr)
		if err != nil {
			fmt.Println("dial:", err)
			return
		}
		wg.Add(1)
		go func(c *net.UDPConn, id int) {
			defer wg.Done()
			defer c.Close()
			r := rand.New(rand.NewSource(int64(id)))
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			acc := r.Float64()
			for now := range tick.C {
				if now.After(stop) {
					return
				}
				acc += per / 100
				for ; acc >= 1; acc-- {
					c.Write([]byte(msg(r, id)))
					sent.Add(1)
				}
			}
		}(c, d)
	}
	wg.Wait()
	fmt.Printf("sent=%d\n", sent.Load())
}

func msg(r *rand.Rand, id int) string {
	ts := time.Now().Format("Jan _2 15:04:05")
	switch n := r.Intn(1000); {
	case n < 5:
		return fmt.Sprintf("<30>%s R%d system,info,account: user moder%d logged in from 10.0.%d.%d via winbox", ts, id, r.Intn(20), r.Intn(255), r.Intn(255))
	case n < 8:
		return fmt.Sprintf("<30>%s R%d system,info filter rule changed by tcp-msg(winbox):moder%d@10.0.1.%d (/ip firewall filter set *%X disabled=yes)", ts, id, r.Intn(20), r.Intn(255), r.Intn(200))
	case n < 400:
		return fmt.Sprintf("<30>%s R%d firewall,info forward: in:ether1 out:ether2, src-mac %02x:%02x:%02x:%02x:%02x:%02x, proto TCP (SYN), 192.168.%d.%d:%d->%d.%d.%d.%d:443, len 60", ts, id, r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(255), r.Intn(255), 1024+r.Intn(60000), r.Intn(223)+1, r.Intn(255), r.Intn(255), r.Intn(255))
	case n < 700:
		return fmt.Sprintf("<30>%s R%d dhcp,info dhcp1 assigned 192.168.%d.%d to %02X:%02X:%02X:%02X:%02X:%02X", ts, id, r.Intn(255), r.Intn(255), r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256))
	default:
		return fmt.Sprintf("<30>%s R%d wireless,info %02X:%02X:%02X:%02X:%02X:%02X@wlan1: connected, signal strength -%d", ts, id, r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256), 40+r.Intn(40))
	}
}
