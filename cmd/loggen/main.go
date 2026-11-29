// loggen — генератор тестовых MikroTik-подобных syslog-сообщений по UDP.
package main

import (
	"flag"
	"fmt"
	"log"
	"math/rand"
	"net"
	"time"
)

var samples = []string{
	"<30>%s %s system,info,account: user %s logged in from %s via winbox",
	"<30>%s %s system,info,account: user %s logged out from %s via winbox",
	"<30>%s %s system,info: filter rule added by %s",
	"<30>%s %s system,info: address list entry added by %s",
	"<12>%s warning denied winbox/dude connect from %s",
	"<27>%s %s system,error,critical: login failure for user %s from %s via ssh",
	"system,info,account user %s logged in from %s via ssh",
	"<30>%s %s dhcp,info dhcp1 assigned 192.168.88.%d to AA:BB:CC:DD:EE:%02X",
}

func main() {
	addr := flag.String("addr", "127.0.0.1:5140", "куда слать")
	n := flag.Int("n", 50, "сколько сообщений")
	delay := flag.Duration("delay", 100*time.Millisecond, "пауза между сообщениями")
	flag.Parse()

	c, err := net.Dial("udp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
	users := []string{"moder1", "moder2", "moder3", "admin"}
	ips := []string{"10.0.0.5", "10.0.0.17", "172.16.4.9", "203.0.113.8"}
	for i := 0; i < *n; i++ {
		ts := time.Now().Format("Jan _2 15:04:05")
		u, ip := users[rand.Intn(len(users))], ips[rand.Intn(len(ips))]
		var s string
		switch rand.Intn(len(samples)) {
		case 0:
			s = fmt.Sprintf(samples[0], ts, "MikroTik", u, ip)
		case 1:
			s = fmt.Sprintf(samples[1], ts, "MikroTik", u, ip)
		case 2:
			s = fmt.Sprintf(samples[2], ts, "MikroTik", u)
		case 3:
			s = fmt.Sprintf(samples[3], ts, "MikroTik", u)
		case 4:
			s = fmt.Sprintf(samples[4], ts, ip)
		case 5:
			s = fmt.Sprintf(samples[5], ts, "MikroTik", u, ip)
		case 6:
			s = fmt.Sprintf(samples[6], u, ip)
		default:
			s = fmt.Sprintf(samples[7], ts, "MikroTik", 100+rand.Intn(100), rand.Intn(256))
		}
		c.Write([]byte(s))
		time.Sleep(*delay)
	}
	fmt.Printf("отправлено %d сообщений на %s\n", *n, *addr)
}
