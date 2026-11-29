// mtlogd — сборщик syslog MikroTik: приём, хранение, веб-интерфейс.
package main

import (
	"bytes"
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"mtlog/internal/api"
	"mtlog/internal/assist"
	"mtlog/internal/auth"
	"mtlog/internal/events"
	"mtlog/internal/hub"
	"mtlog/internal/ingest"
	"mtlog/internal/llmsetup"
	"mtlog/internal/model"
	"mtlog/internal/pipeline"
	"mtlog/internal/registry"
	"mtlog/internal/seal"
	"mtlog/internal/store"
)

func main() {
	var (
		udpAddr = flag.String("udp", ":5140", "адрес UDP-слушателя syslog (пусто = выключено)")
		tcpAddr = flag.String("tcp", ":5140", "адрес TCP-слушателя syslog (пусто = выключено)")
		httpA   = flag.String("http", ":8080", "адрес веб-интерфейса/API (по умолчанию все интерфейсы, вход по мастер-паролю)")
		dataDir = flag.String("data", "data", "каталог данных")
		retDays = flag.Int("retention-days", 400, "глубина хранения в днях (0 = бессрочно)")
		autoAdd = flag.Bool("auto-add", true, "автоматически добавлять новые источники")
		llmURL  = flag.String("llm-url", "", "адрес llama-server/OpenAI-совместимого сервера, например http://127.0.0.1:8081 (пусто = без модели)")
		llmMod  = flag.String("llm-model", "", "имя модели (для llama-server можно не задавать)")
		llmTO   = flag.Duration("llm-timeout", 5*time.Minute, "таймаут ответа модели (на CPU обработка запроса медленная)")
		sealKey = flag.String("seal-key-file", "", "файл с секретным ключом для HMAC-печатей (хранить отдельно от сервера логов)")
		reindex = flag.Bool("reindex", false, "перестроить события админов из сырых логов (после обновления парсера)")
	)
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	logsDir := filepath.Join(*dataDir, "logs")
	var key []byte
	if *sealKey != "" {
		b, err := os.ReadFile(*sealKey)
		if err != nil || len(bytes.TrimSpace(b)) < 16 {
			log.Fatalf("seal-key-file: нужен читаемый файл с ключом не короче 16 байт (%v)", err)
		}
		key = bytes.TrimSpace(b)
	}
	llm := assist.NewClient(*llmURL, *llmMod, *llmTO) // адрес может задаваться флагом или панелью «Локальная модель»
	mgr, err := llmsetup.New(filepath.Join(*dataDir, "llm"), log.Printf, llm.SetURL)
	if err != nil {
		log.Fatalf("llm: %v", err)
	}
	authMgr, err := auth.New(filepath.Join(*dataDir, "auth.json"))
	if err != nil {
		log.Fatalf("auth: %v", err)
	}
	if *llmURL == "" {
		mgr.AutoStart()
	}
	defer mgr.Stop()
	st, err := store.Open(store.Config{Dir: logsDir, RetentionDays: *retDays})
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	reg, err := registry.Load(filepath.Join(*dataDir, "devices.json"), *autoAdd)
	if err != nil {
		log.Fatalf("registry: %v", err)
	}
	ev, err := events.Open(filepath.Join(*dataDir, "events"))
	if err != nil {
		log.Fatalf("events: %v", err)
	}
	if *reindex {
		ev.Reset()
		n, batch := 0, []events.Event{}
		err := st.ScanAll(func(e model.Entry) {
			if x, ok := events.Parse(e.Device, e.TS, e.Raw); ok {
				batch = append(batch, x)
				n++
				if len(batch) >= 2000 {
					ev.AddMany(batch)
					batch = batch[:0]
				}
			}
		})
		ev.AddMany(batch)
		log.Printf("reindex: событий админов: %d, err=%v", n, err)
	}
	h := hub.New()
	p := &pipeline.Pipeline{Reg: reg, St: st, Hub: h, Ev: ev}

	var wg sync.WaitGroup
	run := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() }

	run(func() { reg.Run(ctx) })

	if *udpAddr != "" {
		c, err := ingest.ListenUDP(*udpAddr)
		if err != nil {
			log.Fatalf("udp: %v", err)
		}
		log.Printf("syslog UDP: %s", c.LocalAddr())
		run(func() { ingest.ServeUDP(ctx, c, p.Handle) })
	}
	if *tcpAddr != "" {
		l, err := net.Listen("tcp", *tcpAddr)
		if err != nil {
			log.Fatalf("tcp: %v", err)
		}
		log.Printf("syslog TCP: %s", l.Addr())
		run(func() { ingest.ServeTCP(ctx, l, p.Handle) })
	}

	// Heartbeat + обслуживание (сжатие старых дней, retention).
	run(func() {
		st.Heartbeat(time.Now())
		hb := time.NewTicker(15 * time.Second)
		mt := time.NewTicker(time.Hour)
		defer hb.Stop()
		defer mt.Stop()
		maintain := func() {
			if n, err := seal.SealPending(logsDir, time.Now(), key); n > 0 || err != nil {
				log.Printf("seal: запечатано дней=%d, err=%v", n, err)
			}
			c, r, err := st.Maintain(time.Now())
			if c > 0 || r > 0 || err != nil {
				log.Printf("maintain: сжато файлов=%d, удалено дней=%d, err=%v", c, r, err)
			}
		}
		maintain()
		for {
			select {
			case <-hb.C:
				st.Heartbeat(time.Now())
			case <-mt.C:
				maintain()
			case <-ctx.Done():
				return
			}
		}
	})

	srv := &http.Server{Addr: *httpA, Handler: (&api.Server{Reg: reg, St: st, Ev: ev, Hub: h, Started: time.Now(), Retention: *retDays, LLM: llm, LLMM: mgr, LogsDir: logsDir, SealKey: key, Auth: authMgr}).Handler()}
	run(func() {
		log.Printf("веб-интерфейс: http://%s", *httpA)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("http: %v", err)
			stop()
		}
	})
	run(func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(sc)
	})

	<-ctx.Done()
	log.Printf("остановка...")
	wg.Wait()
	st.Close()
	reg.Save()
}
