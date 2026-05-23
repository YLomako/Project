package main

import (
	"flag"
	"fmt"
	"log"
	"myfirewall/internal/handler"
	"myfirewall/internal/repository"
	"myfirewall/internal/service"
	"net/http"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	var (
		httpPort  = flag.Int("port", 8080, "HTTP API port")
		rulesFile = flag.String("rules", "rules.json", "Rules file path")
		iface     = flag.String("interface", "lo", "Network interface")
		start     = flag.Bool("start", false, "Start firewall with packet filtering")
	)
	flag.Parse()

	log.Println("========================================")
	log.Println("🔥 Firewall Starting...")
	log.Println("========================================")

	// Инициализация репозитория
	repo := repository.NewRepository(*rulesFile)
	if err := repo.Load(); err != nil {
		log.Printf("⚠️  Warning: Could not load rules: %v", err)
	}

	// Инициализация сервиса
	svc := service.NewService(repo)

	// Запускаем firewall с фильтрацией, если указан флаг --start
	if *start {
		go func() {
			log.Printf("🚀 Starting firewall with packet filtering on interface %s", *iface)
			if err := svc.Start(*iface); err != nil {
				log.Printf("❌ Failed to start firewall: %v", err)
			} else {
				log.Printf("✅ Firewall started on interface %s", *iface)
			}
		}()
	} else {
		log.Println("⚠️  Firewall started in API-only mode (no packet filtering)")
		log.Println("   To enable packet filtering, run with: --start")
	}

	// Инициализация хендлеров
	h := handler.NewHandler(svc)
	webHandler := handler.NewWebHandler(svc)

	// API маршруты
	http.HandleFunc("/api/rules", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			h.GetRules(w, r)
		case http.MethodPost:
			h.AddRule(w, r)
		case http.MethodDelete:
			h.DeleteRule(w, r)
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	http.HandleFunc("/api/logs", h.GetLogs)
	http.HandleFunc("/api/start", h.Start)
	http.HandleFunc("/api/stop", h.Stop)

	// DNS Tunnel маршруты
	http.HandleFunc("/api/dns/rules", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			h.GetDNSTunnelRules(w, r)
		case http.MethodPost:
			h.AddDNSTunnelRule(w, r)
		case http.MethodDelete:
			h.DeleteDNSTunnelRule(w, r)
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	http.HandleFunc("/api/dns/detections", h.GetDNSDetections)

	// Маршрут для карты мира (получение координат атак)
	http.HandleFunc("/api/markers", h.GetMarkers)

	// Веб-интерфейс
	http.HandleFunc("/dashboard", webHandler.Dashboard)
	http.HandleFunc("/api/stats", webHandler.GetStatsJSON)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/dashboard", http.StatusFound)
		} else {
			http.NotFound(w, r)
		}
	})

	// Graceful shutdown
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	// Запуск HTTP сервера
	addr := fmt.Sprintf(":%d", *httpPort)
	server := &http.Server{Addr: addr}

	go func() {
		log.Printf("🌐 Firewall API listening on http://localhost%s", addr)
		log.Printf("📊 Dashboard: http://localhost%s/dashboard", addr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("❌ HTTP server error: %v", err)
		}
	}()

	// Ожидание сигнала остановки
	<-stop
	log.Println("\n🛑 Shutting down...")

	// Остановка firewall
	svc.Stop()

	// Сохранение правил
	if err := repo.Save(); err != nil {
		log.Printf("⚠️  Error saving rules: %v", err)
	} else {
		log.Println("💾 Rules saved successfully")
	}

	log.Println("✅ Firewall stopped")
}
