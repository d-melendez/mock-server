package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"time"

	"github.com/httpserver/internal/auth"
	"github.com/httpserver/internal/httpserver"
)

const (
	defaultAddr      = ":8085"
	shutdownDeadline = 10 * time.Second
)

type config struct {
	addr       string
	jwtSecret  string
	accessTTL  time.Duration
	refreshTTL time.Duration
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	cfg := loadConfig()
	manager := auth.NewManager(cfg.jwtSecret, cfg.accessTTL, cfg.refreshTTL)
	server := httpserver.New(cfg.addr, manager)

	go func() {
		log.Printf("listening on %s", server.Addr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	waitForShutdown(server)
}

func loadConfig() config {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		log.Fatal("JWT_SECRET is required")
	}

	return config{
		addr:       envOrDefault("HTTP_ADDR", defaultAddr),
		jwtSecret:  secret,
		accessTTL:  2 * time.Minute,
		refreshTTL: 24 * time.Hour,
	}
}

func envOrDefault(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}

	return fallback
}

func waitForShutdown(server *http.Server) {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)

	<-stop
	log.Println("shutdown requested")

	ctx, cancel := context.WithTimeout(context.Background(), shutdownDeadline)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		log.Printf("graceful shutdown failed: %v", err)
		return
	}

	log.Println("server stopped cleanly")
}
