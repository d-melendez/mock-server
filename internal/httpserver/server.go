package httpserver

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/httpserver/internal/auth"
)

const (
	defaultReadTO   = 5 * time.Second
	defaultWriteTO  = 10 * time.Second
	defaultIdleTO   = 60 * time.Second
	defaultHeaderTO = 2 * time.Second
	maxBodyBytes    = 1 << 20
)

type App struct {
	server *http.Server
	tokens *auth.Manager
}

func New(addr string, tokens *auth.Manager) *http.Server {
	mux := http.NewServeMux()
	app := &App{tokens: tokens}

	mux.HandleFunc("/credentials", app.createCredentials)
	mux.HandleFunc("/credentials/refresh", app.refreshCredentials)
	mux.HandleFunc("/pokemons", app.withAccess(app.listPokemons))

	app.server = &http.Server{
		Addr:              addr,
		Handler:           loggingMiddleware(mux),
		ReadTimeout:       defaultReadTO,
		ReadHeaderTimeout: defaultHeaderTO,
		WriteTimeout:      defaultWriteTO,
		IdleTimeout:       defaultIdleTO,
	}

	return app.server
}

func bearerToken(header string) string {
	if header == "" {
		return ""
	}

	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}

	return strings.TrimSpace(parts[1])
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("failed to write response: %v", err)
	}
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{
		"error":   message,
		"status":  status,
		"ts_unix": time.Now().Unix(),
	})
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s in %v", r.Method, r.URL.Path, time.Since(start))
	})
}

func (a *App) withAccess(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r.Header.Get("Authorization"))
		if token == "" {
			writeJSONError(w, http.StatusUnauthorized, "missing access token")
			return
		}

		_, err := a.tokens.VerifyAccess(token)
		if err != nil {
			log.Println("------ withAccess error ------", err)
			if errors.Is(err, auth.ErrInvalidToken) || errors.Is(err, auth.ErrExpiredToken) {
				writeJSONError(w, http.StatusUnauthorized, "invalid or expired access token")
				return
			}

			writeJSONError(w, http.StatusInternalServerError, "could not verify access token")
			return
		}

		log.Println("------ withAccess token ------", token)

		

		next.ServeHTTP(w, r)
	}
}
