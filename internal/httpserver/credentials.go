package httpserver

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/httpserver/internal/auth"
)

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in_seconds"`
}

type credentialRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (a *App) createCredentials(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "only POST is allowed")
		return
	}

	defer r.Body.Close()

	var req credentialRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if req.Username == "" {
		writeJSONError(w, http.StatusBadRequest, "username is required")
		return
	}

	access, refresh, err := a.tokens.Issue(req.Username)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not create credentials")
		return
	}

	writeJSON(w, http.StatusCreated, tokenResponse{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresIn:    int64(a.tokens.AccessTTL().Seconds()),
	})
}

func (a *App) refreshCredentials(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "only POST is allowed")
		return
	}

	token := bearerToken(r.Header.Get("Authorization"))
	if token == "" {
		writeJSONError(w, http.StatusUnauthorized, "missing bearer token")
		return
	}

	access, refresh, err := a.tokens.Refresh(token)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidToken) || errors.Is(err, auth.ErrExpiredToken) {
			writeJSONError(w, http.StatusUnauthorized, "invalid or expired refresh token")
			return
		}

		writeJSONError(w, http.StatusInternalServerError, "could not refresh credentials")
		return
	}

	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresIn:    int64(a.tokens.AccessTTL().Seconds()),
	})
}
