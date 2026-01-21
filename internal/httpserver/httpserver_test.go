package httpserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/httpserver/internal/auth"
	"github.com/stretchr/testify/require"
)

func TestCreateCredentialsHandler(t *testing.T) {
	c := require.New(t)
	manager := auth.NewManager("secret", time.Minute, time.Hour)
	server := New(":0", manager)

	body := bytes.NewBufferString(`{"username":"bob","password":"letmein"}`)
	req := httptest.NewRequest(http.MethodPost, "/credentials", body)
	rec := httptest.NewRecorder()

	server.Handler.ServeHTTP(rec, req)

	c.Equal(http.StatusCreated, rec.Code)

	var resp tokenResponse
	c.NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	c.NotEmpty(resp.AccessToken)
	c.NotEmpty(resp.RefreshToken)
}

func TestRefreshHandler(t *testing.T) {
	c := require.New(t)
	manager := auth.NewManager("secret", time.Minute, time.Hour)
	server := New(":0", manager)

	_, refresh, err := manager.Issue("carol")
	c.NoError(err)

	req := httptest.NewRequest(http.MethodPost, "/credentials/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+refresh)
	rec := httptest.NewRecorder()

	server.Handler.ServeHTTP(rec, req)

	c.Equal(http.StatusOK, rec.Code)

	var resp tokenResponse
	c.NoError(json.Unmarshal(rec.Body.Bytes(), &resp))

	claims := &authClaims{}
	_, parseErr := jwt.ParseWithClaims(resp.AccessToken, claims, func(token *jwt.Token) (any, error) {
		return []byte("secret"), nil
	})
	c.NoError(parseErr)
	c.Equal("carol", claims.Subject)
	c.Equal("access", claims.Type)
}

func TestListPokemons(t *testing.T) {
	c := require.New(t)
	manager := auth.NewManager("secret", time.Minute, time.Hour)
	server := New(":0", manager)

	access, _, err := manager.Issue("dave")
	c.NoError(err)

	req := httptest.NewRequest(http.MethodGet, "/pokemons", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	rec := httptest.NewRecorder()

	server.Handler.ServeHTTP(rec, req)

	c.Equal(http.StatusOK, rec.Code)

	var pokes []pokemon
	c.NoError(json.Unmarshal(rec.Body.Bytes(), &pokes))
	c.Len(pokes, 3)
	c.Equal("pikachu", pokes[0].Name)
}

func TestListPokemonsUnauthorized(t *testing.T) {
	c := require.New(t)
	manager := auth.NewManager("secret", time.Minute, time.Hour)
	server := New(":0", manager)

	req := httptest.NewRequest(http.MethodGet, "/pokemons", nil)
	rec := httptest.NewRecorder()

	server.Handler.ServeHTTP(rec, req)

	c.Equal(http.StatusUnauthorized, rec.Code)
}

type authClaims struct {
	Type string `json:"type"`
	jwt.RegisteredClaims
}
