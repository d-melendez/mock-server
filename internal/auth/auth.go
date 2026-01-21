package auth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	ErrInvalidToken = errors.New("invalid token")
	ErrExpiredToken = errors.New("expired token")
	ErrUnknownJTI   = errors.New("refresh token not recognized")
)

type Manager struct {
	secret     []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
	refreshes  map[string]string
	mu         sync.Mutex
}

type claims struct {
	Type string `json:"type"`
	jwt.RegisteredClaims
}

func NewManager(secret string, accessTTL, refreshTTL time.Duration) *Manager {
	return &Manager{
		secret:     []byte(secret),
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
		refreshes:  make(map[string]string),
	}
}

func (m *Manager) AccessTTL() time.Duration {
	return m.accessTTL
}

func (m *Manager) VerifyAccess(token string) (string, error) {
	claims, err := m.parse(token)
	if err != nil {
		return "", err
	}

	if claims.Type != "access" {
		return "", ErrInvalidToken
	}

	if claims.ExpiresAt != nil && time.Now().After(claims.ExpiresAt.Time) {
		return "", ErrExpiredToken
	}

	return claims.Subject, nil
}

func (m *Manager) Issue(subject string) (string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.issueLocked(subject)
}

func (m *Manager) Refresh(refreshToken string) (string, string, error) {
	claims, err := m.parse(refreshToken)
	if err != nil {
		return "", "", err
	}

	if claims.Type != "refresh" {
		return "", "", ErrInvalidToken
	}

	if claims.ExpiresAt != nil && time.Now().After(claims.ExpiresAt.Time) {
		return "", "", ErrExpiredToken
	}

	if claims.ID == "" {
		return "", "", ErrInvalidToken
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	subject, ok := m.refreshes[claims.ID]
	if !ok {
		return "", "", ErrUnknownJTI
	}

	delete(m.refreshes, claims.ID)

	return m.issueLocked(subject)
}

func (m *Manager) issueLocked(subject string) (string, string, error) {
	refreshJTI := randomID()

	refresh, err := m.sign(claims{
		Type: "refresh",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   subject,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(m.refreshTTL)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ID:        refreshJTI,
		},
	})
	if err != nil {
		return "", "", err
	}

	access, err := m.sign(claims{
		Type: "access",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   subject,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(m.accessTTL)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ID:        randomID(),
		},
	})
	if err != nil {
		return "", "", err
	}

	m.refreshes[refreshJTI] = subject

	return access, refresh, nil
}

func (m *Manager) sign(c claims) (string, error) {
	tkn := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
	return tkn.SignedString(m.secret)
}

func (m *Manager) parse(token string) (*claims, error) {
	claims := &claims{}

	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	parsed, err := parser.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method %T", t.Method)
		}
		return m.secret, nil
	})
	if err != nil {
		return nil, ErrInvalidToken
	}

	if !parsed.Valid {
		return nil, ErrInvalidToken
	}

	return claims, nil
}

func randomID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}

	return hex.EncodeToString(b[:])
}
