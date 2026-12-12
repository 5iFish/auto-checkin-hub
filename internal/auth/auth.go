package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

var ErrUnauthorized = errors.New("unauthorized")
var ErrCredentialsUnset = errors.New("admin token or password must be configured")

type Config struct {
	AdminToken    string
	AdminPassword string
	SessionKey    []byte
	SessionTTL    time.Duration
}

type claims struct {
	Subject string `json:"sub"`
	Expires int64  `json:"exp"`
	Nonce   string `json:"nonce"`
}

type Authenticator struct {
	adminTokenHash    [sha256.Size]byte
	adminPasswordHash [sha256.Size]byte
	hasAdminToken     bool
	hasAdminPassword  bool
	sessionKey        []byte
	sessionTTL        time.Duration
	now               func() time.Time
}

type contextKey string

const principalContextKey contextKey = "auth-principal"

func New(config Config) (*Authenticator, error) {
	if config.AdminToken == "" && config.AdminPassword == "" {
		return nil, ErrCredentialsUnset
	}
	if len(config.SessionKey) < 32 {
		return nil, errors.New("session signing key must contain at least 32 bytes")
	}
	if config.SessionTTL == 0 {
		config.SessionTTL = 12 * time.Hour
	}
	if config.SessionTTL < time.Minute || config.SessionTTL > 30*24*time.Hour {
		return nil, errors.New("session TTL must be between one minute and 30 days")
	}
	a := &Authenticator{
		sessionKey: append([]byte(nil), config.SessionKey...),
		sessionTTL: config.SessionTTL,
		now:        time.Now,
	}
	if config.AdminToken != "" {
		a.adminTokenHash = sha256.Sum256([]byte(config.AdminToken))
		a.hasAdminToken = true
	}
	if config.AdminPassword != "" {
		a.adminPasswordHash = sha256.Sum256([]byte(config.AdminPassword))
		a.hasAdminPassword = true
	}
	return a, nil
}

// Login verifies an admin token or password and exchanges it for a short-lived session token.
func (a *Authenticator) Login(adminToken, password string) (string, error) {
	tokenOK := a.hasAdminToken && constantHashMatch(a.adminTokenHash, adminToken)
	passwordOK := a.hasAdminPassword && constantHashMatch(a.adminPasswordHash, password)
	if !tokenOK && !passwordOK {
		return "", ErrUnauthorized
	}
	return a.issue("admin")
}

func constantHashMatch(expected [sha256.Size]byte, candidate string) bool {
	actual := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(expected[:], actual[:]) == 1
}

func (a *Authenticator) issue(subject string) (string, error) {
	random := make([]byte, 18)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims{
		Subject: subject,
		Expires: a.now().Add(a.sessionTTL).Unix(),
		Nonce:   base64.RawURLEncoding.EncodeToString(random),
	})
	if err != nil {
		return "", err
	}
	message := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.sessionKey)
	_, _ = mac.Write([]byte(message))
	return message + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (a *Authenticator) Verify(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", ErrUnauthorized
	}
	providedSignature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ErrUnauthorized
	}
	mac := hmac.New(sha256.New, a.sessionKey)
	_, _ = mac.Write([]byte(parts[0]))
	if subtle.ConstantTimeCompare(mac.Sum(nil), providedSignature) != 1 {
		return "", ErrUnauthorized
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", ErrUnauthorized
	}
	var tokenClaims claims
	if err := json.Unmarshal(payload, &tokenClaims); err != nil || tokenClaims.Subject == "" || tokenClaims.Nonce == "" {
		return "", ErrUnauthorized
	}
	if a.now().Unix() >= tokenClaims.Expires {
		return "", ErrUnauthorized
	}
	return tokenClaims.Subject, nil
}

func (a *Authenticator) Authenticate(r *http.Request) (string, error) {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, prefix) {
		return "", ErrUnauthorized
	}
	token := strings.TrimSpace(strings.TrimPrefix(header, prefix))
	if token == "" {
		return "", ErrUnauthorized
	}
	if a.hasAdminToken && constantHashMatch(a.adminTokenHash, token) {
		return "admin", nil
	}
	return a.Verify(token)
}

func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, err := a.Authenticate(r)
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalContextKey, principal)))
	})
}

func Principal(r *http.Request) (string, bool) {
	principal, ok := r.Context().Value(principalContextKey).(string)
	return principal, ok
}
