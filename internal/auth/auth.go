package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"time"

	"golang.org/x/crypto/bcrypt"
	"tfg_app/internal/models"
)

const (
	// BcryptCost is the bcrypt hashing cost factor.
	BcryptCost = 12

	// SessionIDBytes is the number of random bytes for session IDs.
	SessionIDBytes = 32

	// CSRFTokenBytes is the number of random bytes for CSRF tokens.
	CSRFTokenBytes = 32

	// MaxLoginAttempts before lockout.
	MaxLoginAttempts = 5

	// LoginAttemptWindow is the time window for counting failures.
	LoginAttemptWindow = 10 * time.Minute

	// LockDuration is how long the account is locked after too many failures.
	LockDuration = 10 * time.Minute

	// SessionDuration is the absolute session lifetime.
	SessionDuration = 24 * time.Hour
)

// HashPassword returns a bcrypt hash of the plaintext password.
func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	if err != nil {
		return "", fmt.Errorf("hashing password: %w", err)
	}
	return string(hash), nil
}

// CheckPassword performs constant-time comparison of password against hash.
func CheckPassword(hash, password string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

// GenerateSessionID creates a cryptographically secure random session ID.
func GenerateSessionID() (string, error) {
	b := make([]byte, SessionIDBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating session ID: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// GenerateCSRFToken creates a cryptographically secure random CSRF token.
func GenerateCSRFToken() (string, error) {
	b := make([]byte, CSRFTokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating CSRF token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// ValidateCSRF performs a constant-time comparison of the submitted token against the session token.
func ValidateCSRF(sessionToken, submittedToken string) bool {
	if len(sessionToken) == 0 || len(submittedToken) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sessionToken), []byte(submittedToken)) == 1
}

// IsAccountLocked checks if the login attempt record indicates a locked account.
func IsAccountLocked(la *models.LoginAttempt) bool {
	if la == nil {
		return false
	}
	if la.LockedUntil == nil {
		return false
	}
	return time.Now().UTC().Before(*la.LockedUntil)
}
