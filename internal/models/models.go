package models

import "time"

// User represents an authenticated user account.
type User struct {
	ID           int
	Email        string
	PasswordHash string
	Role         string
	CreatedAt    time.Time
}

// Member represents a gym member record linked to a user.
type Member struct {
	ID                  int
	UserID              int
	FullName            string
	Email               string
	Phone               string
	DOB                 string
	MembershipType      string
	MembershipExpiresAt string
	EmergencyContact    string
	MedicalNotes        string
	LastUpdatedBy       int
	LastUpdatedAt       time.Time
}

// Session represents a server-side session.
type Session struct {
	ID        string
	UserID    int
	CSRFToken string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// LoginAttempt tracks failed login attempts for rate limiting.
type LoginAttempt struct {
	Key            string
	FailedAttempts int
	LastAttemptAt  time.Time
	LockedUntil    *time.Time
}

// AllowedMembershipTypes defines the valid membership types.
var AllowedMembershipTypes = map[string]bool{
	"basic":    true,
	"standard": true,
	"premium":  true,
	"student":  true,
	"senior":   true,
}
