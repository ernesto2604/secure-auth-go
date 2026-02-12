package db

import (
	"database/sql"
	"fmt"
	"os"
	"time"

	_ "modernc.org/sqlite"
	"tfg_app/internal/models"
)

// InitDB opens the SQLite database and runs the migration.
func InitDB(dbPath, migrationPath string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	db.SetMaxOpenConns(1) // SQLite concurrency safety
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("pinging database: %w", err)
	}

	migration, err := os.ReadFile(migrationPath)
	if err != nil {
		return nil, fmt.Errorf("reading migration: %w", err)
	}

	if _, err := db.Exec(string(migration)); err != nil {
		return nil, fmt.Errorf("running migration: %w", err)
	}

	return db, nil
}

// ---------- User Queries ----------

// GetUserByEmail retrieves a user by email. Returns nil if not found.
func GetUserByEmail(db *sql.DB, email string) (*models.User, error) {
	u := &models.User{}
	err := db.QueryRow(
		"SELECT id, email, password_hash, role, created_at FROM users WHERE email = ?",
		email,
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.Role, &u.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

// GetUserByID retrieves a user by primary key.
func GetUserByID(db *sql.DB, id int) (*models.User, error) {
	u := &models.User{}
	err := db.QueryRow(
		"SELECT id, email, password_hash, role, created_at FROM users WHERE id = ?",
		id,
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.Role, &u.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

// ---------- Member Queries ----------

// GetMemberByUserID retrieves the member record for a given user_id.
func GetMemberByUserID(db *sql.DB, userID int) (*models.Member, error) {
	m := &models.Member{}
	err := db.QueryRow(
		`SELECT id, user_id, full_name, email, phone, dob, membership_type,
		        membership_expires_at, emergency_contact, medical_notes,
		        last_updated_by, last_updated_at
		 FROM members WHERE user_id = ?`, userID,
	).Scan(&m.ID, &m.UserID, &m.FullName, &m.Email, &m.Phone, &m.DOB,
		&m.MembershipType, &m.MembershipExpiresAt, &m.EmergencyContact,
		&m.MedicalNotes, &m.LastUpdatedBy, &m.LastUpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

// GetMemberByID retrieves a member by primary key.
func GetMemberByID(db *sql.DB, id int) (*models.Member, error) {
	m := &models.Member{}
	err := db.QueryRow(
		`SELECT id, user_id, full_name, email, phone, dob, membership_type,
		        membership_expires_at, emergency_contact, medical_notes,
		        last_updated_by, last_updated_at
		 FROM members WHERE id = ?`, id,
	).Scan(&m.ID, &m.UserID, &m.FullName, &m.Email, &m.Phone, &m.DOB,
		&m.MembershipType, &m.MembershipExpiresAt, &m.EmergencyContact,
		&m.MedicalNotes, &m.LastUpdatedBy, &m.LastUpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

// GetAllMembers retrieves every member record.
func GetAllMembers(db *sql.DB) ([]models.Member, error) {
	rows, err := db.Query(
		`SELECT id, user_id, full_name, email, phone, dob, membership_type,
		        membership_expires_at, emergency_contact, medical_notes,
		        last_updated_by, last_updated_at
		 FROM members ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var members []models.Member
	for rows.Next() {
		var m models.Member
		if err := rows.Scan(&m.ID, &m.UserID, &m.FullName, &m.Email, &m.Phone,
			&m.DOB, &m.MembershipType, &m.MembershipExpiresAt,
			&m.EmergencyContact, &m.MedicalNotes,
			&m.LastUpdatedBy, &m.LastUpdatedAt); err != nil {
			return nil, err
		}
		members = append(members, m)
	}
	return members, rows.Err()
}

// UpdateMemberUser updates only the fields a regular user may edit.
func UpdateMemberUser(db *sql.DB, userID int, phone, emergencyContact, email string, updatedBy int) error {
	_, err := db.Exec(
		`UPDATE members
		 SET phone = ?, emergency_contact = ?, email = ?,
		     last_updated_by = ?, last_updated_at = datetime('now')
		 WHERE user_id = ?`,
		phone, emergencyContact, email, updatedBy, userID,
	)
	return err
}

// UpdateMemberAdmin updates all non-ID fields of a member record.
func UpdateMemberAdmin(db *sql.DB, memberID int, fullName, email, phone, dob,
	membershipType, membershipExpiresAt, emergencyContact, medicalNotes string,
	updatedBy int) error {
	_, err := db.Exec(
		`UPDATE members
		 SET full_name = ?, email = ?, phone = ?, dob = ?,
		     membership_type = ?, membership_expires_at = ?,
		     emergency_contact = ?, medical_notes = ?,
		     last_updated_by = ?, last_updated_at = datetime('now')
		 WHERE id = ?`,
		fullName, email, phone, dob, membershipType, membershipExpiresAt,
		emergencyContact, medicalNotes, updatedBy, memberID,
	)
	return err
}

// ---------- Session Queries ----------

// CreateSession inserts a new session row.
func CreateSession(db *sql.DB, sess *models.Session) error {
	_, err := db.Exec(
		`INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?)`,
		sess.ID, sess.UserID, sess.CSRFToken, sess.CreatedAt, sess.ExpiresAt,
	)
	return err
}

// GetSession retrieves a non-expired session by ID.
func GetSession(db *sql.DB, sessionID string) (*models.Session, error) {
	s := &models.Session{}
	err := db.QueryRow(
		`SELECT id, user_id, csrf_token, created_at, expires_at
		 FROM sessions WHERE id = ? AND expires_at > datetime('now')`,
		sessionID,
	).Scan(&s.ID, &s.UserID, &s.CSRFToken, &s.CreatedAt, &s.ExpiresAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

// DeleteSession removes a session.
func DeleteSession(db *sql.DB, sessionID string) error {
	_, err := db.Exec("DELETE FROM sessions WHERE id = ?", sessionID)
	return err
}

// DeleteSessionsByUser removes all sessions for a user (for rotation).
func DeleteSessionsByUser(db *sql.DB, userID int) error {
	_, err := db.Exec("DELETE FROM sessions WHERE user_id = ?", userID)
	return err
}

// CleanExpiredSessions removes expired sessions.
func CleanExpiredSessions(db *sql.DB) error {
	_, err := db.Exec("DELETE FROM sessions WHERE expires_at <= datetime('now')")
	return err
}

// ---------- Login Attempt Queries ----------

// GetLoginAttempts retrieves the login attempt record for a key.
func GetLoginAttempts(db *sql.DB, key string) (*models.LoginAttempt, error) {
	la := &models.LoginAttempt{}
	err := db.QueryRow(
		"SELECT key, failed_attempts, last_attempt_at, locked_until FROM login_attempts WHERE key = ?",
		key,
	).Scan(&la.Key, &la.FailedAttempts, &la.LastAttemptAt, &la.LockedUntil)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return la, nil
}

// RecordFailedLogin atomically increments failed attempts and optionally locks the account.
// Uses INSERT ... ON CONFLICT to avoid TOCTOU race conditions.
func RecordFailedLogin(db *sql.DB, key string, maxAttempts int, window, lockDuration time.Duration) error {
	now := time.Now().UTC()
	windowStart := now.Add(-window)
	lockUntil := now.Add(lockDuration)

	// Atomic upsert: insert or increment. If the last attempt is outside the
	// window, reset the counter to 1. Otherwise increment. Lock when threshold
	// is reached.
	_, err := db.Exec(`
		INSERT INTO login_attempts (key, failed_attempts, last_attempt_at, locked_until)
		VALUES (?, 1, ?, NULL)
		ON CONFLICT(key) DO UPDATE SET
			failed_attempts = CASE
				WHEN last_attempt_at < ? THEN 1
				ELSE failed_attempts + 1
			END,
			last_attempt_at = ?,
			locked_until = CASE
				WHEN last_attempt_at < ? THEN NULL
				WHEN failed_attempts + 1 >= ? THEN ?
				ELSE locked_until
			END`,
		key, now,
		windowStart,
		now,
		windowStart,
		maxAttempts, lockUntil,
	)
	return err
}

// ResetLoginAttempts clears the failed login counter.
func ResetLoginAttempts(db *sql.DB, key string) error {
	_, err := db.Exec("DELETE FROM login_attempts WHERE key = ?", key)
	return err
}
