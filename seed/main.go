package main

import (
	"database/sql"
	"fmt"
	"log"
	"os"
	"time"

	_ "modernc.org/sqlite"
	"golang.org/x/crypto/bcrypt"
)

func main() {
	dbPath := "srms.db"
	migrationPath := "migrations/001_init.sql"

	// Open DB
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		log.Fatalf("opening database: %v", err)
	}
	defer db.Close()

	// Run migration
	migration, err := os.ReadFile(migrationPath)
	if err != nil {
		log.Fatalf("reading migration: %v", err)
	}
	if _, err := db.Exec(string(migration)); err != nil {
		log.Fatalf("running migration: %v", err)
	}

	fmt.Println("Migration applied successfully.")

	// Hash passwords with bcrypt cost 12
	adminPassword, err := bcrypt.GenerateFromPassword([]byte("adminpass123"), 12)
	if err != nil {
		log.Fatalf("hashing admin password: %v", err)
	}
	userPassword, err := bcrypt.GenerateFromPassword([]byte("userpass123"), 12)
	if err != nil {
		log.Fatalf("hashing user password: %v", err)
	}

	now := time.Now().UTC().Format("2006-01-02 15:04:05")

	// Insert admin user
	res, err := db.Exec(
		`INSERT OR IGNORE INTO users (email, password_hash, role, created_at)
		 VALUES (?, ?, 'admin', ?)`,
		"admin@gym.com", string(adminPassword), now,
	)
	if err != nil {
		log.Fatalf("inserting admin user: %v", err)
	}
	adminID, _ := res.LastInsertId()
	if adminID == 0 {
		// Already exists — look it up
		row := db.QueryRow("SELECT id FROM users WHERE email = ?", "admin@gym.com")
		row.Scan(&adminID)
	}

	// Insert normal user
	res, err = db.Exec(
		`INSERT OR IGNORE INTO users (email, password_hash, role, created_at)
		 VALUES (?, ?, 'user', ?)`,
		"user@gym.com", string(userPassword), now,
	)
	if err != nil {
		log.Fatalf("inserting user: %v", err)
	}
	userID, _ := res.LastInsertId()
	if userID == 0 {
		row := db.QueryRow("SELECT id FROM users WHERE email = ?", "user@gym.com")
		row.Scan(&userID)
	}

	// Insert member record for admin
	_, err = db.Exec(
		`INSERT OR IGNORE INTO members
		 (user_id, full_name, email, phone, dob, membership_type, membership_expires_at,
		  emergency_contact, medical_notes, last_updated_by, last_updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		adminID, "Admin User", "admin@gym.com", "+44 7700 900000",
		"1985-06-15", "premium", "2027-06-15",
		"Jane Admin — +44 7700 900001", "None", adminID, now,
	)
	if err != nil {
		log.Fatalf("inserting admin member: %v", err)
	}

	// Insert member record for normal user
	_, err = db.Exec(
		`INSERT OR IGNORE INTO members
		 (user_id, full_name, email, phone, dob, membership_type, membership_expires_at,
		  emergency_contact, medical_notes, last_updated_by, last_updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, "Regular User", "user@gym.com", "+44 7700 800000",
		"1998-03-22", "standard", "2026-12-31",
		"Bob User — +44 7700 800001", "Mild asthma", userID, now,
	)
	if err != nil {
		log.Fatalf("inserting user member: %v", err)
	}

	fmt.Println("Seed data inserted successfully.")
	fmt.Println("Admin: admin@gym.com / adminpass123")
	fmt.Println("User:  user@gym.com  / userpass123")
}
