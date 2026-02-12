package main

import (
	"html/template"
	"log"
	"net/http"
	"time"

	dbpkg "tfg_app/internal/db"
	"tfg_app/internal/handlers"
	"tfg_app/internal/middleware"
)

func main() {
	// --- Database ---
	database, err := dbpkg.InitDB("srms.db", "migrations/001_init.sql")
	if err != nil {
		log.Fatalf("Failed to initialise database: %v", err)
	}
	defer database.Close()
	log.Println("Database initialised successfully.")

	// --- Periodic session cleanup ---
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			if err := dbpkg.CleanExpiredSessions(database); err != nil {
				log.Printf("session cleanup error: %v", err)
			} else {
				log.Println("Expired sessions cleaned.")
			}
		}
	}()

	// --- Templates ---
	tmpl, err := template.ParseGlob("templates/*.html")
	if err != nil {
		log.Fatalf("Failed to parse templates: %v", err)
	}

	// --- Handler ---
	h := handlers.NewHandler(database, tmpl)

	// --- Router ---
	mux := http.NewServeMux()

	// Public routes
	mux.HandleFunc("GET /login", h.LoginPage)
	mux.HandleFunc("POST /login", h.LoginSubmit)

	// Root redirect
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	})

	// Authenticated routes — user
	authMux := http.NewServeMux()
	authMux.HandleFunc("POST /logout", h.Logout)
	authMux.HandleFunc("GET /me", h.ViewMyRecord)
	authMux.HandleFunc("GET /me/edit", h.EditMyRecord)
	authMux.HandleFunc("POST /me/edit", h.EditMyRecordSubmit)

	// Authenticated routes — admin
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("GET /admin/members", h.ListMembers)
	adminMux.HandleFunc("GET /admin/members/{id}/edit", h.EditMember)
	adminMux.HandleFunc("POST /admin/members/{id}/edit", h.EditMemberSubmit)

	// Wire middleware: auth routes get RequireAuth + ValidateCSRF
	// Use method-specific patterns to avoid conflicts with GET /
	authWithCSRF := middleware.RequireAuth(database, middleware.ValidateCSRF(authMux))
	mux.Handle("POST /logout", authWithCSRF)
	mux.Handle("GET /me", authWithCSRF)
	mux.Handle("GET /me/edit", authWithCSRF)
	mux.Handle("POST /me/edit", authWithCSRF)

	// Admin routes get RequireAdmin (which includes RequireAuth) + ValidateCSRF
	adminWithCSRF := middleware.RequireAdmin(database, middleware.ValidateCSRF(adminMux))
	mux.Handle("GET /admin/members", adminWithCSRF)
	mux.Handle("GET /admin/members/{id}/edit", adminWithCSRF)
	mux.Handle("POST /admin/members/{id}/edit", adminWithCSRF)

	// Wrap everything with security headers
	server := &http.Server{
		Addr:         ":8080",
		Handler:      middleware.SecurityHeaders(mux),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	log.Println("SRMS server starting on http://localhost:8080")
	log.Println("Press Ctrl+C to stop.")
	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}

