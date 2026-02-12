package middleware

import (
	"context"
	"database/sql"
	"log"
	"net/http"

	"tfg_app/internal/auth"
	dbpkg "tfg_app/internal/db"
)

// contextKey is an unexported type for context keys to prevent collisions.
type contextKey string

const (
	// ContextUserID is the context key for the authenticated user's ID.
	ContextUserID contextKey = "userID"
	// ContextUserRole is the context key for the authenticated user's role.
	ContextUserRole contextKey = "userRole"
	// ContextCSRFToken is the context key for the session's CSRF token.
	ContextCSRFToken contextKey = "csrfToken"
	// ContextSessionID is the context key for the session ID.
	ContextSessionID contextKey = "sessionID"
)

// SecurityHeaders sets mandatory security headers on every response.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
		w.Header().Set("Pragma", "no-cache")
		next.ServeHTTP(w, r)
	})
}

// RequireAuth validates the session cookie and populates the request context
// with the authenticated user's ID, role, CSRF token, and session ID.
func RequireAuth(database *sql.DB, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session_id")
		if err != nil || cookie.Value == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		session, err := dbpkg.GetSession(database, cookie.Value)
		if err != nil {
			log.Printf("session lookup error: %v", err)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if session == nil {
			// Invalid or expired session — clear the cookie
			http.SetCookie(w, &http.Cookie{
				Name:     "session_id",
				Value:    "",
				Path:     "/",
				MaxAge:   -1,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
			})
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		// Populate context
		ctx := context.WithValue(r.Context(), ContextUserID, session.UserID)
		ctx = context.WithValue(ctx, ContextUserRole, "")
		ctx = context.WithValue(ctx, ContextCSRFToken, session.CSRFToken)
		ctx = context.WithValue(ctx, ContextSessionID, session.ID)

		// Look up role
		user, err := dbpkg.GetUserByID(database, session.UserID)
		if err != nil || user == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		ctx = context.WithValue(ctx, ContextUserRole, user.Role)

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireAdmin wraps RequireAuth and additionally checks that the user has 'admin' role.
func RequireAdmin(database *sql.DB, next http.Handler) http.Handler {
	return RequireAuth(database, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role, ok := r.Context().Value(ContextUserRole).(string)
		if !ok || role != "admin" {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// ValidateCSRF is middleware that checks the CSRF token on POST requests.
// It also enforces a request body size limit to prevent DoS.
func ValidateCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			// Enforce maximum request body size (1 MB)
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

			sessionCSRF, ok := r.Context().Value(ContextCSRFToken).(string)
			if !ok || sessionCSRF == "" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}

			// Explicitly parse form so we control error handling
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Bad Request — request body too large or malformed", http.StatusBadRequest)
				return
			}

			submittedCSRF := r.FormValue("csrf_token")
			if !auth.ValidateCSRF(sessionCSRF, submittedCSRF) {
				http.Error(w, "Forbidden — invalid CSRF token", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// GetUserID extracts the authenticated user ID from the request context.
func GetUserID(r *http.Request) int {
	id, _ := r.Context().Value(ContextUserID).(int)
	return id
}

// GetUserRole extracts the authenticated user role from the request context.
func GetUserRole(r *http.Request) string {
	role, _ := r.Context().Value(ContextUserRole).(string)
	return role
}

// GetCSRFToken extracts the CSRF token from the request context.
func GetCSRFToken(r *http.Request) string {
	token, _ := r.Context().Value(ContextCSRFToken).(string)
	return token
}
