package handlers

import (
	"database/sql"
	"html/template"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tfg_app/internal/auth"
	dbpkg "tfg_app/internal/db"
	"tfg_app/internal/middleware"
	"tfg_app/internal/models"
)

// Handler holds shared dependencies for all HTTP handlers.
type Handler struct {
	DB        *sql.DB
	Templates *template.Template
}

// NewHandler creates a Handler with the given database and parsed templates.
func NewHandler(db *sql.DB, tmpl *template.Template) *Handler {
	return &Handler{DB: db, Templates: tmpl}
}

// dummyHash is a pre-computed bcrypt hash used for timing-safe comparison
// when the user does not exist. Using a real hash ensures the comparison
// takes the same time as a real password check.
var dummyHash string

func init() {
	// Pre-compute once at startup; this is never a valid user password.
	h, err := auth.HashPassword("dummy-password-never-valid-#!@")
	if err != nil {
		panic("failed to generate dummy bcrypt hash: " + err.Error())
	}
	dummyHash = h
}

// ---------- Validation Helpers ----------

var emailRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
var dateRegex = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

const (
	maxEmailLen            = 254
	maxNameLen             = 200
	maxPhoneLen            = 30
	maxEmergencyContactLen = 200
	maxMedicalNotesLen     = 2000
	maxPasswordLen         = 128
	maxGenericFieldLen     = 500
)

func validateEmail(email string) bool {
	return len(email) > 0 && len(email) <= maxEmailLen && emailRegex.MatchString(email)
}

func validateDate(date string) bool {
	if date == "" {
		return true // optional
	}
	if !dateRegex.MatchString(date) {
		return false
	}
	_, err := time.Parse("2006-01-02", date)
	return err == nil
}

func validateMembershipType(mtype string) bool {
	if mtype == "" {
		return true // optional
	}
	return models.AllowedMembershipTypes[mtype]
}

func truncate(s string, maxLen int) string {
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}

// renderError renders a generic error page.
func (h *Handler) renderError(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	data := map[string]interface{}{
		"StatusCode": status,
		"Message":    message,
	}
	if err := h.Templates.ExecuteTemplate(w, "error.html", data); err != nil {
		log.Printf("template error: %v", err)
		http.Error(w, message, status)
	}
}

// ---------- Auth Handlers ----------

// LoginPage renders the login form.
func (h *Handler) LoginPage(w http.ResponseWriter, r *http.Request) {
	data := map[string]interface{}{
		"Error": "",
	}
	if err := h.Templates.ExecuteTemplate(w, "login.html", data); err != nil {
		log.Printf("template error: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
	}
}

// LoginSubmit processes the login form submission.
func (h *Handler) LoginSubmit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	if err := r.ParseForm(); err != nil {
		h.renderError(w, http.StatusBadRequest, "Invalid form data")
		return
	}

	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")

	// Basic input validation
	if email == "" || password == "" || len(email) > maxEmailLen || len(password) > maxPasswordLen {
		data := map[string]interface{}{
			"Error": "Invalid email or password.",
		}
		w.WriteHeader(http.StatusUnauthorized)
		h.Templates.ExecuteTemplate(w, "login.html", data)
		return
	}

	// Rate limiting check
	rateLimitKey := strings.ToLower(email)
	la, err := dbpkg.GetLoginAttempts(h.DB, rateLimitKey)
	if err != nil {
		log.Printf("login attempts lookup error: %v", err)
		h.renderError(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	if auth.IsAccountLocked(la) {
		data := map[string]interface{}{
			"Error": "Account temporarily locked due to too many failed attempts. Please try again later.",
		}
		w.WriteHeader(http.StatusTooManyRequests)
		h.Templates.ExecuteTemplate(w, "login.html", data)
		return
	}

	// Look up user — generic error prevents enumeration
	user, err := dbpkg.GetUserByEmail(h.DB, email)
	if err != nil {
		log.Printf("user lookup error: %v", err)
		h.renderError(w, http.StatusInternalServerError, "Internal server error")
		return
	}

	genericFailure := func() {
		// Record failed attempt
		if err := dbpkg.RecordFailedLogin(h.DB, rateLimitKey, auth.MaxLoginAttempts, auth.LoginAttemptWindow, auth.LockDuration); err != nil {
			log.Printf("recording failed login: %v", err)
		}
		data := map[string]interface{}{
			"Error": "Invalid email or password.",
		}
		w.WriteHeader(http.StatusUnauthorized)
		h.Templates.ExecuteTemplate(w, "login.html", data)
	}

	if user == nil {
		// User not found — still do a bcrypt comparison to prevent timing attacks
		auth.CheckPassword(dummyHash, password)
		genericFailure()
		return
	}

	if !auth.CheckPassword(user.PasswordHash, password) {
		genericFailure()
		return
	}

	// Successful authentication — reset failed attempts
	if err := dbpkg.ResetLoginAttempts(h.DB, rateLimitKey); err != nil {
		log.Printf("resetting login attempts: %v", err)
	}

	// Session rotation: delete any existing sessions for this user
	if err := dbpkg.DeleteSessionsByUser(h.DB, user.ID); err != nil {
		log.Printf("deleting old sessions: %v", err)
	}

	// Create new session
	sessionID, err := auth.GenerateSessionID()
	if err != nil {
		log.Printf("generating session ID: %v", err)
		h.renderError(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	csrfToken, err := auth.GenerateCSRFToken()
	if err != nil {
		log.Printf("generating CSRF token: %v", err)
		h.renderError(w, http.StatusInternalServerError, "Internal server error")
		return
	}

	now := time.Now().UTC()
	session := &models.Session{
		ID:        sessionID,
		UserID:    user.ID,
		CSRFToken: csrfToken,
		CreatedAt: now,
		ExpiresAt: now.Add(auth.SessionDuration),
	}

	if err := dbpkg.CreateSession(h.DB, session); err != nil {
		log.Printf("creating session: %v", err)
		h.renderError(w, http.StatusInternalServerError, "Internal server error")
		return
	}

	// Set session cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(auth.SessionDuration.Seconds()),
	})

	// Redirect based on role
	if user.Role == "admin" {
		http.Redirect(w, r, "/admin/members", http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/me", http.StatusSeeOther)
	}
}

// Logout destroys the session and redirects to login.
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	sessionID, ok := r.Context().Value(middleware.ContextSessionID).(string)
	if ok && sessionID != "" {
		if err := dbpkg.DeleteSession(h.DB, sessionID); err != nil {
			log.Printf("deleting session: %v", err)
		}
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---------- User Handlers ----------

// ViewMyRecord shows the authenticated user's own member record.
func (h *Handler) ViewMyRecord(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r)
	member, err := dbpkg.GetMemberByUserID(h.DB, userID)
	if err != nil {
		log.Printf("member lookup error: %v", err)
		h.renderError(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	if member == nil {
		h.renderError(w, http.StatusNotFound, "Member record not found")
		return
	}

	data := map[string]interface{}{
		"Member":    member,
		"CSRFToken": middleware.GetCSRFToken(r),
		"Role":      middleware.GetUserRole(r),
	}
	if err := h.Templates.ExecuteTemplate(w, "view_record.html", data); err != nil {
		log.Printf("template error: %v", err)
	}
}

// EditMyRecord shows the edit form for the authenticated user's own record.
func (h *Handler) EditMyRecord(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r)
	member, err := dbpkg.GetMemberByUserID(h.DB, userID)
	if err != nil {
		log.Printf("member lookup error: %v", err)
		h.renderError(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	if member == nil {
		h.renderError(w, http.StatusNotFound, "Member record not found")
		return
	}

	data := map[string]interface{}{
		"Member":    member,
		"CSRFToken": middleware.GetCSRFToken(r),
		"Error":     "",
	}
	if err := h.Templates.ExecuteTemplate(w, "edit_record.html", data); err != nil {
		log.Printf("template error: %v", err)
	}
}

// EditMyRecordSubmit processes the user's edit of their own record.
// Users may ONLY edit: phone, emergency_contact, email.
func (h *Handler) EditMyRecordSubmit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/me", http.StatusSeeOther)
		return
	}

	userID := middleware.GetUserID(r)

	if err := r.ParseForm(); err != nil {
		h.renderError(w, http.StatusBadRequest, "Invalid form data")
		return
	}

	// Extract and validate ONLY the allowed fields
	phone := truncate(strings.TrimSpace(r.FormValue("phone")), maxPhoneLen)
	emergencyContact := truncate(strings.TrimSpace(r.FormValue("emergency_contact")), maxEmergencyContactLen)
	email := truncate(strings.TrimSpace(r.FormValue("email")), maxEmailLen)

	// Validate email
	if !validateEmail(email) {
		member, _ := dbpkg.GetMemberByUserID(h.DB, userID)
		data := map[string]interface{}{
			"Member":    member,
			"CSRFToken": middleware.GetCSRFToken(r),
			"Error":     "Invalid email address.",
		}
		w.WriteHeader(http.StatusBadRequest)
		h.Templates.ExecuteTemplate(w, "edit_record.html", data)
		return
	}

	// Update only allowed fields; user_id derived from session, never from form
	if err := dbpkg.UpdateMemberUser(h.DB, userID, phone, emergencyContact, email, userID); err != nil {
		log.Printf("updating member: %v", err)
		h.renderError(w, http.StatusInternalServerError, "Internal server error")
		return
	}

	http.Redirect(w, r, "/me", http.StatusSeeOther)
}

// ---------- Admin Handlers ----------

// ListMembers shows all member records to an admin.
func (h *Handler) ListMembers(w http.ResponseWriter, r *http.Request) {
	members, err := dbpkg.GetAllMembers(h.DB)
	if err != nil {
		log.Printf("listing members: %v", err)
		h.renderError(w, http.StatusInternalServerError, "Internal server error")
		return
	}

	data := map[string]interface{}{
		"Members":   members,
		"CSRFToken": middleware.GetCSRFToken(r),
	}
	if err := h.Templates.ExecuteTemplate(w, "admin_list.html", data); err != nil {
		log.Printf("template error: %v", err)
	}
}

// EditMember shows the admin edit form for a specific member.
func (h *Handler) EditMember(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	memberID, err := strconv.Atoi(idStr)
	if err != nil || memberID <= 0 {
		h.renderError(w, http.StatusBadRequest, "Invalid member ID")
		return
	}

	member, err := dbpkg.GetMemberByID(h.DB, memberID)
	if err != nil {
		log.Printf("member lookup error: %v", err)
		h.renderError(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	if member == nil {
		h.renderError(w, http.StatusNotFound, "Member not found")
		return
	}

	data := map[string]interface{}{
		"Member":              member,
		"CSRFToken":           middleware.GetCSRFToken(r),
		"Error":               "",
		"AllowedMemberships":  models.AllowedMembershipTypes,
	}
	if err := h.Templates.ExecuteTemplate(w, "admin_edit.html", data); err != nil {
		log.Printf("template error: %v", err)
	}
}

// EditMemberSubmit processes admin edit of any member record.
func (h *Handler) EditMemberSubmit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/admin/members", http.StatusSeeOther)
		return
	}

	idStr := r.PathValue("id")
	memberID, err := strconv.Atoi(idStr)
	if err != nil || memberID <= 0 {
		h.renderError(w, http.StatusBadRequest, "Invalid member ID")
		return
	}

	if err := r.ParseForm(); err != nil {
		h.renderError(w, http.StatusBadRequest, "Invalid form data")
		return
	}

	adminID := middleware.GetUserID(r)

	fullName := truncate(strings.TrimSpace(r.FormValue("full_name")), maxNameLen)
	email := truncate(strings.TrimSpace(r.FormValue("email")), maxEmailLen)
	phone := truncate(strings.TrimSpace(r.FormValue("phone")), maxPhoneLen)
	dob := strings.TrimSpace(r.FormValue("dob"))
	membershipType := strings.TrimSpace(r.FormValue("membership_type"))
	membershipExpiresAt := strings.TrimSpace(r.FormValue("membership_expires_at"))
	emergencyContact := truncate(strings.TrimSpace(r.FormValue("emergency_contact")), maxEmergencyContactLen)
	medicalNotes := truncate(strings.TrimSpace(r.FormValue("medical_notes")), maxMedicalNotesLen)

	// Validation
	var validationErrors []string
	if fullName == "" {
		validationErrors = append(validationErrors, "Full name is required.")
	}
	if !validateEmail(email) {
		validationErrors = append(validationErrors, "Invalid email address.")
	}
	if !validateDate(dob) {
		validationErrors = append(validationErrors, "Invalid date of birth format (use YYYY-MM-DD).")
	}
	if !validateMembershipType(membershipType) {
		validationErrors = append(validationErrors, "Invalid membership type.")
	}
	if !validateDate(membershipExpiresAt) {
		validationErrors = append(validationErrors, "Invalid membership expiry date format (use YYYY-MM-DD).")
	}

	if len(validationErrors) > 0 {
		member, _ := dbpkg.GetMemberByID(h.DB, memberID)
		data := map[string]interface{}{
			"Member":             member,
			"CSRFToken":          middleware.GetCSRFToken(r),
			"Error":              strings.Join(validationErrors, " "),
			"AllowedMemberships": models.AllowedMembershipTypes,
		}
		w.WriteHeader(http.StatusBadRequest)
		h.Templates.ExecuteTemplate(w, "admin_edit.html", data)
		return
	}

	if err := dbpkg.UpdateMemberAdmin(h.DB, memberID, fullName, email, phone, dob,
		membershipType, membershipExpiresAt, emergencyContact, medicalNotes, adminID); err != nil {
		log.Printf("updating member: %v", err)
		h.renderError(w, http.StatusInternalServerError, "Internal server error")
		return
	}

	http.Redirect(w, r, "/admin/members", http.StatusSeeOther)
}
