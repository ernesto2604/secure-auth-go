# Secure Auth Go (SRMS)

Secure Auth Go is a Go web application for securely managing gym membership records. The project was built for a Software and Web Security assignment and focuses on practical defensive controls across authentication, session handling, input validation, and role-based access control.

## Tech Stack

- Go 1.25+
- SQLite (`modernc.org/sqlite`)
- Standard library `net/http` router
- Server-rendered HTML templates with `html/template`

## Project Structure

```text
cmd/server/main.go            # Server entry point
internal/auth/                # Password hashing and secure token generation
internal/db/                  # Data access layer with parameterized queries
internal/handlers/            # HTTP handlers
internal/middleware/          # Auth, CSRF, and security headers middleware
internal/models/              # Domain models
migrations/001_init.sql       # Initial database schema
seed/main.go                  # Seed script for demo/test data
templates/                    # HTML templates
```

## Quick Start

1. Install dependencies:

```bash
go mod tidy
```

2. Initialize database and seed test data:

```bash
go run ./seed
```

3. Start the server:

```bash
go run ./cmd/server
```

4. Open in browser:

```text
http://localhost:8080
```

## Test Credentials

- Admin: `admin@gym.com` / `adminpass123`
- User: `user@gym.com` / `userpass123`

## Main Routes

- `GET /login`
- `POST /login`
- `POST /logout`
- `GET /me`
- `GET /me/edit`
- `POST /me/edit`
- `GET /admin/members`
- `GET /admin/members/{id}/edit`
- `POST /admin/members/{id}/edit`

## Security Controls Implemented

- Password hashing with bcrypt (cost 12)
- Server-side sessions with expiration
- Per-session CSRF token and POST validation
- Parameterized SQL queries to prevent SQL injection
- Automatic output escaping via `html/template`
- Security headers middleware (CSP, no-sniff, frame deny, etc.)
- Role-based authorization (`user` and `admin`)
- Login rate limiting with temporary lockout after repeated failures
- Update audit trail (`last_updated_by`, `last_updated_at`)

## Development Notes

- Local SQLite files (`*.db`, `*.db-wal`, `*.db-shm`) are ignored by Git.
- To reset local data, delete the database files and run the seed script again.

## License

Academic use.
