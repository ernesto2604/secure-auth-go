-- migrations/001_init.sql
-- Gym Membership SRMS Database Schema

PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    email           TEXT    UNIQUE NOT NULL,
    password_hash   TEXT    NOT NULL,
    role            TEXT    CHECK(role IN ('user','admin')) NOT NULL,
    created_at      DATETIME NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS members (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id               INTEGER UNIQUE NOT NULL REFERENCES users(id),
    full_name             TEXT    NOT NULL,
    email                 TEXT    NOT NULL,
    phone                 TEXT,
    dob                   DATE,
    membership_type       TEXT,
    membership_expires_at DATE,
    emergency_contact     TEXT,
    medical_notes         TEXT,
    last_updated_by       INTEGER NOT NULL REFERENCES users(id),
    last_updated_at       DATETIME NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT     PRIMARY KEY,
    user_id     INTEGER  NOT NULL REFERENCES users(id),
    csrf_token  TEXT     NOT NULL,
    created_at  DATETIME NOT NULL DEFAULT (datetime('now')),
    expires_at  DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS login_attempts (
    key              TEXT     PRIMARY KEY,
    failed_attempts  INTEGER  NOT NULL DEFAULT 0,
    last_attempt_at  DATETIME NOT NULL DEFAULT (datetime('now')),
    locked_until     DATETIME
);
