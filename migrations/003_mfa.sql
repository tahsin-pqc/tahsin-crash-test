ALTER TABLE users ADD COLUMN mfa_secret BLOB;
ALTER TABLE users ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN mfa_last_step INTEGER NOT NULL DEFAULT 0;
CREATE TABLE recovery_codes(user_id TEXT NOT NULL REFERENCES users(id), code_hash TEXT NOT NULL, used_at TEXT, PRIMARY KEY(user_id, code_hash));
