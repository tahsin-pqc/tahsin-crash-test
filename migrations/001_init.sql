CREATE TABLE orgs(id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL, retention_days INTEGER NOT NULL DEFAULT 365);
CREATE TABLE users(id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), email TEXT NOT NULL UNIQUE, role TEXT NOT NULL CHECK(role IN('admin','analyst','approver','viewer')), pwd_salt TEXT NOT NULL, pwd_hash TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE sessions(token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), expires_at REAL NOT NULL);
CREATE TABLE projects(id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), name TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL, deleted_at TEXT);
CREATE TABLE uploads(id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id), org_id TEXT NOT NULL, filename TEXT NOT NULL, fmt TEXT NOT NULL, sha256 TEXT NOT NULL, blob BLOB NOT NULL, uploaded_by TEXT NOT NULL, uploaded_at TEXT NOT NULL);
CREATE TABLE jobs(id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id), org_id TEXT NOT NULL, type TEXT NOT NULL, params TEXT NOT NULL, status TEXT NOT NULL, requested_by TEXT NOT NULL, approved_by TEXT, created_at TEXT NOT NULL, finished_at TEXT, result TEXT);
CREATE TABLE audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, org_id TEXT, user_id TEXT, action TEXT NOT NULL, detail TEXT);
