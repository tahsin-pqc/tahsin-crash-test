CREATE TABLE scenario_versions(project_id TEXT NOT NULL, scenario_id TEXT NOT NULL, version INTEGER NOT NULL, created_at TEXT NOT NULL, parent TEXT, body TEXT NOT NULL, PRIMARY KEY(project_id, scenario_id, version));
CREATE TABLE plans(project_id TEXT NOT NULL, version INTEGER NOT NULL, created_at TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(project_id, version));
