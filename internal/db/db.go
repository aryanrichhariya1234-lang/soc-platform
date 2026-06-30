package db

import (
	"database/sql"
	"fmt"
	"log"
	"time"

	_ "github.com/lib/pq"
)

// Connect opens a Postgres connection pool and waits for the DB to be ready,
// which matters when this binary starts at the same time as the db container.
func Connect(dsn string) (*sql.DB, error) {
	var dbConn *sql.DB
	var err error

	for i := 0; i < 20; i++ {
		dbConn, err = sql.Open("postgres", dsn)
		if err == nil {
			err = dbConn.Ping()
		}
		if err == nil {
			break
		}
		log.Printf("waiting for database... (%d/20): %v", i+1, err)
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		return nil, fmt.Errorf("could not connect to database: %w", err)
	}

	dbConn.SetMaxOpenConns(20)
	dbConn.SetMaxIdleConns(5)
	return dbConn, nil
}

// Migrate creates all tables/indexes if they don't already exist.
func Migrate(dbConn *sql.DB) error {
	schema := `
CREATE TABLE IF NOT EXISTS log_events (
    id          BIGSERIAL PRIMARY KEY,
    source      TEXT NOT NULL,
    timestamp   TIMESTAMPTZ NOT NULL,
    host        TEXT,
    ip          TEXT,
    user_name   TEXT,
    action      TEXT,
    status      TEXT,
    status_code INTEGER,
    path        TEXT,
    method      TEXT,
    user_agent  TEXT,
    raw_line    TEXT,
    country     TEXT
);

CREATE INDEX IF NOT EXISTS idx_log_events_timestamp ON log_events (timestamp);
CREATE INDEX IF NOT EXISTS idx_log_events_ip ON log_events (ip);
CREATE INDEX IF NOT EXISTS idx_log_events_user ON log_events (user_name);
CREATE INDEX IF NOT EXISTS idx_log_events_source ON log_events (source);
CREATE INDEX IF NOT EXISTS idx_log_events_status ON log_events (status);

CREATE TABLE IF NOT EXISTS alerts (
    id          BIGSERIAL PRIMARY KEY,
    rule_name   TEXT NOT NULL,
    severity    TEXT NOT NULL,
    title       TEXT NOT NULL,
    description TEXT,
    ip          TEXT,
    user_name   TEXT,
    count       INTEGER,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    metadata    JSONB
);

CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts (created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_name ON alerts (rule_name);

-- tracks file offsets so re-running the ingester doesn't reprocess old lines
CREATE TABLE IF NOT EXISTS ingest_state (
    file_path   TEXT PRIMARY KEY,
    last_offset BIGINT NOT NULL DEFAULT 0,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- dedupes alerts so the same brute-force window doesn't refire every poll
CREATE TABLE IF NOT EXISTS alert_suppression (
    rule_name   TEXT NOT NULL,
    dedupe_key  TEXT NOT NULL,
    last_fired  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (rule_name, dedupe_key)
);
`
	_, err := dbConn.Exec(schema)
	return err
}
