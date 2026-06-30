package db

import (
	"database/sql"
	"encoding/json"
	"time"

	"soc-platform/internal/models"
)

// InsertEvent stores a single normalized log event.
func InsertEvent(dbConn *sql.DB, e models.LogEvent) error {
	_, err := dbConn.Exec(`
		INSERT INTO log_events (source, timestamp, host, ip, user_name, action, status, status_code, path, method, user_agent, raw_line, country)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		e.Source, e.Timestamp, e.Host, e.IP, e.User, e.Action, e.Status, e.StatusCode, e.Path, e.Method, e.UserAgent, e.RawLine, e.Country,
	)
	return err
}

// InsertEventsBatch inserts many events in one transaction for throughput.
func InsertEventsBatch(dbConn *sql.DB, events []models.LogEvent) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := dbConn.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`
		INSERT INTO log_events (source, timestamp, host, ip, user_name, action, status, status_code, path, method, user_agent, raw_line, country)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer stmt.Close()

	for _, e := range events {
		if _, err := stmt.Exec(e.Source, e.Timestamp, e.Host, e.IP, e.User, e.Action, e.Status, e.StatusCode, e.Path, e.Method, e.UserAgent, e.RawLine, e.Country); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// InsertAlert stores a detection alert and returns its ID.
func InsertAlert(dbConn *sql.DB, a models.Alert) (int64, error) {
	var id int64
	meta := a.Metadata
	if meta == "" {
		meta = "{}"
	}
	err := dbConn.QueryRow(`
		INSERT INTO alerts (rule_name, severity, title, description, ip, user_name, count, created_at, metadata)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb) RETURNING id`,
		a.RuleName, a.Severity, a.Title, a.Description, a.IP, a.User, a.Count, a.CreatedAt, meta,
	).Scan(&id)
	return id, err
}

// ShouldSuppress checks whether this rule+key combo fired within the cooldown window.
// This prevents the same brute-force burst from generating dozens of duplicate alerts.
func ShouldSuppress(dbConn *sql.DB, ruleName, dedupeKey string, cooldown time.Duration) (bool, error) {
	var lastFired time.Time
	err := dbConn.QueryRow(`SELECT last_fired FROM alert_suppression WHERE rule_name=$1 AND dedupe_key=$2`, ruleName, dedupeKey).Scan(&lastFired)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return time.Since(lastFired) < cooldown, nil
}

// MarkFired records that a rule+key combo just fired, for suppression purposes.
func MarkFired(dbConn *sql.DB, ruleName, dedupeKey string) error {
	_, err := dbConn.Exec(`
		INSERT INTO alert_suppression (rule_name, dedupe_key, last_fired) VALUES ($1,$2,now())
		ON CONFLICT (rule_name, dedupe_key) DO UPDATE SET last_fired = now()`,
		ruleName, dedupeKey,
	)
	return err
}

// GetOffset returns the last processed byte offset for a file (for resumable tailing).
func GetOffset(dbConn *sql.DB, path string) (int64, error) {
	var offset int64
	err := dbConn.QueryRow(`SELECT last_offset FROM ingest_state WHERE file_path=$1`, path).Scan(&offset)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return offset, err
}

// SetOffset persists the byte offset reached for a file.
func SetOffset(dbConn *sql.DB, path string, offset int64) error {
	_, err := dbConn.Exec(`
		INSERT INTO ingest_state (file_path, last_offset, updated_at) VALUES ($1,$2,now())
		ON CONFLICT (file_path) DO UPDATE SET last_offset=$2, updated_at=now()`,
		path, offset,
	)
	return err
}

// RecentAlerts returns the most recent N alerts, newest first, for the API/dashboard.
func RecentAlerts(dbConn *sql.DB, limit int) ([]models.Alert, error) {
	rows, err := dbConn.Query(`
		SELECT id, rule_name, severity, title, description, COALESCE(ip,''), COALESCE(user_name,''), count, created_at, COALESCE(metadata::text,'{}')
		FROM alerts ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []models.Alert
	for rows.Next() {
		var a models.Alert
		if err := rows.Scan(&a.ID, &a.RuleName, &a.Severity, &a.Title, &a.Description, &a.IP, &a.User, &a.Count, &a.CreatedAt, &a.Metadata); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// AlertSummary is a small struct for dashboard stat cards.
type AlertSummary struct {
	Severity string `json:"severity"`
	Count    int    `json:"count"`
}

// AlertCountsBySeverity returns counts grouped by severity in the last `since` window.
func AlertCountsBySeverity(dbConn *sql.DB, since time.Duration) ([]AlertSummary, error) {
	rows, err := dbConn.Query(`
		SELECT severity, COUNT(*) FROM alerts
		WHERE created_at > now() - $1::interval
		GROUP BY severity ORDER BY COUNT(*) DESC`, formatInterval(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AlertSummary
	for rows.Next() {
		var s AlertSummary
		if err := rows.Scan(&s.Severity, &s.Count); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func formatInterval(d time.Duration) string {
	b, _ := json.Marshal(d.String())
	_ = b
	// Postgres interval literal, e.g. "24 hours"
	hours := int(d.Hours())
	if hours < 1 {
		hours = 1
	}
	return time.Duration(hours).String() + " hours"
}

// EventStats gives top-level counts for the dashboard header.
type EventStats struct {
	TotalEvents   int `json:"total_events"`
	FailedLogins  int `json:"failed_logins"`
	UniqueIPs     int `json:"unique_ips"`
	TotalAlerts   int `json:"total_alerts"`
}

func GetEventStats(dbConn *sql.DB, since time.Duration) (EventStats, error) {
	var s EventStats
	interval := formatInterval(since)

	err := dbConn.QueryRow(`SELECT COUNT(*) FROM log_events WHERE timestamp > now() - $1::interval`, interval).Scan(&s.TotalEvents)
	if err != nil {
		return s, err
	}
	err = dbConn.QueryRow(`SELECT COUNT(*) FROM log_events WHERE status='failure' AND timestamp > now() - $1::interval`, interval).Scan(&s.FailedLogins)
	if err != nil {
		return s, err
	}
	err = dbConn.QueryRow(`SELECT COUNT(DISTINCT ip) FROM log_events WHERE timestamp > now() - $1::interval`, interval).Scan(&s.UniqueIPs)
	if err != nil {
		return s, err
	}
	err = dbConn.QueryRow(`SELECT COUNT(*) FROM alerts WHERE created_at > now() - $1::interval`, interval).Scan(&s.TotalAlerts)
	return s, err
}
