package alert

import (
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"soc-platform/internal/models"
)

// ExportAlertsCSV writes all alerts created within `since` to a CSV file on disk
// and returns the path. Used by the /api/reports/csv endpoint.
func ExportAlertsCSV(dbConn *sql.DB, since time.Duration, outDir string) (string, error) {
	rows, err := dbConn.Query(`
		SELECT id, rule_name, severity, title, description, COALESCE(ip,''), COALESCE(user_name,''), count, created_at
		FROM alerts WHERE created_at > now() - $1::interval ORDER BY created_at DESC`,
		fmt.Sprintf("%d hours", int(since.Hours())))
	if err != nil {
		return "", err
	}
	defer rows.Close()

	if err := os.MkdirAll(outDir, 0755); err != nil {
		return "", err
	}
	path := fmt.Sprintf("%s/alert_report_%s.csv", outDir, time.Now().Format("20060102_150405"))
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()
	w.Write([]string{"id", "rule_name", "severity", "title", "description", "ip", "user", "count", "created_at"})

	for rows.Next() {
		var a models.Alert
		if err := rows.Scan(&a.ID, &a.RuleName, &a.Severity, &a.Title, &a.Description, &a.IP, &a.User, &a.Count, &a.CreatedAt); err != nil {
			return "", err
		}
		w.Write([]string{
			fmt.Sprintf("%d", a.ID), a.RuleName, a.Severity, a.Title, a.Description, a.IP, a.User,
			fmt.Sprintf("%d", a.Count), a.CreatedAt.Format(time.RFC3339),
		})
	}
	return path, nil
}

// ExportAlertsJSON writes all alerts within `since` to a JSON file and returns the path.
func ExportAlertsJSON(dbConn *sql.DB, since time.Duration, outDir string) (string, error) {
	rows, err := dbConn.Query(`
		SELECT id, rule_name, severity, title, description, COALESCE(ip,''), COALESCE(user_name,''), count, created_at
		FROM alerts WHERE created_at > now() - $1::interval ORDER BY created_at DESC`,
		fmt.Sprintf("%d hours", int(since.Hours())))
	if err != nil {
		return "", err
	}
	defer rows.Close()

	var alerts []models.Alert
	for rows.Next() {
		var a models.Alert
		if err := rows.Scan(&a.ID, &a.RuleName, &a.Severity, &a.Title, &a.Description, &a.IP, &a.User, &a.Count, &a.CreatedAt); err != nil {
			return "", err
		}
		alerts = append(alerts, a)
	}

	if err := os.MkdirAll(outDir, 0755); err != nil {
		return "", err
	}
	path := fmt.Sprintf("%s/alert_report_%s.json", outDir, time.Now().Format("20060102_150405"))
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return path, enc.Encode(alerts)
}
