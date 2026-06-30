package api

import (
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"

	"soc-platform/internal/alert"
	"soc-platform/internal/db"
)

// Server wraps the DB connection and exposes HTTP handlers for the dashboard
// and for Grafana (via its Postgres/JSON datasource) to query.
type Server struct {
	db *sql.DB
}

func NewServer(dbConn *sql.DB) *Server {
	return &Server{db: dbConn}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/alerts", s.handleAlerts)
	mux.HandleFunc("/api/alerts/summary", s.handleAlertSummary)
	mux.HandleFunc("/api/stats", s.handleStats)
	mux.HandleFunc("/api/reports/csv", s.handleExportCSV)
	mux.HandleFunc("/api/reports/json", s.handleExportJSON)
	mux.HandleFunc("/", s.handleDashboard)
	return withCORS(mux)
}

func withCORS(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		if r.Method == http.MethodOptions {
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := s.db.Ping(); err != nil {
		http.Error(w, "db unreachable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil {
			limit = n
		}
	}
	alerts, err := db.RecentAlerts(s.db, limit)
	if err != nil {
		log.Printf("handleAlerts error: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, alerts)
}

func (s *Server) handleAlertSummary(w http.ResponseWriter, r *http.Request) {
	summary, err := db.AlertCountsBySeverity(s.db, 24*time.Hour)
	if err != nil {
		log.Printf("handleAlertSummary error: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, summary)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	stats, err := db.GetEventStats(s.db, 24*time.Hour)
	if err != nil {
		log.Printf("handleStats error: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, stats)
}

func (s *Server) handleExportCSV(w http.ResponseWriter, r *http.Request) {
	path, err := alert.ExportAlertsCSV(s.db, 24*time.Hour, "/data/reports")
	if err != nil {
		log.Printf("export csv error: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.ServeFile(w, r, path)
}

func (s *Server) handleExportJSON(w http.ResponseWriter, r *http.Request) {
	path, err := alert.ExportAlertsJSON(s.db, 24*time.Hour, "/data/reports")
	if err != nil {
		log.Printf("export json error: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.ServeFile(w, r, path)
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("writeJSON error: %v", err)
	}
}
