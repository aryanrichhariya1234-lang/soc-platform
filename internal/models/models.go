package models

import "time"

// LogEvent is the normalized representation of any ingested log line,
// regardless of whether it came from auth.log or nginx access.log.
type LogEvent struct {
	ID         int64     `json:"id,omitempty"`
	Source     string    `json:"source"`     // "auth" | "nginx"
	Timestamp  time.Time `json:"timestamp"`
	Host       string    `json:"host"`
	IP         string    `json:"ip"`
	User       string    `json:"user,omitempty"`
	Action     string    `json:"action"`     // e.g. "failed_password", "accepted_password", "http_request"
	Status     string    `json:"status"`     // "success" | "failure" | "" for nginx status code class
	StatusCode int       `json:"status_code,omitempty"`
	Path       string    `json:"path,omitempty"`
	Method     string    `json:"method,omitempty"`
	UserAgent  string    `json:"user_agent,omitempty"`
	RawLine    string    `json:"raw_line"`
	Country    string    `json:"country,omitempty"` // populated by geo lookup (simulated)
}

// Alert is a detection hit raised by a detection rule.
type Alert struct {
	ID          int64     `json:"id,omitempty"`
	RuleName    string    `json:"rule_name"`
	Severity    string    `json:"severity"` // low | medium | high | critical
	Title       string    `json:"title"`
	Description string    `json:"description"`
	IP          string    `json:"ip,omitempty"`
	User        string    `json:"user,omitempty"`
	Count       int       `json:"count,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	Metadata    string    `json:"metadata,omitempty"` // JSON blob with extra context
}
