package alert

import (
	"fmt"
	"log"
	"net/smtp"
	"os"
	"strconv"

	"soc-platform/internal/models"
)

// EmailNotifier sends an email for every alert above a minimum severity.
// Configured entirely from environment variables so the same binary works
// with Gmail, a corporate SMTP relay, or a local mailhog container for testing.
// Uses only the Go standard library (net/smtp) so there are no extra
// third-party dependencies to vendor.
type EmailNotifier struct {
	enabled     bool
	host        string
	port        int
	user        string
	pass        string
	from        string
	to          string
	minSeverity int
}

var severityRank = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3}

func NewEmailNotifierFromEnv() *EmailNotifier {
	enabled := os.Getenv("SMTP_ENABLED") == "true"
	if !enabled {
		log.Println("email alerts disabled (set SMTP_ENABLED=true to enable)")
		return &EmailNotifier{enabled: false}
	}

	host := os.Getenv("SMTP_HOST")
	portStr := os.Getenv("SMTP_PORT")
	user := os.Getenv("SMTP_USER")
	pass := os.Getenv("SMTP_PASSWORD")
	from := os.Getenv("SMTP_FROM")
	to := os.Getenv("ALERT_EMAIL_TO")
	minSev := os.Getenv("ALERT_MIN_SEVERITY")
	if minSev == "" {
		minSev = "medium"
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		port = 587
	}

	return &EmailNotifier{
		enabled:     true,
		host:        host,
		port:        port,
		user:        user,
		pass:        pass,
		from:        from,
		to:          to,
		minSeverity: severityRank[minSev],
	}
}

// Notify sends an email if the alert's severity meets the configured minimum.
// Errors are logged, not returned, so a flaky SMTP server never blocks detection.
func (n *EmailNotifier) Notify(a models.Alert) {
	if !n.enabled {
		return
	}
	if severityRank[a.Severity] < n.minSeverity {
		return
	}

	subject := fmt.Sprintf("[SOC ALERT][%s] %s", a.Severity, a.Title)
	body := fmt.Sprintf(
		"Rule: %s\r\nSeverity: %s\r\nIP: %s\r\nUser: %s\r\nCount: %d\r\nTime: %s\r\n\r\n%s\r\n",
		a.RuleName, a.Severity, a.IP, a.User, a.Count, a.CreatedAt.Format("2006-01-02 15:04:05"), a.Description,
	)

	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\n\r\n%s", n.from, n.to, subject, body)

	addr := fmt.Sprintf("%s:%d", n.host, n.port)
	auth := smtp.PlainAuth("", n.user, n.pass, n.host)

	if err := smtp.SendMail(addr, auth, n.from, []string{n.to}, []byte(msg)); err != nil {
		log.Printf("failed to send alert email: %v", err)
	}
}
