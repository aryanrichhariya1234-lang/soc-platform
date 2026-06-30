package parser

import "testing"

func TestParseAuthLineFailedPassword(t *testing.T) {
	line := "Jun 30 10:15:32 webserver01 sshd[1234]: Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2"
	ev, ok := ParseAuthLine(line, 2026)
	if !ok {
		t.Fatalf("expected match, got none")
	}
	if ev.IP != "203.0.113.45" || ev.User != "admin" || ev.Status != "failure" || ev.Action != "failed_password" {
		t.Fatalf("unexpected parse result: %+v", ev)
	}
}

func TestParseAuthLineAccepted(t *testing.T) {
	line := "Jun 30 10:15:40 webserver01 sshd[1234]: Accepted password for root from 203.0.113.45 port 51235 ssh2"
	ev, ok := ParseAuthLine(line, 2026)
	if !ok {
		t.Fatalf("expected match, got none")
	}
	if ev.User != "root" || ev.Status != "success" {
		t.Fatalf("unexpected parse result: %+v", ev)
	}
}

func TestParseNginxLine(t *testing.T) {
	line := `203.0.113.45 - - [30/Jun/2026:10:15:32 +0000] "GET /wp-login.php HTTP/1.1" 404 162 "-" "Mozilla/5.0"`
	ev, ok := ParseNginxLine(line)
	if !ok {
		t.Fatalf("expected match, got none")
	}
	if ev.IP != "203.0.113.45" || ev.StatusCode != 404 || ev.Path != "/wp-login.php" || ev.Status != "failure" {
		t.Fatalf("unexpected parse result: %+v", ev)
	}
}

func TestParseNginxLineSuccess(t *testing.T) {
	line := `198.51.100.9 - - [30/Jun/2026:11:00:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "curl/8.0"`
	ev, ok := ParseNginxLine(line)
	if !ok {
		t.Fatalf("expected match, got none")
	}
	if ev.Status != "success" || ev.StatusCode != 200 {
		t.Fatalf("unexpected parse result: %+v", ev)
	}
}
