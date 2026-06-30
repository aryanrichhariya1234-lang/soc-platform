package parser

import (
	"regexp"
	"strconv"
	"time"

	"soc-platform/internal/models"
)

// Standard nginx combined log format:
// 203.0.113.45 - - [30/Jun/2026:10:15:32 +0000] "GET /wp-login.php HTTP/1.1" 404 162 "-" "Mozilla/5.0"
var nginxLineRe = regexp.MustCompile(
	`^(?P<ip>[\d.]+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+(?P<status>\d{3})\s+(?P<size>\d+)\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)"`)

// ParseNginxLine converts one raw nginx access log line into a normalized LogEvent.
func ParseNginxLine(line string) (models.LogEvent, bool) {
	m := nginxLineRe.FindStringSubmatch(line)
	if m == nil {
		return models.LogEvent{}, false
	}
	g := namedGroups(nginxLineRe, m)

	ts, err := time.Parse("02/Jan/2006:15:04:05 -0700", g["time"])
	if err != nil {
		ts = time.Now()
	}
	statusCode, _ := strconv.Atoi(g["status"])

	status := "success"
	if statusCode >= 400 {
		status = "failure"
	}

	ev := models.LogEvent{
		Source:     "nginx",
		Timestamp:  ts,
		IP:         g["ip"],
		Action:     "http_request",
		Status:     status,
		StatusCode: statusCode,
		Path:       g["path"],
		Method:     g["method"],
		UserAgent:  g["ua"],
		RawLine:    line,
	}
	return ev, true
}
