package parser

import (
	"regexp"
	"time"

	"soc-platform/internal/models"
)

// Linux auth.log lines look like:
// Jun 30 10:15:32 webserver01 sshd[1234]: Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2
// Jun 30 10:15:40 webserver01 sshd[1234]: Accepted password for root from 203.0.113.45 port 51235 ssh2
// Jun 30 10:16:01 webserver01 sshd[1234]: Invalid user test from 198.51.100.9 port 44321
var (
	authLineRe = regexp.MustCompile(
		`^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>\S+):\s+(?P<msg>.*)$`)

	failedPasswordRe  = regexp.MustCompile(`^Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port \d+`)
	acceptedPasswordRe = regexp.MustCompile(`^Accepted password for (?P<user>\S+) from (?P<ip>[\d.]+) port \d+`)
	invalidUserRe     = regexp.MustCompile(`^Invalid user (?P<user>\S+) from (?P<ip>[\d.]+) port \d+`)
)

// ParseAuthLine converts one raw auth.log line into a normalized LogEvent.
// Returns (event, true) on success, or (zero, false) if the line doesn't match
// any known pattern (e.g. unrelated sshd noise) so the caller can skip it.
func ParseAuthLine(line string, refYear int) (models.LogEvent, bool) {
	m := authLineRe.FindStringSubmatch(line)
	if m == nil {
		return models.LogEvent{}, false
	}
	groups := namedGroups(authLineRe, m)

	ts := parseSyslogTime(groups["month"], groups["day"], groups["time"], refYear)
	host := groups["host"]
	msg := groups["msg"]

	ev := models.LogEvent{
		Source:    "auth",
		Timestamp: ts,
		Host:      host,
		RawLine:   line,
	}

	switch {
	case failedPasswordRe.MatchString(msg):
		g := namedGroups(failedPasswordRe, failedPasswordRe.FindStringSubmatch(msg))
		ev.Action = "failed_password"
		ev.Status = "failure"
		ev.User = g["user"]
		ev.IP = g["ip"]
		return ev, true

	case acceptedPasswordRe.MatchString(msg):
		g := namedGroups(acceptedPasswordRe, acceptedPasswordRe.FindStringSubmatch(msg))
		ev.Action = "accepted_password"
		ev.Status = "success"
		ev.User = g["user"]
		ev.IP = g["ip"]
		return ev, true

	case invalidUserRe.MatchString(msg):
		g := namedGroups(invalidUserRe, invalidUserRe.FindStringSubmatch(msg))
		ev.Action = "invalid_user"
		ev.Status = "failure"
		ev.User = g["user"]
		ev.IP = g["ip"]
		return ev, true
	}

	return models.LogEvent{}, false
}

func namedGroups(re *regexp.Regexp, match []string) map[string]string {
	out := map[string]string{}
	if match == nil {
		return out
	}
	for i, name := range re.SubexpNames() {
		if i == 0 || name == "" {
			continue
		}
		out[name] = match[i]
	}
	return out
}

func parseSyslogTime(month, day, clock string, refYear int) time.Time {
	layout := "Jan 2 15:04:05 2006"
	str := month + " " + day + " " + clock + " " + itoa(refYear)
	t, err := time.Parse(layout, str)
	if err != nil {
		return time.Now()
	}
	return t
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
