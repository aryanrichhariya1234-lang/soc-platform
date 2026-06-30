package detect

import (
	"database/sql"
	"fmt"
	"log"
	"net"
	"time"

	"soc-platform/internal/db"
	"soc-platform/internal/models"
)

// Config holds tunable thresholds for each rule, read from environment/config
// so people can tighten or loosen detection without touching code.
type Config struct {
	BruteForceThreshold   int           // failed logins from one IP to trigger
	BruteForceWindow      time.Duration
	RepeatedFailThreshold int           // failed logins against one user to trigger
	RepeatedFailWindow    time.Duration
	ImpossibleTravelKmh   float64       // speed threshold that's physically implausible
	SuppressionCooldown   time.Duration // don't refire the same alert within this window
	SuspiciousPathHits    int           // requests to sensitive paths from one IP to trigger
}

func DefaultConfig() Config {
	return Config{
		BruteForceThreshold:   5,
		BruteForceWindow:      5 * time.Minute,
		RepeatedFailThreshold: 4,
		RepeatedFailWindow:    10 * time.Minute,
		ImpossibleTravelKmh:   900, // faster than a commercial jet
		SuppressionCooldown:   5 * time.Minute,
		SuspiciousPathHits:    3,
	}
}

// Engine runs all detection rules on a periodic basis against recent log_events.
type Engine struct {
	db     *sql.DB
	cfg    Config
	notify func(models.Alert)
}

func NewEngine(dbConn *sql.DB, cfg Config, notify func(models.Alert)) *Engine {
	return &Engine{db: dbConn, cfg: cfg, notify: notify}
}

// Run executes all rules once. Call this on a ticker from main.go.
func (e *Engine) Run() {
	if err := e.detectBruteForce(); err != nil {
		log.Printf("detect bruteforce error: %v", err)
	}
	if err := e.detectRepeatedFailedLogins(); err != nil {
		log.Printf("detect repeated-fail error: %v", err)
	}
	if err := e.detectImpossibleTravel(); err != nil {
		log.Printf("detect impossible-travel error: %v", err)
	}
	if err := e.detectSuspiciousIPs(); err != nil {
		log.Printf("detect suspicious-ip error: %v", err)
	}
}

func (e *Engine) fire(a models.Alert, dedupeKey string) {
	suppressed, err := db.ShouldSuppress(e.db, a.RuleName, dedupeKey, e.cfg.SuppressionCooldown)
	if err != nil {
		log.Printf("suppression check error: %v", err)
	}
	if suppressed {
		return
	}
	a.CreatedAt = time.Now()
	id, err := db.InsertAlert(e.db, a)
	if err != nil {
		log.Printf("insert alert error: %v", err)
		return
	}
	a.ID = id
	_ = db.MarkFired(e.db, a.RuleName, dedupeKey)
	if e.notify != nil {
		e.notify(a)
	}
}

// detectBruteForce flags any IP with >= threshold failed SSH logins within the window,
// regardless of which username was targeted (classic credential-stuffing / brute force).
func (e *Engine) detectBruteForce() error {
	rows, err := e.db.Query(`
		SELECT ip, COUNT(*) AS cnt, COUNT(DISTINCT user_name) AS distinct_users
		FROM log_events
		WHERE source='auth' AND status='failure' AND timestamp > now() - $1::interval
		GROUP BY ip
		HAVING COUNT(*) >= $2`,
		intervalLiteral(e.cfg.BruteForceWindow), e.cfg.BruteForceThreshold)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var ip string
		var cnt, distinctUsers int
		if err := rows.Scan(&ip, &cnt, &distinctUsers); err != nil {
			return err
		}
		sev := "high"
		if cnt >= e.cfg.BruteForceThreshold*3 {
			sev = "critical"
		}
		e.fire(models.Alert{
			RuleName:    "brute_force_ssh",
			Severity:    sev,
			Title:       fmt.Sprintf("Brute-force SSH attack from %s", ip),
			Description: fmt.Sprintf("%d failed login attempts against %d distinct usernames from %s in the last %s", cnt, distinctUsers, ip, e.cfg.BruteForceWindow),
			IP:          ip,
			Count:       cnt,
		}, ip)
	}
	return nil
}

// detectRepeatedFailedLogins flags a single username being targeted repeatedly,
// which is distinct from brute-force-by-IP: this catches distributed attacks against
// one account (e.g. many IPs all trying "admin"), which the IP-based rule would miss.
func (e *Engine) detectRepeatedFailedLogins() error {
	rows, err := e.db.Query(`
		SELECT user_name, COUNT(*) AS cnt, COUNT(DISTINCT ip) AS distinct_ips
		FROM log_events
		WHERE source='auth' AND status='failure' AND timestamp > now() - $1::interval AND user_name IS NOT NULL AND user_name != ''
		GROUP BY user_name
		HAVING COUNT(*) >= $2`,
		intervalLiteral(e.cfg.RepeatedFailWindow), e.cfg.RepeatedFailThreshold)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var user string
		var cnt, distinctIPs int
		if err := rows.Scan(&user, &cnt, &distinctIPs); err != nil {
			return err
		}
		sev := "medium"
		if distinctIPs >= 3 {
			sev = "high" // same account hit from multiple IPs looks like a targeted/coordinated attack
		}
		e.fire(models.Alert{
			RuleName:    "repeated_failed_login",
			Severity:    sev,
			Title:       fmt.Sprintf("Repeated failed logins for user '%s'", user),
			Description: fmt.Sprintf("%d failed attempts for user '%s' from %d distinct IP(s) in the last %s", cnt, user, distinctIPs, e.cfg.RepeatedFailWindow),
			User:        user,
			Count:       cnt,
		}, user)
	}
	return nil
}

// detectImpossibleTravel flags successful logins for the same user from two IPs whose
// implied geo-distance/time gap requires faster-than-physically-possible travel.
// Since this project has no real GeoIP database wired in, we simulate distance using
// a deterministic hash-based pseudo-geo function so behavior is consistent and demoable.
func (e *Engine) detectImpossibleTravel() error {
	rows, err := e.db.Query(`
		SELECT user_name, ip, timestamp FROM log_events
		WHERE source='auth' AND status='success' AND timestamp > now() - interval '24 hours'
		AND user_name IS NOT NULL AND user_name != ''
		ORDER BY user_name, timestamp ASC`)
	if err != nil {
		return err
	}
	defer rows.Close()

	type login struct {
		ip string
		ts time.Time
	}
	byUser := map[string][]login{}
	for rows.Next() {
		var user, ip string
		var ts time.Time
		if err := rows.Scan(&user, &ip, &ts); err != nil {
			return err
		}
		byUser[user] = append(byUser[user], login{ip, ts})
	}

	for user, logins := range byUser {
		for i := 1; i < len(logins); i++ {
			prev, cur := logins[i-1], logins[i]
			if prev.ip == cur.ip {
				continue
			}
			// Two private/internal IPs (e.g. two machines on the same office LAN)
			// are never "far apart" in any real geographic sense, regardless of what
			// a naive hash would say. Skip these pairs entirely rather than let the
			// simulated distance function invent a fake continent-hop.
			if isPrivateIP(prev.ip) && isPrivateIP(cur.ip) {
				continue
			}
			distKm := simulatedDistanceKm(prev.ip, cur.ip)
			hours := cur.ts.Sub(prev.ts).Hours()
			// Guard against div-by-near-zero inflating speed for logins seconds apart;
			// anything under 30 seconds is too close together to be a meaningful
			// "two separate sessions" comparison anyway.
			if hours <= (30.0 / 3600.0) {
				continue
			}
			speed := distKm / hours
			if speed > e.cfg.ImpossibleTravelKmh {
				e.fire(models.Alert{
					RuleName: "impossible_travel",
					Severity: "high",
					Title:    fmt.Sprintf("Impossible travel detected for user '%s'", user),
					Description: fmt.Sprintf(
						"User '%s' logged in from %s then from %s only %.1f minutes later, implying ~%.0f km/h travel speed (simulated geo distance: %.0f km)",
						user, prev.ip, cur.ip, cur.ts.Sub(prev.ts).Minutes(), speed, distKm),
					User:     user,
					IP:       cur.ip,
					Metadata: fmt.Sprintf(`{"prev_ip":"%s","cur_ip":"%s","speed_kmh":%.0f}`, prev.ip, cur.ip, speed),
				}, user+":"+prev.ip+">"+cur.ip)
			}
		}
	}
	return nil
}

// detectSuspiciousIPs flags IPs hitting sensitive nginx paths (admin panels, .env, wp-login)
// repeatedly, a classic recon/scanning signature distinct from plain brute force.
func (e *Engine) detectSuspiciousIPs() error {
	rows, err := e.db.Query(`
		SELECT ip, COUNT(*) AS cnt, COUNT(DISTINCT path) AS distinct_paths
		FROM log_events
		WHERE source='nginx'
		AND (path ILIKE '%wp-login%' OR path ILIKE '%.env%' OR path ILIKE '%admin%' OR path ILIKE '%.git%' OR path ILIKE '%phpmyadmin%' OR status_code = 404)
		AND timestamp > now() - interval '10 minutes'
		GROUP BY ip
		HAVING COUNT(*) >= $1`, e.cfg.SuspiciousPathHits)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var ip string
		var cnt, distinctPaths int
		if err := rows.Scan(&ip, &cnt, &distinctPaths); err != nil {
			return err
		}
		e.fire(models.Alert{
			RuleName:    "suspicious_ip_scanning",
			Severity:    "medium",
			Title:       fmt.Sprintf("Suspicious scanning activity from %s", ip),
			Description: fmt.Sprintf("%s made %d requests to sensitive/non-existent paths (%d distinct paths) in the last 10 minutes, consistent with vulnerability scanning or recon", ip, cnt, distinctPaths),
			IP:          ip,
			Count:       cnt,
		}, ip)
	}
	return nil
}

// isPrivateIP returns true for RFC1918 private ranges and loopback, which is
// what office/internal traffic uses in these sample logs. Real public IPs from
// actual attackers will never match this.
func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	privateBlocks := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
	}
	for _, block := range privateBlocks {
		_, cidr, err := net.ParseCIDR(block)
		if err != nil {
			continue
		}
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

func intervalLiteral(d time.Duration) string {
	mins := int(d.Minutes())
	if mins < 1 {
		mins = 1
	}
	return fmt.Sprintf("%d minutes", mins)
}

// simulatedDistanceKm deterministically derives a "distance" between two IPs using
// a simple hash, so impossible-travel detection is demoable without a real GeoIP DB.
// Same IP pair always yields the same distance, and the function is documented as
// simulated in every alert it produces.
func simulatedDistanceKm(ipA, ipB string) float64 {
	h := func(s string) uint32 {
		var hash uint32 = 2166136261
		for _, c := range s {
			hash ^= uint32(c)
			hash *= 16777619
		}
		return hash
	}
	combined := h(ipA) ^ h(ipB)
	// Map hash to a distance between 500km and 16000km (roughly NYC-to-Tokyo scale).
	return 500 + float64(combined%15500)
}
