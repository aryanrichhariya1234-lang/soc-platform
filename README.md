# Cloud Security Monitoring & Detection Platform

A mini SOC (Security Operations Center) that ingests Linux auth logs and Nginx
access logs, normalizes them into Postgres, runs detection rules against the
event stream, and surfaces alerts through both a built-in web dashboard and
Grafana.

## Architecture

```
 auth.log ───┐
             ├──► Go tailer ──► parser ──► Postgres (log_events)
access.log ──┘                                  │
                                                  ▼
                                         Detection engine (ticker, 15s)
                                                  │
                                    ┌─────────────┼──────────────┐
                                    ▼             ▼              ▼
                              alerts table   email (SMTP)   dashboard / Grafana
```

- **Go backend** (`cmd/server`, `internal/*`) — tails log files, parses them,
  writes normalized events to Postgres, runs detection rules on a timer, fires
  alerts (DB + optional email), and serves a JSON API + built-in dashboard.
- **Postgres** — stores `log_events`, `alerts`, plus small bookkeeping tables
  for file offsets (`ingest_state`) and alert deduplication
  (`alert_suppression`).
- **Grafana** — provisioned automatically with a Postgres datasource and a
  pre-built dashboard (pie chart of alert severities, alerts-over-time,
  top offending IPs, HTTP status distribution, recent alerts table).
- **Built-in dashboard** — served by the Go binary itself at `/`, no separate
  frontend build step required. Useful if you don't want to stand up Grafana.

## Detection rules implemented

| Rule | What it catches |
|---|---|
| `brute_force_ssh` | ≥5 failed SSH logins from one IP within 5 minutes |
| `repeated_failed_login` | ≥4 failed logins against one username within 10 minutes (catches distributed attacks against a single account) |
| `impossible_travel` | Same user successfully logging in from two IPs whose simulated geo-distance/time-gap implies >900 km/h travel |
| `suspicious_ip_scanning` | ≥3 requests to sensitive paths (`/wp-login.php`, `/.env`, `/admin`, `/.git`, `/phpmyadmin`) or 404s from one IP within 10 minutes |

All thresholds live in `internal/detect/engine.go` (`DefaultConfig()`) and are
easy to tune. Each rule is deduplicated for 5 minutes so a single attack burst
doesn't spam dozens of identical alerts.

> **Note on impossible travel:** there's no real GeoIP database wired in. The
> "distance" between two public IPs is derived from a deterministic hash so
> the behavior is consistent and demoable without external dependencies or
> API keys. Private/internal IP pairs (e.g. two `10.0.0.x` addresses on the
> same office network) are explicitly excluded from this rule — they're
> never geographically meaningful, and including them caused false positives
> for ordinary background traffic. Swapping in a real GeoIP lookup (e.g.
> MaxMind GeoLite2) for the public-IP case is a clean follow-up — see
> `simulatedDistanceKm()` and `isPrivateIP()` in `engine.go`.

## Quick start

### 1. Generate sample logs (attack scenarios included)

```bash
python3 scripts/generate_sample_logs.py
```

This writes `sample-logs/auth.log` and `sample-logs/access.log` containing:
- normal background SSH logins and HTTP traffic
- a brute-force SSH burst from one IP (12 failed attempts)
- a distributed credential attack against the `admin` account from 3 IPs
- an impossible-travel scenario for user `alice`
- a vulnerability-scanning burst (wp-login, .env, admin, .git, phpmyadmin)

Re-run with `--append` any time to inject a fresh attack burst into a running
system for a live demo.

### 2. Start everything

```bash
docker compose up --build
```

This brings up Postgres, the Go SOC server, and Grafana. The server waits for
Postgres to be healthy and creates its schema automatically on first boot.

### 3. View results

- **Built-in dashboard:** http://localhost:8080
- **Grafana:** http://localhost:3000 (login `admin` / `admin`, or just browse
  anonymously — anonymous viewer access is enabled by default) → the "SOC -
  Security Monitoring" dashboard is pre-loaded.
- **JSON API:**
  - `GET /api/stats` — event/alert counts for the last 24h
  - `GET /api/alerts?limit=50` — recent alerts
  - `GET /api/alerts/summary` — alert counts by severity
  - `GET /api/reports/csv` — download a CSV alert report
  - `GET /api/reports/json` — download a JSON alert report
  - `GET /api/health` — health check

Within ~15-30 seconds of startup you should see alerts appear for the brute
force, repeated-failed-login, impossible-travel, and scanning scenarios baked
into the sample logs.

### 4. Email alerts (optional)

Disabled by default. To enable, edit the `soc-server` environment block in
`docker-compose.yml`:

```yaml
SMTP_ENABLED: "true"
SMTP_HOST: "smtp.gmail.com"
SMTP_PORT: "587"
SMTP_USER: "you@gmail.com"
SMTP_PASSWORD: "your-app-password"
SMTP_FROM: "you@gmail.com"
ALERT_EMAIL_TO: "you@gmail.com"
ALERT_MIN_SEVERITY: "medium"   # low | medium | high | critical
```

Uses Go's standard `net/smtp` — no external mail library needed. Works with
Gmail app passwords, SES SMTP credentials, Mailtrap, or any standard SMTP
relay.

## Running locally without Docker

```bash
# Postgres needs to be reachable; either run it via docker or locally.
export DATABASE_URL="postgres://soc:soc@localhost:5432/soc?sslmode=disable"
export AUTH_LOG_PATH="$(pwd)/sample-logs/auth.log"
export NGINX_LOG_PATH="$(pwd)/sample-logs/access.log"
go run ./cmd/server
```

## Project layout

```
cmd/server/main.go         entrypoint — wires tailer, detection engine, API server
internal/models/           shared structs (LogEvent, Alert)
internal/db/               Postgres connection, schema migration, queries
internal/parser/           auth.log and nginx access.log parsers + file tailer
internal/detect/           detection rule engine (brute force, impossible travel, etc.)
internal/alert/            email notifier + CSV/JSON report export
internal/api/              HTTP handlers + built-in dashboard HTML
scripts/generate_sample_logs.py   sample log + attack scenario generator
grafana/provisioning/      auto-provisioned datasource + dashboard
sample-logs/                generated log files (gitignored contents, dir kept)
```

## Testing

```bash
go test ./...
```

Includes parser unit tests covering failed/accepted SSH logins and nginx
access log lines (both 2xx and 4xx).

## Extending this project

Ideas if you want to take this further for a portfolio writeup:
- Swap the simulated geo-distance for a real GeoIP database (MaxMind
  GeoLite2) for genuine impossible-travel detection.
- Add a `users` table and basic auth/RBAC for the dashboard.
- Add a Slack/Discord webhook notifier alongside email (same pattern as
  `internal/alert/email.go`).
- Add rate-limiting/auto-block suggestions (e.g. emit `iptables` or
  cloud security-group rules for IPs that trip `brute_force_ssh`).
- Replace polling-based file tailing with `fsnotify` for lower latency.
- Add Elasticsearch + Kibana as an alternative visualization backend instead
  of/alongside Grafana (the schema in `internal/db/db.go` would need an
  Elasticsearch index template equivalent).
