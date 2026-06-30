package api

import "net/http"

const dashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SOC Dashboard</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#c9d1d9; --muted:#8b949e;
          --crit:#f85149; --high:#ff9d42; --med:#e3b341; --low:#58a6ff; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--text); font-family: -apple-system, Segoe UI, Roboto, sans-serif; }
  header { padding: 20px 30px; border-bottom: 1px solid var(--border); display:flex; justify-content:space-between; align-items:center; }
  header h1 { margin:0; font-size: 20px; }
  header .sub { color: var(--muted); font-size: 13px; }
  .container { padding: 24px 30px; }
  .stats { display:grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 24px; }
  .stat-card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }
  .stat-card .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
  .stat-card .value { font-size: 28px; font-weight: 600; margin-top: 6px; }
  .panel { background: var(--card); border: 1px solid var(--border); border-radius: 8px; }
  .panel h2 { margin:0; padding: 14px 18px; border-bottom: 1px solid var(--border); font-size: 15px; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 10px 18px; font-size: 13px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 500; text-transform: uppercase; font-size: 11px; }
  tr:last-child td { border-bottom: none; }
  .badge { padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; text-transform: uppercase; }
  .badge.critical { background: rgba(248,81,73,.15); color: var(--crit); }
  .badge.high { background: rgba(255,157,66,.15); color: var(--high); }
  .badge.medium { background: rgba(227,179,65,.15); color: var(--med); }
  .badge.low { background: rgba(88,166,255,.15); color: var(--low); }
  .actions { display:flex; gap: 10px; }
  .btn { background: var(--card); border: 1px solid var(--border); color: var(--text); padding: 6px 14px;
         border-radius: 6px; cursor: pointer; font-size: 13px; text-decoration:none; }
  .btn:hover { border-color: #58a6ff; }
  .empty { padding: 30px; text-align:center; color: var(--muted); }
</style>
</head>
<body>
<header>
  <div>
    <h1>🛡 SOC Dashboard</h1>
    <div class="sub">Cloud Security Monitoring &amp; Detection Platform</div>
  </div>
  <div class="actions">
    <a class="btn" href="/api/reports/csv">Export CSV</a>
    <a class="btn" href="/api/reports/json">Export JSON</a>
  </div>
</header>
<div class="container">
  <div class="stats" id="stats"></div>
  <div class="panel">
    <h2>Recent Alerts (last 24h)</h2>
    <div id="alerts-body"></div>
  </div>
</div>

<script>
async function load() {
  const [stats, alerts] = await Promise.all([
    fetch('/api/stats').then(r => r.json()),
    fetch('/api/alerts?limit=50').then(r => r.json())
  ]);

  document.getElementById('stats').innerHTML =
    '<div class="stat-card"><div class="label">Total Events (24h)</div><div class="value">' + (stats.total_events||0) + '</div></div>' +
    '<div class="stat-card"><div class="label">Failed Logins</div><div class="value">' + (stats.failed_logins||0) + '</div></div>' +
    '<div class="stat-card"><div class="label">Unique IPs</div><div class="value">' + (stats.unique_ips||0) + '</div></div>' +
    '<div class="stat-card"><div class="label">Alerts Raised</div><div class="value">' + (stats.total_alerts||0) + '</div></div>';

  const body = document.getElementById('alerts-body');
  if (!alerts || alerts.length === 0) {
    body.innerHTML = '<div class="empty">No alerts yet. Once logs are ingested, detections will appear here.</div>';
    return;
  }
  let rows = alerts.map(function(a) {
    return '<tr>' +
      '<td>' + new Date(a.created_at).toLocaleString() + '</td>' +
      '<td><span class="badge ' + a.severity + '">' + a.severity + '</span></td>' +
      '<td>' + a.rule_name + '</td>' +
      '<td>' + a.title + '</td>' +
      '<td>' + (a.ip || '') + '</td>' +
      '<td>' + (a.user || '') + '</td>' +
      '<td>' + (a.count || '') + '</td>' +
    '</tr>';
  }).join('');
  body.innerHTML = '<table>' +
    '<thead><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Title</th><th>IP</th><th>User</th><th>Count</th></tr></thead>' +
    '<tbody>' + rows + '</tbody>' +
  '</table>';
}
load();
setInterval(load, 10000);
</script>
</body>
</html>`

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html")
	w.Write([]byte(dashboardHTML))
}
