"""
app.py
------
FastAPI application – AI Log-Based Intrusion Detection System (Mini IDS)

Endpoints:
  POST /upload-log  → upload & parse a log file
  POST /detect      → run anomaly detection on stored logs
  GET  /alerts      → return detected anomalies
  GET  /stats       → dashboard stats
  GET  /blacklist   → IP blacklist
  GET  /health      → liveness probe
  GET  /metrics     → Prometheus metrics
"""

import logging
import time
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import FastAPI, File, HTTPException, UploadFile, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from prometheus_client import Counter, Gauge, Histogram, generate_latest, CONTENT_TYPE_LATEST
from starlette.responses import Response

from app.log_parser import parse_log_text
from app.model import detect_anomalies, load_model, train_model
from app.database import (
    insert_logs, insert_anomalies,
    get_all_logs, get_all_anomalies,
    get_log_count, get_anomaly_count,
    get_blacklisted_ips, add_to_blacklist,
)

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s – %(message)s",
)
logger = logging.getLogger("ids")

# ── Prometheus metrics ────────────────────────────────────────────────────────
REQUEST_COUNT     = Counter("ids_http_requests_total",    "Total HTTP requests",           ["method", "endpoint"])
ANOMALY_COUNT     = Counter("ids_anomalies_total",        "Total anomalies detected")
LOG_UPLOAD_COUNT  = Counter("ids_logs_uploaded_total",    "Total log lines uploaded")
REQUEST_LATENCY   = Histogram("ids_request_latency_seconds", "Request latency",            ["endpoint"])
STORED_LOG_GAUGE  = Gauge("ids_stored_logs",              "Logs currently in DB")
STORED_ANOM_GAUGE = Gauge("ids_stored_anomalies",         "Anomalies currently in DB")

# ── Model (loaded once at startup) ────────────────────────────────────────────
_model = None

# ── Rate-limit tracking (in-memory, per IP) ───────────────────────────────────
_ip_window: dict[str, list[float]] = {}
RATE_LIMIT_WINDOW = 60   # seconds
RATE_LIMIT_MAX    = 100  # requests per window → flag as suspicious


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _model
    logger.info("Loading / initialising anomaly detection model …")
    _model = load_model()
    logger.info("Model ready. IDS is operational.")
    yield
    logger.info("IDS shutting down.")


# ── App factory ───────────────────────────────────────────────────────────────
app = FastAPI(
    title="AI Log-Based Intrusion Detection System",
    version="1.0.0",
    description="Detects suspicious activity in Apache/Nginx logs using Isolation Forest.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Middleware: request counter + latency ─────────────────────────────────────
@app.middleware("http")
async def metrics_middleware(request, call_next):
    endpoint = request.url.path
    method   = request.method
    REQUEST_COUNT.labels(method=method, endpoint=endpoint).inc()
    t0 = time.time()
    response = await call_next(request)
    REQUEST_LATENCY.labels(endpoint=endpoint).observe(time.time() - t0)
    return response


# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    return {"status": "ok", "model_loaded": _model is not None}


@app.get("/metrics")
async def metrics():
    """Prometheus scrape endpoint."""
    # Refresh gauges
    STORED_LOG_GAUGE.set(await get_log_count())
    STORED_ANOM_GAUGE.set(await get_anomaly_count())
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/upload-log", summary="Upload a log file for parsing")
async def upload_log(file: UploadFile = File(...)):
    """
    Accept an Apache/Nginx log file, parse every line, and store
    structured records in MongoDB.
    """
    if not file.filename:
        raise HTTPException(400, "No file provided.")

    raw = await file.read()
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception as e:
        raise HTTPException(400, f"Cannot decode file: {e}")

    parsed = parse_log_text(text)
    if not parsed:
        raise HTTPException(422, "No valid log lines found in the uploaded file.")

    ids = await insert_logs(parsed)
    LOG_UPLOAD_COUNT.inc(len(parsed))
    logger.info("Uploaded %d log lines from '%s'", len(parsed), file.filename)

    return {
        "message": "Log file parsed and stored.",
        "lines_parsed": len(parsed),
        "records_inserted": len(ids),
    }


@app.post("/detect", summary="Run anomaly detection on stored logs")
async def detect(retrain: bool = Query(False, description="Retrain model before detecting")):
    """
    Fetch all stored logs, run Isolation Forest, persist anomalies,
    and auto-blacklist high-frequency offenders.
    """
    global _model

    logs = await get_all_logs(limit=5000)
    if not logs:
        raise HTTPException(404, "No logs in database. Upload a log file first.")

    if retrain:
        logger.info("Retraining model on %d logs …", len(logs))
        _model = train_model(logs)

    anomalies = detect_anomalies(logs, _model)
    ids = await insert_anomalies(anomalies)
    ANOMALY_COUNT.inc(len(anomalies))

    # Auto-blacklist IPs with >= 3 anomaly hits
    from collections import Counter
    ip_hits = Counter(a["ip"] for a in anomalies)
    for ip, hits in ip_hits.items():
        if hits >= 3:
            await add_to_blacklist(ip, reason=f"{hits} anomalies detected")
            logger.warning("🔒 Blacklisted IP %s (%d anomalies)", ip, hits)

    return {
        "logs_analysed": len(logs),
        "anomalies_detected": len(anomalies),
        "records_stored": len(ids),
        "anomalies": anomalies[:50],   # preview first 50
    }


@app.get("/alerts", summary="Return all stored anomaly alerts")
async def alerts(limit: int = Query(100, le=1000)):
    """Retrieve detected anomalies from MongoDB."""
    data = await get_all_anomalies(limit=limit)
    return {
        "total": len(data),
        "alerts": data,
    }


@app.get("/stats", summary="Dashboard summary statistics")
async def stats():
    log_count  = await get_log_count()
    anom_count = await get_anomaly_count()
    blacklist  = await get_blacklisted_ips()

    anomalies = await get_all_anomalies(limit=1000)
    from collections import Counter
    top_ips = Counter(a["ip"] for a in anomalies).most_common(10)

    return {
        "total_logs": log_count,
        "total_anomalies": anom_count,
        "blacklisted_ips": len(blacklist),
        "top_suspicious_ips": [{"ip": ip, "count": c} for ip, c in top_ips],
    }


@app.get("/blacklist", summary="List blacklisted IPs")
async def blacklist():
    ips = await get_blacklisted_ips()
    return {"blacklisted_ips": ips, "count": len(ips)}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def dashboard():
    """Minimal built-in HTML dashboard."""
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Mini IDS Dashboard</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:'Segoe UI',sans-serif;background:#0f172a;color:#e2e8f0;min-height:100vh}
  header{background:#1e293b;padding:1.5rem 2rem;border-bottom:2px solid #7c3aed;
         display:flex;align-items:center;gap:1rem}
  header h1{font-size:1.5rem;color:#a78bfa}
  .badge{background:#7c3aed;color:#fff;padding:.2rem .6rem;border-radius:999px;font-size:.75rem}
  main{padding:2rem;max-width:1200px;margin:0 auto}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1rem;margin-bottom:2rem}
  .card{background:#1e293b;border-radius:.75rem;padding:1.5rem;border:1px solid #334155}
  .card h2{font-size:.85rem;color:#94a3b8;text-transform:uppercase;margin-bottom:.5rem}
  .card .val{font-size:2.5rem;font-weight:700;color:#a78bfa}
  table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:.75rem;overflow:hidden}
  th{background:#334155;padding:.75rem 1rem;text-align:left;font-size:.8rem;color:#94a3b8;text-transform:uppercase}
  td{padding:.7rem 1rem;border-top:1px solid #334155;font-size:.875rem}
  tr:hover td{background:#0f172a}
  .badge-warn{background:#dc2626;color:#fff;padding:.15rem .5rem;border-radius:.25rem;font-size:.75rem}
  .badge-ok{background:#16a34a;color:#fff;padding:.15rem .5rem;border-radius:.25rem;font-size:.75rem}
  button{background:#7c3aed;color:#fff;border:none;padding:.6rem 1.4rem;border-radius:.5rem;
         cursor:pointer;font-size:.9rem;transition:.2s}
  button:hover{background:#6d28d9}
  .actions{display:flex;gap:.75rem;margin-bottom:1.5rem;flex-wrap:wrap}
  #status{margin-top:.5rem;color:#94a3b8;font-size:.85rem;min-height:1.2rem}
  h3{font-size:1rem;margin-bottom:.75rem;color:#cbd5e1}
</style>
</head>
<body>
<header>
  <span style="font-size:1.8rem">🛡️</span>
  <h1>AI Log-Based Intrusion Detection System</h1>
  <span class="badge">Live</span>
</header>
<main>
  <div class="cards">
    <div class="card"><h2>Total Logs</h2><div class="val" id="totalLogs">–</div></div>
    <div class="card"><h2>Anomalies</h2><div class="val" id="totalAnomaly">–</div></div>
    <div class="card"><h2>Blacklisted IPs</h2><div class="val" id="blacklisted">–</div></div>
  </div>

  <div class="actions">
    <button onclick="uploadSample()">⬆ Upload Sample Log</button>
    <button onclick="runDetect()">🔍 Run Detection</button>
    <button onclick="loadAlerts()">🚨 Refresh Alerts</button>
  </div>
  <div id="status"></div>

  <h3>🚨 Latest Alerts</h3>
  <div style="overflow-x:auto">
  <table id="alertTable">
    <thead><tr><th>IP</th><th>Timestamp</th><th>Method</th><th>Path</th>
    <th>Status</th><th>Score</th><th>Reason</th></tr></thead>
    <tbody id="alertBody"><tr><td colspan="7" style="text-align:center;color:#64748b">
    No alerts loaded yet.</td></tr></tbody>
  </table>
  </div>
</main>

<input type="file" id="fileInput" accept=".log,.txt" style="display:none"
       onchange="doUpload(this)">

<script>
const api = '';
const status = id => document.getElementById('status').textContent = id;

async function loadStats() {
  const r = await fetch(api+'/stats').then(r=>r.json());
  document.getElementById('totalLogs').textContent    = r.total_logs;
  document.getElementById('totalAnomaly').textContent = r.total_anomalies;
  document.getElementById('blacklisted').textContent  = r.blacklisted_ips;
}

async function loadAlerts() {
  status('Loading alerts…');
  const r = await fetch(api+'/alerts?limit=50').then(r=>r.json());
  const tbody = document.getElementById('alertBody');
  if (!r.alerts.length) {
    tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:#64748b">No alerts found.</td></tr>';
    status('No alerts.'); return;
  }
  tbody.innerHTML = r.alerts.map(a=>`<tr>
    <td>${a.ip}</td><td>${a.timestamp||''}</td>
    <td><span class="badge-ok">${a.method||'?'}</span></td>
    <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis">${a.path||''}</td>
    <td><span class="badge-warn">${a.status}</span></td>
    <td>${a.anomaly_score}</td>
    <td style="color:#fbbf24;font-size:.8rem">${a.anomaly_reason||''}</td>
  </tr>`).join('');
  status(`Showing ${r.alerts.length} of ${r.total} alerts.`);
  loadStats();
}

function uploadSample() { document.getElementById('fileInput').click(); }

async function doUpload(input) {
  if (!input.files.length) return;
  const fd = new FormData(); fd.append('file', input.files[0]);
  status('Uploading…');
  const r = await fetch(api+'/upload-log',{method:'POST',body:fd}).then(r=>r.json());
  status(`✅ Uploaded: ${r.lines_parsed} lines parsed, ${r.records_inserted} stored.`);
  input.value='';
  loadStats();
}

async function runDetect() {
  status('Running anomaly detection…');
  const r = await fetch(api+'/detect',{method:'POST'}).then(r=>r.json());
  status(`🚨 Detection complete: ${r.anomalies_detected} anomalies in ${r.logs_analysed} logs.`);
  loadAlerts();
}

loadStats();
loadAlerts();
setInterval(loadStats, 15000);
</script>
</body>
</html>"""
