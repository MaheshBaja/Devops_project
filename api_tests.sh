# AI Mini IDS – API Testing Examples
# =====================================
# Run these curl commands against a running instance.
# Replace BASE_URL with your actual host (default: http://localhost:8000)

BASE_URL="http://localhost:8000"

# ─────────────────────────────────────────────────────────────────────────────
# 1. Health check
# ─────────────────────────────────────────────────────────────────────────────
curl -s "$BASE_URL/health" | python3 -m json.tool

# Expected:
# {
#   "status": "ok",
#   "model_loaded": true
# }


# ─────────────────────────────────────────────────────────────────────────────
# 2. Upload sample log file
# ─────────────────────────────────────────────────────────────────────────────
curl -s -X POST "$BASE_URL/upload-log" \
     -F "file=@sample_logs/access.log" | python3 -m json.tool

# Expected:
# {
#   "message": "Log file parsed and stored.",
#   "lines_parsed": 48,
#   "records_inserted": 48
# }


# ─────────────────────────────────────────────────────────────────────────────
# 3. Run anomaly detection (uses existing model)
# ─────────────────────────────────────────────────────────────────────────────
curl -s -X POST "$BASE_URL/detect" | python3 -m json.tool

# ─────────────────────────────────────────────────────────────────────────────
# 4. Run detection WITH model retraining
# ─────────────────────────────────────────────────────────────────────────────
curl -s -X POST "$BASE_URL/detect?retrain=true" | python3 -m json.tool


# ─────────────────────────────────────────────────────────────────────────────
# 5. Get all alerts (default limit 100)
# ─────────────────────────────────────────────────────────────────────────────
curl -s "$BASE_URL/alerts" | python3 -m json.tool

# With custom limit:
curl -s "$BASE_URL/alerts?limit=10" | python3 -m json.tool


# ─────────────────────────────────────────────────────────────────────────────
# 6. Dashboard stats
# ─────────────────────────────────────────────────────────────────────────────
curl -s "$BASE_URL/stats" | python3 -m json.tool

# Expected:
# {
#   "total_logs": 48,
#   "total_anomalies": 7,
#   "blacklisted_ips": 2,
#   "top_suspicious_ips": [
#     {"ip": "203.0.113.99", "count": 5},
#     {"ip": "198.51.100.1",  "count": 2}
#   ]
# }


# ─────────────────────────────────────────────────────────────────────────────
# 7. Get blacklisted IPs
# ─────────────────────────────────────────────────────────────────────────────
curl -s "$BASE_URL/blacklist" | python3 -m json.tool


# ─────────────────────────────────────────────────────────────────────────────
# 8. Prometheus metrics scrape
# ─────────────────────────────────────────────────────────────────────────────
curl -s "$BASE_URL/metrics"


# ─────────────────────────────────────────────────────────────────────────────
# Full end-to-end pipeline (one-liner)
# ─────────────────────────────────────────────────────────────────────────────
echo "=== Uploading logs ===" && \
curl -s -X POST "$BASE_URL/upload-log" -F "file=@sample_logs/access.log" | python3 -m json.tool && \
echo "=== Running detection ===" && \
curl -s -X POST "$BASE_URL/detect" | python3 -m json.tool && \
echo "=== Fetching alerts ===" && \
curl -s "$BASE_URL/alerts?limit=5" | python3 -m json.tool && \
echo "=== Stats ===" && \
curl -s "$BASE_URL/stats" | python3 -m json.tool
