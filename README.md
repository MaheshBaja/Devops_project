# 🛡️ AI Log-Based Intrusion Detection System (Mini IDS)

A production-ready, AI-powered Intrusion Detection System that analyses Apache/Nginx access logs using **Isolation Forest** machine learning to detect anomalies and suspicious activity in real time.

---

## 📐 Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        Browser / Client                      │
└─────────────────┬───────────────────────────────────────────┘
                  │ HTTP
┌─────────────────▼───────────────────────────────────────────┐
│              FastAPI (port 8000)                             │
│  /upload-log  /detect  /alerts  /stats  /blacklist          │
│  /health      /metrics (Prometheus)                         │
└──────┬──────────────────────────┬───────────────────────────┘
       │                          │
┌──────▼──────┐          ┌────────▼────────┐
│  log_parser │          │   model.py      │
│  (regex)    │          │ IsolationForest │
└──────┬──────┘          └────────┬────────┘
       │                          │
┌──────▼──────────────────────────▼────────┐
│              MongoDB (port 27017)        │
│   collections: logs · anomalies · blacklist │
└──────────────────────────────────────────┘
       │
┌──────▼──────────────────────────────────┐
│  Prometheus (9090)  +  Grafana (3000)   │
└─────────────────────────────────────────┘
```

---

## 📁 Project Structure

```
ai-ids/
├── app/
│   ├── __init__.py
│   ├── app.py           ← FastAPI app (all routes + middleware)
│   ├── log_parser.py    ← Apache/Nginx log regex parser
│   ├── model.py         ← Isolation Forest training & detection
│   └── database.py      ← MongoDB async helpers (Motor)
├── tests/
│   ├── conftest.py
│   └── test_ids.py      ← pytest unit tests
├── grafana/
│   ├── dashboards/
│   │   └── ids_dashboard.json
│   └── provisioning/
│       ├── datasources/prometheus.yml
│       └── dashboards/dashboards.yml
├── sample_logs/
│   └── access.log       ← demo log with normal + attack traffic
├── .github/
│   └── workflows/
│       └── ci.yml       ← GitHub Actions pipeline
├── Dockerfile
├── docker-compose.yml
├── prometheus.yml
├── requirements.txt
└── README.md
```

---

## 🚀 Quick Start (Local – Docker Compose)

### Prerequisites
- Docker ≥ 24
- Docker Compose ≥ 2.24
- Git

### 1. Clone the repo
```bash
git clone https://github.com/YOUR_USERNAME/ai-mini-ids.git
cd ai-mini-ids
```

### 2. Start all services
```bash
docker compose up --build -d
```

### 3. Verify everything is running
```bash
docker compose ps
# app, mongo, prometheus, grafana should all be "running"
```

### 4. Open the dashboard
| Service    | URL                        | Credentials        |
|------------|----------------------------|--------------------|
| IDS UI     | http://localhost:8000      | –                  |
| API Docs   | http://localhost:8000/docs | –                  |
| Prometheus | http://localhost:9090      | –                  |
| Grafana    | http://localhost:3000      | admin / admin      |

---

## 🧪 API Usage

### Upload a log file
```bash
curl -X POST http://localhost:8000/upload-log \
     -F "file=@sample_logs/access.log"
```
**Response:**
```json
{
  "message": "Log file parsed and stored.",
  "lines_parsed": 48,
  "records_inserted": 48
}
```

---

### Run anomaly detection
```bash
curl -X POST http://localhost:8000/detect
```
**Response:**
```json
{
  "logs_analysed": 48,
  "anomalies_detected": 7,
  "records_stored": 7,
  "anomalies": [
    {
      "ip": "203.0.113.99",
      "timestamp": "2024-04-10T02:01:01+00:00",
      "method": "GET",
      "path": "/.env",
      "status": 200,
      "anomaly_score": -0.1523,
      "anomaly_reason": "off-hours request (hour=2); high request frequency (10 reqs)"
    }
  ]
}
```

> Add `?retrain=true` to re-train the model before detecting:
> ```bash
> curl -X POST "http://localhost:8000/detect?retrain=true"
> ```

---

### Get all alerts
```bash
curl http://localhost:8000/alerts
curl "http://localhost:8000/alerts?limit=20"
```

---

### Dashboard stats
```bash
curl http://localhost:8000/stats
```
```json
{
  "total_logs": 48,
  "total_anomalies": 7,
  "blacklisted_ips": 2,
  "top_suspicious_ips": [
    {"ip": "203.0.113.99", "count": 5},
    {"ip": "198.51.100.1",  "count": 2}
  ]
}
```

---

### Blacklist
```bash
curl http://localhost:8000/blacklist
```

---

### Health check
```bash
curl http://localhost:8000/health
# {"status":"ok","model_loaded":true}
```

---

### Prometheus metrics
```bash
curl http://localhost:8000/metrics
```

---

## 🧬 ML Model Details

| Parameter       | Value                |
|-----------------|----------------------|
| Algorithm       | Isolation Forest     |
| Library         | scikit-learn 1.5     |
| Contamination   | 10% (configurable)   |
| Features        | 6 (see below)        |
| Persistence     | pickle (model.pkl)   |

**Features used:**
| Feature            | Description                         |
|--------------------|-------------------------------------|
| `status_class`     | HTTP status ÷ 100 (1–5)             |
| `is_error`         | 1 if status ≥ 400                   |
| `request_size`     | Response bytes (capped at 1 MB)     |
| `hour`             | Hour of day (0–23)                  |
| `day_of_week`      | 0 = Monday … 6 = Sunday             |
| `ip_request_count` | Frequency of this IP in the batch   |

**Anomaly reasons detected:**
- Off-hours traffic (before 06:00 or after 22:00)
- Server errors (5xx)
- Client errors (4xx) combined with other signals
- High request frequency from a single IP (rate limiting)
- Unusually large responses (data exfiltration)
- Statistical outliers (Isolation Forest score)

---

## 🔧 Configuration

All settings are controlled via environment variables (set in `docker-compose.yml`):

| Variable           | Default                    | Description                    |
|--------------------|----------------------------|--------------------------------|
| `MONGO_URI`        | `mongodb://mongo:27017`    | MongoDB connection string      |
| `MONGO_DB`         | `ids_db`                   | Database name                  |
| `MODEL_PATH`       | `/app/models/model.pkl`    | Where the model is saved       |
| `IDS_CONTAMINATION`| `0.1`                      | Expected anomaly fraction (0–1)|

---

## 🐳 Docker Commands

```bash
# Build only
docker compose build

# Start in foreground (see logs)
docker compose up

# Start in background
docker compose up -d

# View app logs
docker compose logs -f app

# Stop everything
docker compose down

# Stop and remove volumes (wipe data)
docker compose down -v

# Rebuild after code changes
docker compose up --build -d app
```

---

## ☁️ AWS EC2 Deployment (Step-by-Step)

### Step 1 – Launch EC2 Instance
1. Go to **AWS Console → EC2 → Launch Instance**
2. Choose **Ubuntu Server 24.04 LTS**
3. Instance type: **t3.small** (minimum) or **t3.medium** (recommended)
4. Storage: **20 GB gp3**
5. Security Group – open inbound ports:
   | Port | Protocol | Source    | Purpose         |
   |------|----------|-----------|-----------------|
   | 22   | TCP      | Your IP   | SSH             |
   | 8000 | TCP      | 0.0.0.0/0 | IDS API + UI    |
   | 9090 | TCP      | Your IP   | Prometheus      |
   | 3000 | TCP      | Your IP   | Grafana         |
6. Create/select a key pair → **Launch**

---

### Step 2 – Connect & Install Docker
```bash
# SSH into your instance
ssh -i your-key.pem ubuntu@<EC2_PUBLIC_IP>

# Update system
sudo apt-get update && sudo apt-get upgrade -y

# Install Docker
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker ubuntu
newgrp docker

# Install Docker Compose plugin
sudo apt-get install -y docker-compose-plugin

# Verify
docker --version
docker compose version
```

---

### Step 3 – Deploy the project
```bash
# Clone your repository
git clone https://github.com/YOUR_USERNAME/ai-mini-ids.git
cd ai-mini-ids

# Start all services
docker compose up --build -d

# Check status
docker compose ps
docker compose logs -f app
```

---

### Step 4 – Access the application
```
IDS Dashboard : http://<EC2_PUBLIC_IP>:8000
API Docs      : http://<EC2_PUBLIC_IP>:8000/docs
Prometheus    : http://<EC2_PUBLIC_IP>:9090
Grafana       : http://<EC2_PUBLIC_IP>:3000   (admin/admin)
```

---

### Step 5 – Test end-to-end
```bash
# From your local machine:
curl -X POST http://<EC2_PUBLIC_IP>:8000/upload-log \
     -F "file=@sample_logs/access.log"

curl -X POST http://<EC2_PUBLIC_IP>:8000/detect

curl http://<EC2_PUBLIC_IP>:8000/alerts
```

---

### Step 6 – (Optional) Keep running after logout
```bash
# Compose is already daemonised with -d flag.
# To auto-restart on reboot:
sudo systemctl enable docker
# docker compose services use "restart: unless-stopped" already.
```

---

## 🔁 CI/CD Pipeline (GitHub Actions)

The pipeline runs automatically on every push to `main`:

```
Push to main
    │
    ├─► [test]    Install deps → flake8 lint → pytest
    │
    ├─► [build]   Build multi-arch Docker image → push to GHCR
    │
    └─► [security] Trivy vulnerability scan
```

To use it:
1. Push code to GitHub
2. Ensure `GITHUB_TOKEN` secret is available (automatic in Actions)
3. The image will be published to `ghcr.io/YOUR_USERNAME/ai-mini-ids:latest`

To pull the published image on EC2:
```bash
docker pull ghcr.io/YOUR_USERNAME/ai-mini-ids:latest
```

---

## 📊 Grafana Dashboard

After starting the stack, the **AI Mini IDS Dashboard** is auto-provisioned at:
`http://localhost:3000/d/ai-mini-ids`

Panels:
- Total HTTP Requests (stat)
- Total Anomalies Detected (stat)
- Logs in Database (stat)
- Request Rate by Endpoint (time series)
- P95 Request Latency (time series)
- Anomaly Detection Rate vs. Log Upload Rate (time series)

---

## 🧪 Running Tests Locally

```bash
# Install deps
pip install -r requirements.txt

# Run all tests
pytest tests/ -v

# Run with coverage
pip install pytest-cov
pytest tests/ -v --cov=app --cov-report=term-missing
```

---

## 🎁 Bonus Features Implemented

| Feature                  | Implementation                                        |
|--------------------------|-------------------------------------------------------|
| IP Blacklist             | Auto-blacklist IPs with ≥ 3 anomaly hits (`/blacklist`) |
| Rate Limiting Detection  | `ip_request_count` feature flags high-frequency IPs  |
| UI Dashboard             | Built-in HTML dashboard at `/` with live data         |
| Prometheus Metrics       | Request count, latency, anomaly count, DB gauges      |
| Grafana Dashboard        | Auto-provisioned JSON dashboard                       |
| Anomaly Reasons          | Human-readable explanation per anomaly                |
| Model Retraining API     | `POST /detect?retrain=true`                           |
| Multi-arch Docker Image  | `linux/amd64` + `linux/arm64` via Buildx              |
| Security Scan            | Trivy in CI pipeline                                  |

---

## 📄 License

MIT © 2024 – Free to use, modify, and deploy.
