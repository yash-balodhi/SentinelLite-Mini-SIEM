# SentinelLite — Incident Detection & Log Monitoring Dashboard (Mini SIEM)

SentinelLite is a lightweight security information and event management project built with Python, Flask and SQLite. It normalizes multiple log formats, correlates suspicious activity into incidents, maps detections to MITRE ATT&CK, assigns risk scores and provides a SOC-style investigation dashboard.

## Resume-ready capabilities
- Multi-format ingestion: SentinelLite structured logs, JSON/JSONL, Linux SSH authentication logs and common web access logs
- Detection/correlation rules for brute force, password spraying, port scans, web probing, sensitive-path discovery and privileged logins
- Risk scoring (0–100), severity classification, evidence counts and MITRE ATT&CK technique mapping
- Incident workflow: Open → Investigating → Resolved
- Search/filterable log explorer and incident queue
- SOC dashboard with event timeline, event distribution, severity analytics and suspicious-source ranking
- Safe synthetic attack dataset for demonstrations

## Detection rules
| Detection | Trigger | Risk | MITRE ATT&CK |
|---|---|---:|---|
| Brute Force | 5+ failed logins from one IP | 90 | T1110 |
| Password Spraying | Failed logins against 4+ accounts | 85 | T1110.003 |
| Port Scan | 5+ distinct ports from one IP | 80 | T1046 |
| Sensitive Path Discovery | 2+ sensitive web paths | 78 | T1083 |
| Web Probing | 4+ HTTP 401/403/404 responses | 75 | T1595.002 |
| Privileged Login | Successful admin/root login | 55 | T1078.003 |

## Run locally
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open `http://127.0.0.1:5000` and click **Load Attack Demo**.

## Supported log examples
Custom:
```text
2026-12-23T10:00:01 ip=192.168.1.45 user=admin event=LOGIN status=FAIL details="SSH authentication failed"
```
Linux auth:
```text
Dec 23 10:10:01 server sshd[1234]: Failed password for root from 203.0.113.10 port 44221 ssh2
```
Web access:
```text
203.0.113.50 - - [23/Dec/2026:10:11:00 +0530] "GET /.env HTTP/1.1" 404 123
```
JSON:
```json
{"timestamp":"2026-12-23T10:12:00","source_ip":"198.51.100.8","username":"admin","event_type":"LOGIN","status":"FAIL","message":"Authentication failed"}
```

## Architecture
`Log Sources → Normalization/Parser → Correlation & Detection Engine → SQLite → Flask → SOC Dashboard / Incident Workflow`

## Main files
- `app.py` — ingestion, dashboard, search and incident workflow routes
- `log_parser.py` — multi-format log normalization
- `detection_engine.py` — correlation, risk scoring and MITRE mapping
- `database.py` — SQLite schema/migrations
- `sample_logs/attack_demo.log` — synthetic attack demonstration dataset
