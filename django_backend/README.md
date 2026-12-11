# RiskWise — Django REST Framework Backend

Real-time URL threat scanner, link click audit ledger, and threat intelligence API designed for the RiskWise browser extension.

## Quick Start

```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
python manage.py migrate
python manage.py seed_threats
python manage.py runserver 0.0.0.0:8000
```

## Run Tests

```bash
python manage.py test scanner
```

## Key API Endpoints

- `POST /api/links/scan/` — Scan clicked URL in real time against ThreatSignature DB + heuristics, log click, and emit alert if malicious/suspicious.
- `GET /api/links/history/` — Paginated click audit log with `?verdict=` and `?q=` search filters.
- `POST /api/links/history/<id>/override/` — Record user override decision on a blocked link.
- `GET / POST /api/threats/` — List or add known malicious domain/IP/regex/SHA-256 signatures.
- `GET /api/alerts/` — List real-time threat alerts.
- `POST /api/alerts/<id>/acknowledge/` — Acknowledge an alert.
- `GET /api/stats/` — Aggregate scan counts and average scan latency.
