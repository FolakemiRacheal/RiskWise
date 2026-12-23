# RiskWise — Django REST Framework Backend

Real-time URL threat scanner, link click audit ledger, and threat intelligence API designed for the RiskWise browser extension.

## Quick Start

### Run with Docker (PostgreSQL)

From the repository root, start the frontend, API, and PostgreSQL database:

```powershell
docker compose up --build
```

The dashboard is at <http://localhost:3000>, Swagger is at
<http://localhost:8000/api/docs/>, and Django admin is at
<http://localhost:8000/admin/>. The frontend API requests are proxied to Django
and use PostgreSQL. Django applies migrations and seeds sample threat
signatures when the backend starts. PostgreSQL data persists in the
`postgres_data` Docker volume.

Create an admin account in another terminal:

```powershell
docker compose exec backend python manage.py createsuperuser
```

The default credentials and secret key are for local development only. This
Compose setup uses development servers and is not intended for production.

Stop the containers with `docker compose down`. To remove the database volume
as well, use `docker compose down -v`.

### Run locally

The local commands require a PostgreSQL server on `localhost:5432` with a
database, user, and password matching `DB_NAME`, `DB_USER`, and `DB_PASSWORD`
(defaults: `riskwise`, `riskwise`, and `riskwise`). For a managed local database,
set those environment variables before running Django.

```powershell
cd django_backend
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe manage.py migrate
.\venv\Scripts\python.exe manage.py seed_threats
.\venv\Scripts\python.exe manage.py runserver 127.0.0.1:8000
```

Open the interactive Swagger UI at <http://127.0.0.1:8000/api/docs/>. The OpenAPI schema is at <http://127.0.0.1:8000/api/schema/>.

## Run Tests

```powershell
.\venv\Scripts\python.exe manage.py test scanner
```

## Key API Endpoints

- `POST /api/links/scan/` — Scan clicked URL in real time against ThreatSignature DB + heuristics, log click, and emit alert if malicious/suspicious.
- `GET /api/links/history/` — Paginated click audit log with `?verdict=` and `?q=` search filters.
- `POST /api/links/history/<id>/override/` — Record user override decision on a blocked link.
- `GET / POST /api/threats/` — List or add known malicious domain/IP/regex/SHA-256 signatures.
- `GET /api/alerts/` — List real-time threat alerts.
- `POST /api/alerts/<id>/acknowledge/` — Acknowledge an alert.
- `GET /api/stats/` — Aggregate scan counts and average scan latency.
