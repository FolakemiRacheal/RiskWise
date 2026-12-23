# RiskWise

Check a link before you click. RiskWise scans URLs for known threats and
suspicious patterns, and keeps a history of scan results. It includes a
dashboard, a Django REST API, PostgreSQL, and a browser-extension prototype.

## Run locally with Docker

Requirements: Docker Desktop with its engine running.

1. Copy the example environment file and generate two unique secrets:

   ```powershell
   Copy-Item .env.example .env
   python -c "import secrets; print(secrets.token_urlsafe(50))"
   ```

   Run the Python command twice. Put the first value in `.env` as
   `DJANGO_SECRET_KEY` and the second as `POSTGRES_PASSWORD`. Keep `.env`
   private; it is ignored by Git. `POSTGRES_DB`, `POSTGRES_USER`,
   `DJANGO_DEBUG`, `DJANGO_ALLOWED_HOSTS`, and `APP_URL` are configuration,
   not secret keys.

2. Start the app from the repository root:

   ```powershell
   docker compose up --build
   ```

3. Open the dashboard at <http://localhost:3000>. The API docs are at
   <http://localhost:8000/api/docs/> and Django admin at
   <http://localhost:8000/admin/>.

Create an admin account in another terminal:

```powershell
docker compose exec backend python manage.py createsuperuser
```

Sign in to the dashboard with that Django username and password. Scan submission
is available to the browser extension without a dashboard login; viewing scan
history, changing protection settings, and managing threat signatures require
authentication. The extension sends only the destination host and path to the
configured API: query strings and fragments are removed to reduce exposure of
tokens and private URL data. Secrets embedded in the path are still sent, so
avoid enabling extension scans on sites that use sensitive path-based links.
Detections based only on query or fragment contents are not available to
extension scans. Manual dashboard scans submit the URL entered by the user to
this API.

PostgreSQL data persists in a Docker volume. Stop the services with
`docker compose down`; `docker compose down -v` also removes the database data.

## Environment variables

The root `.env.example` lists the variables Docker Compose uses. Only
`DJANGO_SECRET_KEY` and `POSTGRES_PASSWORD` need generated secret values for
local use. `APP_URL` is optional and is a public URL, not a secret.

For a deployed app, set secrets through the hosting provider's secret manager;
do not upload `.env`. Use a new Django key and database password, set
`DJANGO_DEBUG=false`, and configure the real hostnames. The current Docker
setup uses development servers and is for local testing, not public production
deployment.

## Checks

```powershell
npm ci
npm run lint
npm run build
```

Run Django tests inside the backend container:

```powershell
docker compose exec backend python manage.py test scanner
```
