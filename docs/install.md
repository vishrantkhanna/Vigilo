# Installation

VIGILO runs as one container image plus PostgreSQL 16. You can run it with Docker Compose on a single server, or with the Helm chart on Kubernetes.

## Requirements

- Docker Engine with the Compose plugin, or a Kubernetes cluster with Helm 3.
- PostgreSQL 16 (provided by the compose file, or external).
- A host with enough memory for the API and the database. Add more memory if you enable the AI assistant.
- Outbound HTTPS access for threat intelligence feeds, unless you set `FEEDS_ENABLED=false`.

## Docker Compose

```sh
git clone https://github.com/vishrantkhanna/vigilo.git && cd vigilo
docker compose up -d
```

Open http://localhost:8080 and log in as `admin@vigilo.example`. The password is `ADMIN_PASSWORD`. The default in `docker-compose.yml` is `vigilo-admin-change-me`. Change it in the compose file or your environment before you use the instance for real data.

The first start:

1. Runs the database migrations.
2. Creates the admin user when no users exist. If `ADMIN_PASSWORD` is empty, a random password is written to the log once.
3. Seeds fictional sample data when `SEED_SAMPLE_DATA=true`.
4. Starts background jobs and feed runs when `JOBS_ENABLED` and `FEEDS_ENABLED` are true.

For real data, set `SEED_SAMPLE_DATA=false`. Sample data is for evaluation only, and it can be removed by recreating the database.

### Settings

Set environment variables in the compose file, in an `.env` file next to it, or in your shell. The complete list with defaults is in the [configuration table in the README](../README.md#configuration). The settings most installs change are:

| Variable | Set It To |
|---|---|
| `ADMIN_PASSWORD` | A long, unique password |
| `PUBLIC_URL` | The address users type in the browser, for example `https://vigilo.example.com` |
| `COOKIE_SECURE` | `true` when users reach VIGILO over HTTPS |
| `SEED_SAMPLE_DATA` | `false` |
| `NVD_API_KEY` | Your NVD key, optional |

## Upgrading

VIGILO is pre-1.0. Read the [changelog](../CHANGELOG.md) for breaking changes before each upgrade.

1. Back up the database (see below).
2. Get the new version and rebuild or pull the image:

   ```sh
   git pull
   docker compose build --pull
   ```

3. Restart the stack. Migrations run when the new version starts.

   ```sh
   docker compose up -d
   ```

4. Check `GET /api/health` and sign in.

To roll back, restore the backup taken in step 1 and start the previous image.

## Backups

Back up the database with `pg_dump` in custom format. The examples assume the database service is named `db` in `docker-compose.yml` and the database and user are both `vigilo`. Change the names if yours differ.

```sh
docker compose exec -T db pg_dump -U vigilo -d vigilo -Fc > vigilo-$(date +%F).dump
```

Store backups outside the host, and test a restore on a spare instance at least once.

To restore into an empty database:

```sh
docker compose exec -T db pg_restore -U vigilo -d vigilo --clean --if-exists < vigilo-2026-01-01.dump
```

Replace the file name with your backup. Stop the API while you restore so that no writes happen during the restore.

## HTTPS And Reverse Proxy

Run VIGILO behind a reverse proxy that terminates TLS. VIGILO itself listens on plain HTTP on port 8080.

Set these values:

- `PUBLIC_URL=https://vigilo.example.com`
- `COOKIE_SECURE=true`, so session cookies are sent only over HTTPS.

Caddy example, which obtains certificates automatically:

```text
vigilo.example.com {
  reverse_proxy localhost:8080
}
```

nginx example. Scan uploads can be up to 200 MB, so raise the request size limit:

```nginx
server {
  listen 443 ssl;
  server_name vigilo.example.com;
  # ssl_certificate and ssl_certificate_key go here

  client_max_body_size 200m;

  location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
  }
}
```

Do not expose port 8080 directly to the internet.

## Helm (Kubernetes)

The chart in `deploy/helm/vigilo` runs the same image. It does not deploy PostgreSQL, so you provide an external PostgreSQL 16 database.

1. Replace `OWNER` in `deploy/helm/vigilo/values.yaml` with the GitHub owner that publishes the image, or override `image.repository` in your values file.

2. Create the Secret that holds the database URL and the admin password:

   ```sh
   kubectl create namespace vigilo
   kubectl -n vigilo create secret generic vigilo-secrets \
     --from-literal=DATABASE_URL='postgres://vigilo:CHANGE_ME@postgres.example.internal:5432/vigilo' \
     --from-literal=ADMIN_PASSWORD='CHANGE_ME'
   ```

3. Write a values file, for example `my-values.yaml`:

   ```yaml
   image:
     repository: ghcr.io/YOUR_GITHUB_OWNER/vigilo
   env:
     PUBLIC_URL: "https://vigilo.example.com"
   ingress:
     enabled: true
     className: nginx
     hosts:
       - host: vigilo.example.com
         paths:
           - path: /
             pathType: Prefix
     tls:
       - secretName: vigilo-tls
         hosts:
           - vigilo.example.com
   ```

4. Install the chart:

   ```sh
   helm install vigilo ./deploy/helm/vigilo -n vigilo -f my-values.yaml
   ```

The chart reads `DATABASE_URL` and `ADMIN_PASSWORD` from `existingSecret` (default name `vigilo-secrets`). Set `secret.create: true` only for throwaway tests, because it puts the values in your Helm release.

Check the rollout with `kubectl -n vigilo rollout status deployment/vigilo`. The health probe uses `/api/health`.
