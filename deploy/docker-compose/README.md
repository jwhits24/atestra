# Atestra console on one server

For a single VM or a trial: the console plus [oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/) for sign-in with any OIDC provider (Okta, Entra ID, Google, Keycloak...). The console has no published port, so only the proxy can reach it.

```
cp .env.example .env        # fill in your IdP app, secrets and admins
mkdir -p data && sudo chown 10001 data
docker compose up -d --build
```

Open http://localhost:4180. For anything beyond a local trial, put TLS in front of port 4180 (and keep `COOKIE_SECURE=true`).

Storage: by default the console reads backups from `./data`, so point machines' `folder` backups at a share mounted there. Or set `ATESTRA_STORAGE=s3` with any S3-compatible bucket (MinIO, R2, Wasabi...). The console only reads the backups; it keeps its own records (signed policies, key approvals, activity) in a separate Docker volume that machines can't reach.

The policy signing key here is a file in a Docker volume. That's fine for a trial; for production use a cloud template, where the key lives in a key service and can't be copied.
