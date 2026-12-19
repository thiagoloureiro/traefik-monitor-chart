# Traefik Monitor Helm Chart

Helm chart and container image for the Traefik Traffic & Security Monitor. The app streams Traefik JSON access logs, classifies humans, bots, scanners, and attacks, and serves a dashboard.

| | |
|---|---|
| **Chart repository** | https://thiagoloureiro.github.io/traefik-monitor-chart/ |
| **Image** | [`thiagoguaru/traefik-ui-dashboard`](https://hub.docker.com/r/thiagoguaru/traefik-ui-dashboard) |
| **Chart** | `traefik-monitor` |

## Prerequisites

- Kubernetes 1.24+
- Helm 3
- Traefik with JSON access logs enabled

Traefik must emit the fields this dashboard classifies:

```text
--accesslog=true
--accesslog.format=json
--accesslog.fields.defaultmode=keep
--accesslog.fields.headers.defaultmode=drop
--accesslog.fields.headers.names.User-Agent=keep
--accesslog.fields.headers.names.Referer=keep
--accesslog.fields.headers.names.CF-Connecting-IP=keep
--accesslog.fields.headers.names.CF-IPCountry=keep
--accesslog.fields.headers.names.X-Forwarded-For=keep
--accesslog.fields.headers.names.X-Real-IP=keep
```

The official Traefik Helm chart uses the label `app.kubernetes.io/name=traefik`. Override `traefik.labelSelector` if your Traefik pods use a different label.

## Install

```bash
helm repo add traefik-monitor https://thiagoloureiro.github.io/traefik-monitor-chart/
helm repo update

USERS="$(htpasswd -nbB admin 'change-me')"

helm install traefik-monitor traefik-monitor/traefik-monitor \
  --namespace traefik \
  --set-string auth.users="$USERS" \
  --set ingress.enabled=true \
  --set ingress.host=traefik.example.com
```

`--set-string` keeps the bcrypt `$` characters intact. You can also pass an existing Secret with `auth.existingSecret` whose `users` key is an htpasswd line.

## What the chart deploys

- Deployment running `thiagoguaru/traefik-ui-dashboard`
- ClusterIP Service
- PersistentVolumeClaim for SQLite history
- ServiceAccount, Role, and RoleBinding with read-only access to Traefik pods and logs
- Optional Ingress
- Optional Traefik BasicAuth Middleware

## Useful values

| Parameter | Description | Default |
|-----------|-------------|---------|
| `image.repository` | Dashboard image | `thiagoguaru/traefik-ui-dashboard` |
| `image.tag` | Image tag. Empty uses the chart `appVersion` | `""` |
| `traefik.namespace` | Namespace of the Traefik pods | release namespace |
| `traefik.labelSelector` | Label selector for Traefik pods | `app.kubernetes.io/name=traefik` |
| `traefik.selfHost` | Host hidden by the dashboard "Hide self" toggle | ingress host |
| `persistence.size` | SQLite volume size | `2Gi` |
| `retentionDays` | Days of traffic history to keep | `14` |
| `ingress.enabled` | Create an Ingress | `false` |
| `ingress.host` | Dashboard hostname | `""` |
| `auth.enabled` | Protect the dashboard with Traefik BasicAuth | `true` |
| `auth.users` | htpasswd line used when `auth.existingSecret` is empty | `""` |
| `auth.existingSecret` | Existing Secret with a `users` key | `""` |

## Local image build

```bash
docker build -t thiagoguaru/traefik-ui-dashboard:0.1.0 .
```

## Publishing

Pushes to `main` run [`.github/workflows/publish.yml`](.github/workflows/publish.yml):

1. Build and push `thiagoguaru/traefik-ui-dashboard` to Docker Hub
2. Package the Helm chart and refresh `index.yaml` for GitHub Pages
3. Create or update the GitHub release

Bump `version` and `appVersion` in `traefik-monitor/Chart.yaml` before publishing a new chart release.
