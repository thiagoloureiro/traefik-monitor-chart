# Traefik Monitor Helm Chart

<p align="center">
  <img src="icon.png" alt="Traefik Monitor" width="128" height="128">
</p>

<p align="center">
  <a href="https://github.com/thiagoloureiro/traefik-monitor-chart/actions/workflows/publish.yml"><img src="https://github.com/thiagoloureiro/traefik-monitor-chart/actions/workflows/publish.yml/badge.svg" alt="Publish" /></a>
  <a href="https://github.com/thiagoloureiro/traefik-monitor-chart/actions/workflows/ci.yml"><img src="https://github.com/thiagoloureiro/traefik-monitor-chart/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://thiagoloureiro.github.io/traefik-monitor-chart/"><img src="https://img.shields.io/badge/Helm%20repo-GitHub%20Pages-0F1689?logo=helm&logoColor=white" alt="Helm repository" /></a>
  <a href="https://helm.sh"><img src="https://img.shields.io/badge/Helm-3-0F1689?logo=helm&logoColor=white" alt="Helm 3" /></a>
  <a href="https://kubernetes.io"><img src="https://img.shields.io/badge/Kubernetes-1.24+-326CE5?logo=kubernetes&logoColor=white" alt="Kubernetes 1.24+" /></a>
  <a href="https://doc.traefik.io/traefik/"><img src="https://img.shields.io/badge/Traefik-JSON%20access%20logs-24A1C1?logo=traefikproxy&logoColor=white" alt="Traefik" /></a>
</p>

<p align="center">
  <a href="https://github.com/thiagoloureiro/traefik-monitor-chart/releases"><img src="https://img.shields.io/github/v/release/thiagoloureiro/traefik-monitor-chart?include_prereleases&sort=semver&label=release" alt="Latest release" /></a>
  <a href="https://thiagoloureiro.github.io/traefik-monitor-chart/"><img src="https://img.shields.io/badge/dynamic/yaml?url=https%3A%2F%2Fthiagoloureiro.github.io%2Ftraefik-monitor-chart%2Findex.yaml&query=%24.entries.traefik-monitor%5B0%5D.version&label=chart&color=0F1689&logo=helm&logoColor=white" alt="Chart version" /></a>
  <a href="https://hub.docker.com/r/thiagoguaru/traefik-ui-dashboard"><img src="https://img.shields.io/badge/dynamic/yaml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fthiagoloureiro%2Ftraefik-monitor-chart%2Fmain%2Ftraefik-monitor%2FChart.yaml&query=%24.appVersion&label=image&color=2496ED&logo=docker&logoColor=white" alt="Docker image version" /></a>
  <a href="https://hub.docker.com/r/thiagoguaru/traefik-ui-dashboard"><img src="https://img.shields.io/docker/pulls/thiagoguaru/traefik-ui-dashboard?logo=docker&logoColor=white" alt="Docker pulls" /></a>
  <a href="https://hub.docker.com/r/thiagoguaru/traefik-ui-dashboard"><img src="https://img.shields.io/docker/image-size/thiagoguaru/traefik-ui-dashboard/latest?label=image%20size&logo=docker&logoColor=white" alt="Docker image size" /></a>
  <a href="https://github.com/thiagoloureiro/traefik-monitor-chart/stargazers"><img src="https://img.shields.io/github/stars/thiagoloureiro/traefik-monitor-chart?style=flat" alt="GitHub stars" /></a>
  <a href="https://github.com/thiagoloureiro/traefik-monitor-chart/commits"><img src="https://img.shields.io/github/last-commit/thiagoloureiro/traefik-monitor-chart" alt="Last commit" /></a>
</p>

Helm chart and container image for the Traefik Traffic & Security Monitor. The app streams Traefik JSON access logs, classifies humans, bots, scanners, and attacks, and serves a dashboard.

| | |
|---|---|
| **Chart repository** | https://thiagoloureiro.github.io/traefik-monitor-chart/ |
| **Image** | [`thiagoguaru/traefik-ui-dashboard`](https://hub.docker.com/r/thiagoguaru/traefik-ui-dashboard) |
| **Chart** | `traefik-monitor` |

## Prerequisites

- Kubernetes 1.24+
- Helm 3
- Traefik with JSON access logs written to stdout

This dashboard does not call the Traefik API. It discovers Traefik pods, streams their container logs, and parses JSON access-log lines. Traefik dashboard, ping, and metrics are unrelated.

### Traefik Helm chart

If Traefik is installed with the official Helm chart, set these values and upgrade the release. Leave `filePath` unset so access logs stay on stdout, where Kubernetes exposes them as pod logs.

```yaml
# traefik-accesslog.yaml
accessLog:
  enabled: true
  format: json
  fields:
    defaultMode: keep
    headers:
      defaultMode: drop
      names:
        User-Agent: keep
        Referer: keep
        CF-Connecting-IP: keep
        CF-IPCountry: keep
        X-Forwarded-For: keep
        X-Real-IP: keep

# Preserve the caller IP on the LoadBalancer. The default Cluster policy
# rewrites the source address to a node IP.
service:
  spec:
    externalTrafficPolicy: Local
```

```bash
helm repo add traefik https://traefik.github.io/charts
helm repo update

helm upgrade traefik traefik/traefik \
  --namespace traefik \
  --reuse-values \
  -f traefik-accesslog.yaml
```

Replace `traefik` with your Traefik Helm release name if it is different.

### Traefik CLI flags

The same settings as process arguments:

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

### Why these fields matter

| Field / header | Used for |
|----------------|----------|
| JSON format, `DownstreamStatus`, `RequestMethod` | Identify a real access-log line. Common/CLF logs are ignored. |
| `User-Agent` | Classify humans, bots, scanners, and attack tools. |
| `Referer` | Store the request referrer. |
| `CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP` | Recover the real client IP behind Cloudflare or another proxy. |
| `CF-IPCountry` | Fill the country column. |

Without the proxy headers, the dashboard falls back to `ClientHost`. On Kubernetes that is often a node IP unless the Traefik Service uses `externalTrafficPolicy: Local`. Traffic that arrives through Cloudflare still uses `CF-Connecting-IP`. Direct hits to the origin IP need the preserved `ClientHost`.

### Discovery

- Install this chart in the Traefik namespace, or set `traefik.namespace` to that namespace.
- Traefik pods must be `Running` and match `app.kubernetes.io/name=traefik`. That is the official chart label. Override `traefik.labelSelector` if your pods use a different label.
- The monitor ServiceAccount needs read access to those pods and `pods/log`. This chart creates that Role in the Traefik namespace.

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

The image is based on Docker Hardened Images (`dhi.io/python:3.12`). Authenticate to that registry with your Docker Hub credentials, then build:

```bash
docker login dhi.io
docker build -t thiagoguaru/traefik-ui-dashboard:0.1.3 .
```

## Publishing

Pushes to `main` run [`.github/workflows/publish.yml`](.github/workflows/publish.yml):

1. Build and push `thiagoguaru/traefik-ui-dashboard` to Docker Hub
2. Package the Helm chart and refresh `index.yaml` for GitHub Pages
3. Create or update the GitHub release

Bump `version` and `appVersion` in `traefik-monitor/Chart.yaml` before publishing a new chart release.
