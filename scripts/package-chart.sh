#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

helm lint traefik-monitor --set auth.enabled=false
helm package traefik-monitor --destination .
helm repo index --url "https://thiagoloureiro.github.io/traefik-monitor-chart/" --merge index.yaml .
