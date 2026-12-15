#!/usr/bin/env bash
# Idempotent: Colima VM + gVisor (runsc) runtime for the Warden docker stack.
# Env overrides: COLIMA_CPU (8), COLIMA_MEMORY (24, GiB), COLIMA_DISK (60, GiB).
set -euo pipefail

CPU="${COLIMA_CPU:-8}"
MEMORY="${COLIMA_MEMORY:-24}"
DISK="${COLIMA_DISK:-60}"

command -v brew >/dev/null || { echo "Homebrew is required" >&2; exit 1; }
# Docker Desktop provides the docker + compose CLIs; only colima is installed here.
command -v colima >/dev/null || brew install colima
command -v docker >/dev/null || { echo "docker CLI not found (install Docker Desktop)" >&2; exit 1; }

# colima start switches the active docker context; remember and restore it.
prev_ctx="$(env -u DOCKER_CONTEXT docker context show 2>/dev/null || true)"

if colima status >/dev/null 2>&1; then
  echo "colima already running"
else
  colima start --vm-type vz --cpu "$CPU" --memory "$MEMORY" --disk "$DISK" --mount-type virtiofs
fi

if [ -n "$prev_ctx" ] && [ "$prev_ctx" != "$(env -u DOCKER_CONTEXT docker context show)" ]; then
  docker context use "$prev_ctx" >/dev/null
fi

if colima ssh -- sh -c 'command -v runsc >/dev/null && command -v containerd-shim-runsc-v1 >/dev/null'; then
  echo "gVisor already installed in VM"
else
  colima ssh -- sudo bash -euo pipefail -c '
    apt-get update
    apt-get install -y apt-transport-https ca-certificates curl gnupg
    curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor --yes -o /usr/share/keyrings/gvisor-archive-keyring.gpg
    arch=$(dpkg --print-architecture)
    echo "deb [arch=${arch} signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
      > /etc/apt/sources.list.d/gvisor.list
    apt-get update
    apt-get install -y runsc
  '
fi

# runsc install edits /etc/docker/daemon.json (idempotent); restart so dockerd picks it up.
# Only touch the daemon when runsc is not yet registered (avoids systemd start-limit on re-runs).
if ! docker --context colima info --format '{{json .Runtimes}}' 2>/dev/null | grep runsc >/dev/null; then
  colima ssh -- sudo runsc install
  colima ssh -- sudo systemctl reset-failed docker docker.socket || true
  colima ssh -- sudo systemctl restart docker
fi

for _ in $(seq 1 30); do
  docker --context colima info >/dev/null 2>&1 && break
  sleep 1
done
docker --context colima info --format '{{json .Runtimes}}' | grep runsc >/dev/null \
  || { echo "runsc not registered in colima docker daemon" >&2; exit 1; }
echo "colima + runsc ready (docker context: colima; current default left as: ${prev_ctx:-unchanged})"
