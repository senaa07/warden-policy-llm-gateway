# Runbook: Colima + gVisor (runsc)

The whole Docker stack runs in a Colima VM whose daemon has the `runsc` runtime; Ollama runs natively on the macOS host.

## Prerequisites
- Homebrew, Docker Desktop (provides the `docker` / `docker compose` CLIs; it is not modified)
- Ollama running on the host (`curl localhost:11434/api/version`)
- ~30 GB free disk (VM disk is sparse; 60 GB is a ceiling)

## Commands
```
./scripts/setup-colima.sh   # installs colima if missing, starts VM, installs gVisor; restarts docker only if runsc is not yet registered (idempotent)
make check-runtime          # prints "runsc: ok" and "ollama-from-vm: ok"
```
Overrides: `COLIMA_CPU` (8), `COLIMA_MEMORY` (24, GiB), `COLIMA_DISK` (60, GiB). They apply only when the VM is first created.

The setup script restores your previous default docker context. Warden scripts and the Makefile select Colima via `DOCKER_CONTEXT=colima` / `--context colima`.

## Ollama address
The Docker network `core` is internal, so services cannot reach the host. The `edge` relay forwards `http://edge:11434` to host Ollama at `host.lima.internal:11434` (`OLLAMA_BASE_URL=http://edge:11434` in `env.example`; a value in your own local env file overrides it, so update it there). `make check-runtime` probes `host.lima.internal` directly from a plain container.

## Sandbox images
Tool sandboxes use locally built images pinned by sha256 ID; the manager never pulls. Order on a fresh clone: `make up` (the firewall registers the tool servers), `make images` (pins the images; `make up` repeats it once all are pinned), then `make tools-sync`. Re-run it after changing any tool server or `tools/pyexec`. `scripts/check_topology.sh` verifies the network split.

## Switch back to Docker Desktop
```
docker context use desktop-linux
```
(`colima stop` to shut the VM down.)

## Troubleshooting
- `runsc` not listed in `docker --context colima info --format '{{json .Runtimes}}'`: `colima ssh -- sudo runsc install && colima ssh -- sudo systemctl restart docker`.
- `systemctl restart docker` fails with a start-limit error: `colima ssh -- sudo systemctl reset-failed docker docker.socket`, then restart again.
- `dmesg: klogctl: Operation not permitted`: gVisor needs `--cap-add=SYSLOG` to read its boot log (check script already passes it).
- `ollama-from-vm` fails: ensure Ollama is running on the host, then retest from a container with `docker --context colima run --rm alpine:3.20 wget -qO- http://host.lima.internal:11434/api/version`.
