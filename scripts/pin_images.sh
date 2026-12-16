#!/usr/bin/env bash
# Builds the tool images on the Colima daemon and pins their sha256 image IDs into
# tool_servers.image_digest. Run `make tools-sync` first: this only UPDATEs existing rows.
# Usage: PSQL="<psql command reading SQL on stdin>" scripts/pin_images.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${PSQL:?set PSQL to a psql command that reads SQL from stdin}"

pin() { # image profile-id
	local image=$1 profile=$2 id
	id=$(docker inspect --format '{{.Id}}' "$image")
	case "$id" in sha256:*) ;; *) echo "pin_images: unexpected image id '$id' for $image" >&2; exit 1 ;; esac
	echo "UPDATE tool_servers SET image_digest = '$id' WHERE sandbox_profile_id = '$profile';" | $PSQL -v ON_ERROR_STOP=1
	echo "pinned $image ($profile) -> $id"
}

docker build -t warden-tools:m4 -f tools/Dockerfile .
pin warden-tools:m4 tool-readonly
pin warden-tools:m4 tool-egress

# pyexec arrives with Task 5.
if [ -f tools/pyexec/Dockerfile ]; then
	docker build -t warden-pyexec:m4 -f tools/pyexec/Dockerfile .
	pin warden-pyexec:m4 code-exec
fi
