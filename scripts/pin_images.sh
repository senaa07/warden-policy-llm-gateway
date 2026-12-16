#!/usr/bin/env bash
# Builds the tool images on the Colima daemon and pins their sha256 image IDs into
# tool_servers.image_digest. The firewall registers the tool_servers rows at start (run `make up` first); this only UPDATEs them.
# Usage: PSQL="<psql command reading SQL on stdin>" scripts/pin_images.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${PSQL:?set PSQL to a psql command that reads SQL from stdin}"

pin() { # image profile-id
	local image=$1 profile=$2 id rows
	id=$(docker inspect --format '{{.Id}}' "$image" 2>/dev/null) || { echo "pin_images: image $image is not built" >&2; exit 1; }
	case "$id" in sha256:*) ;; *) echo "pin_images: unexpected image id '$id' for $image" >&2; exit 1 ;; esac
	rows=$(echo "UPDATE tool_servers SET image_digest = '$id' WHERE sandbox_profile_id = '$profile' RETURNING id;" | $PSQL -At -v ON_ERROR_STOP=1)
	if [ -z "$rows" ]; then
		echo "pin_images: no tool server uses profile $profile, so nothing was pinned. Is the firewall running (it registers the servers at start; check 'docker compose logs firewall')?" >&2
		exit 1
	fi
	echo "pinned $image ($profile) -> $id for: $(echo $rows)"
}

docker build -t warden-tools:m4 -f tools/Dockerfile .
pin warden-tools:m4 tool-readonly
pin warden-tools:m4 tool-egress

docker build -t warden-pyexec:m4 -f tools/pyexec/Dockerfile .
pin warden-pyexec:m4 code-exec

# Every sandboxed server must end up with a pinned image ID.
left=$(echo "SELECT string_agg(name, ', ') FROM tool_servers WHERE sandbox_profile_id IN ('tool-readonly','tool-egress','code-exec') AND image_digest !~ '^sha256:[0-9a-f]{64}\$';" | $PSQL -At -v ON_ERROR_STOP=1)
if [ -n "$left" ]; then
	echo "pin_images: servers still without a pinned image: $left" >&2
	exit 1
fi
