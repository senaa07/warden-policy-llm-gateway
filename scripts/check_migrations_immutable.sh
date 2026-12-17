#!/usr/bin/env bash
# A merged migration is never edited: fails when a file under db/migrations that exists on the base
# is modified, deleted or renamed. New files are fine. Fix forward with a new migration.
#
# Base: $MIGRATIONS_BASE_REF (default origin/dev), compared from the merge base with HEAD, including
# uncommitted changes. A missing base ref is skipped with a note (shallow or offline clones).
# `--self-test` proves the check on a scratch repository.
set -euo pipefail
DIR=db/migrations

if [ "${1:-}" = "--self-test" ]; then
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	here=$(cd "$(dirname "$0")" && pwd)
	cd "$tmp"
	git init -q -b dev . && git config user.email t@t && git config user.name t
	mkdir -p $DIR && echo "-- migrate:up" >$DIR/1_a.sql && git add . && git commit -qm base
	git update-ref refs/remotes/origin/dev HEAD
	git checkout -qb feature
	echo "-- migrate:up" >$DIR/2_new.sql
	"$here/check_migrations_immutable.sh" >/dev/null || { echo "self-test: a new file must pass" >&2; exit 1; }
	echo "edit" >>$DIR/1_a.sql
	if "$here/check_migrations_immutable.sh" >/dev/null 2>&1; then echo "self-test: an edited old migration must fail" >&2; exit 1; fi
	git checkout -q -- $DIR/1_a.sql && git mv $DIR/1_a.sql $DIR/1_b.sql
	if "$here/check_migrations_immutable.sh" >/dev/null 2>&1; then echo "self-test: a renamed old migration must fail" >&2; exit 1; fi
	echo "immutability check self-test ok"
	exit 0
fi

cd "$(git rev-parse --show-toplevel)"
ref=${MIGRATIONS_BASE_REF:-origin/dev}
if ! git rev-parse --verify -q "$ref^{commit}" >/dev/null; then
	echo "migrations immutability check skipped: base ref $ref not found" >&2
	[ -z "${CI:-}" ] || exit 1 # in CI a missing base must not pass silently
	exit 0
fi
base=$(git merge-base HEAD "$ref")
bad=$(git diff --name-status --no-renames "$base" -- "$DIR" | grep -v '^A' || true)
if [ -n "$bad" ]; then
	echo "merged migrations must not change (fix forward with a new migration):" >&2
	echo "$bad" >&2
	exit 1
fi
