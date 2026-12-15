#!/bin/sh
# One-shot: create buckets (idempotent).
set -eu
for b in warden-values warden-policies warden-sandbox-logs langfuse; do
  if aws s3api head-bucket --bucket "$b" >/dev/null 2>&1; then
    echo "bucket $b exists"
  else
    aws s3api create-bucket --bucket "$b" >/dev/null
    echo "bucket $b created"
  fi
done
aws s3 ls
