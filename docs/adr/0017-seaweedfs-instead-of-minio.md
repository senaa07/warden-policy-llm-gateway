# ADR-0017: SeaweedFS instead of MinIO

Status: Accepted

## Context
The spec calls for an S3-compatible object store. MinIO no longer publishes pullable images (Docker Hub repo gone, quay returns 401).

## Decision
Run SeaweedFS (`chrislusf/seaweedfs`, Apache-2.0, pinned tag) with `server -s3` as compose service `objectstore`. Identities come from `infra/objectstore/s3.json`; a pinned `amazon/aws-cli` one-shot (`objectstore-init`) creates buckets. Clients use `S3_ENDPOINT`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, path-style.

## Consequences
- Trusting a third-party MinIO fork, or building AGPL source ourselves, is worse than switching.
- "MinIO" in the spec means this S3 store. All clients speak S3, so swapping the service later is one compose change.
