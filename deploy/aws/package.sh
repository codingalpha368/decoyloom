#!/usr/bin/env bash
# Produce an offline release from a clean Git commit, excluding all runtime data.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
test -z "$(git status --porcelain)" || { echo "Commit or isolate pending changes first." >&2; exit 1; }
rev=$(git rev-parse HEAD)
tag=agent-honeypot:$rev
umask 077
mkdir -p dist
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
git archive "$rev" Dockerfile pyproject.toml uv.lock src | docker build --platform linux/amd64 -t "$tag" -
docker save -o "$stage/image.tar" "$tag"
id=$(docker image inspect "$tag" --format '{{.Id}}')
printf '{"tag":"%s","image_id":"%s"}\n' "$tag" "$id" > "$stage/release.json"
cp compose.yaml compose.aws.yaml deploy/aws/install.py "$stage/"
tar -C "$stage" -cf "dist/$rev.tar" image.tar release.json compose.yaml compose.aws.yaml install.py
sha256sum "dist/$rev.tar"
