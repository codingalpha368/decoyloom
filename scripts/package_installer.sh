#!/bin/sh
# Package the committed release, never the operator's working directory.
set -eu
cd "$(dirname "$0")/.."
umask 077
revision=$(git rev-parse HEAD)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p dist "$work/agent-honeypot"
dest="$work/agent-honeypot"
git archive --output="$work/code.tar" "$revision" install.sh scripts/install.py scripts/forward_http.py scripts/console.py scripts/device_exercise.py scripts/demo.py compose.yaml compose.advisor.yaml compose.chatgpt.yaml src Dockerfile .dockerignore .gitignore uv.lock pyproject.toml docs/INSTALL.md
tar -xf "$work/code.tar" -C "$dest"
printf '%s\n' "$revision" > "$dest/REVISION"
docker build -t agent-honeypot:private-install "$dest"
docker run --rm --network none --read-only --cap-drop ALL agent-honeypot:private-install --help >/dev/null
docker save -o "$dest/image.tar" agent-honeypot:private-install
arch=$(docker image inspect --format '{{.Architecture}}' agent-honeypot:private-install)
name="agent-honeypot-$revision-linux-$arch.tar.gz"
tar -czf "$work/$name" -C "$work" agent-honeypot
mv "$work/$name" dist/
cd dist
sha256sum "$name" > "$name.sha256"
cat "$name.sha256"
