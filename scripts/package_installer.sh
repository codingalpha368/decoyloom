#!/bin/sh
# Package the committed release, never the operator's working directory.
set -eu
cd "$(dirname "$0")/.."
umask 077
revision=$(git rev-parse HEAD)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p dist "$work/decoyloom"
dest="$work/decoyloom"
git archive --output="$work/code.tar" "$revision" LICENSE install.sh deploy/systemd scripts/install.py scripts/forward_http.py scripts/console.py scripts/device_exercise.py scripts/demo.py scripts/benchmark_local.py scripts/replay_lab.py compose.yaml compose.advisor.yaml compose.chatgpt.yaml src Dockerfile .dockerignore .gitignore uv.lock pyproject.toml docs/INSTALL.md
tar -xf "$work/code.tar" -C "$dest"
printf '%s\n' "$revision" > "$dest/REVISION"
docker build -t decoyloom:private-install "$dest"
docker run --rm --network none --read-only --cap-drop ALL decoyloom:private-install --help >/dev/null
docker save -o "$dest/image.tar" decoyloom:private-install
arch=$(docker image inspect --format '{{.Architecture}}' decoyloom:private-install)
name="decoyloom-$revision-linux-$arch.tar.gz"
tar -czf "$work/$name" -C "$work" decoyloom
mv "$work/$name" dist/
cd dist
sha256sum "$name" > "$name.sha256"
cat "$name.sha256"
