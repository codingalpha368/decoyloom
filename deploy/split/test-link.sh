#!/usr/bin/env bash
# Simulate two hosts over a disposable internal Docker network. No external listeners.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
root=$PWD
tmp=$(mktemp -d)
image=${RELEASE_IMAGE:-agent-honeypot:$(git rev-parse HEAD)}
network="nq-link-$$"
docker image inspect "$image" >/dev/null
python3 deploy/split/prepare.py --out "$tmp/lab" --receiver 10.77.0.2 --public-ip 192.0.2.44 --id lab-split --image "$image"
compose_role() {
    local role=$1
    shift
    (cd "$tmp/lab/$role" && docker compose -p "$network-$role" -f "compose.$role.yaml" -f test.yaml "$@")
}
cleanup() {
    compose_role sensor down
    compose_role control down
    docker network rm "$network"
    rm -rf "$tmp"
}
cat >"$tmp/lab/control/test.yaml" <<EOF
services:
  receiver:
    ports: !override []
    networks:
      transfer:
        ipv4_address: 10.77.0.2
networks:
  transfer: !override {external: true, name: $network}
EOF
cat >"$tmp/lab/sensor/test.yaml" <<EOF
networks:
  transfer: !override {external: true, name: $network}
EOF
docker network create --internal --subnet=10.77.0.0/24 "$network"
trap cleanup EXIT
compose_role control up --wait -d
compose_role sensor up --wait -d
docker run --rm -i --network "$network" --read-only --cap-drop=ALL --user "$(id -u):$(id -g)" \
    --add-host receiver.private:10.77.0.2 --entrypoint /app/.venv/bin/python \
    -v "$tmp/lab/sensor/secrets/link:/test/link:ro" \
    -v "$tmp/lab/sensor/secrets/ingest_token:/test/ingest_token:ro" \
    "$image" - <deploy/split/check_link.py
export READ_TOKEN_FILE="$tmp/lab/control/secrets/read_token"
uv run python "$root/scripts/check_owner.py"
uv run python "$root/scripts/demo.py"
compose_role control stop receiver
curl --noproxy '*' -fsS 'http://127.0.0.1:8080/api/projects?q=offline-check' >/dev/null
sleep 2
compose_role sensor exec -T sensor /app/.venv/bin/python - <<'PY'
import sqlite3
db=sqlite3.connect('file:/data/spool.db?mode=ro',uri=True)
assert db.execute("SELECT count(*) FROM pending WHERE payload LIKE '%offline-check%'").fetchone()[0]==1
PY
compose_role control start receiver
uv run python - <<'PY'
import os,time
from pathlib import Path
import httpx
headers={"Authorization":"Bearer "+Path(os.environ["READ_TOKEN_FILE"]).read_text().strip()}
for _ in range(20):
    data=httpx.get("http://127.0.0.1:8081/v1/events",headers=headers,trust_env=False).raise_for_status().json()
    matches=[e for e in data["items"] if "offline-check" in e["data"].get("query","")]
    if matches:
        assert len(matches)==1
        print("Queued evidence delivered after receiver outage")
        break
    time.sleep(.5)
else:
    raise RuntimeError("Missing recovery evidence")
PY
