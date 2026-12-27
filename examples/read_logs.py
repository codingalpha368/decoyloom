"""Read paginated evidence without putting the credential in shell arguments."""

import json
from pathlib import Path

import httpx

token = Path("secrets/read_token").read_text().strip()
with httpx.Client(
    base_url="http://127.0.0.1:8081", trust_env=False, headers={"Authorization": "Bearer " + token}
) as client:
    cursor = 0
    while True:
        response = client.get("/v1/events", params={"after_id": cursor, "limit": 100})
        response.raise_for_status()
        page = response.json()
        if page["cursor_expired"]:
            raise RuntimeError("Stored cursor is older than retained evidence")
        for item in page["items"]:
            print(json.dumps(item, ensure_ascii=False))
        cursor = page["next_after_id"]
        if not page["has_more"]:
            break
