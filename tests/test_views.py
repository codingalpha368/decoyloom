import json
import secrets

import httpx
from mcp import Client
from test_evidence_links import MARKER, pair

from agent_honeypot.config import Settings
from agent_honeypot.control import create_control


async def test_management_views(tmp_path):
    app = create_control(
        Settings(
            db_path=str(tmp_path / "events.db"),
            spool_path=str(tmp_path / "queue.db"),
            ingest_token="i" * 48,
            read_token="r" * 48,
            admin_token="a" * 48,
        )
    )
    db = app.state.store
    first, echo = pair()
    first["data"]["document"] = {"id": "handover-notes.txt", "outcome": "opened"}
    db.add_event(first)
    db.add_event(echo)
    db.add_event(
        {**first, "event_uid": secrets.token_hex(12), "data": {"status": 200, "fingerprint": "f1"}}
    )
    sid, other = [r[0] for r in db.db.execute("select session_id from events order by id limit 2")]
    changes = db.db.total_changes
    prefix = f"/v1/sessions/{sid}/"
    async with (
        httpx.AsyncClient(
            base_url="http://127.0.0.1:8081", transport=httpx.ASGITransport(app=app)
        ) as api,
        Client(app.state.mcp) as owner,
    ):
        for token in ("", "i" * 48, "a" * 48):
            api.headers["Authorization"] = "Bearer " + token
            for path in (prefix + "campaign-graph", "/v1/sensor-health"):
                assert (await api.get(path)).status_code in (401, 403)
        api.headers["Authorization"] = "Bearer " + "r" * 48
        results = {}
        for view in (
            "campaign-graph",
            "attack-timeline",
            "device-history",
            "investigation-report",
            "threat-intelligence",
            "compare",
            "sensor-health",
        ):
            health = view == "sensor-health"
            params = (
                {"other_session_id": other}
                if view == "compare"
                else {"limit": 1}
                if view == "attack-timeline"
                else {}
            )
            path = "/v1/sensor-health" if health else prefix + view
            body = (await api.get(path, params=params)).raise_for_status().json()
            tool = "compare_sessions" if view == "compare" else "get_" + view.replace("-", "_")
            reply = await owner.call_tool(tool, {} if health else {"session_id": sid, **params})
            assert not reply.is_error
            assert reply.structured_content == body
            assert body["actor_identity"] == "not_established"
            results[view] = body
        graph = results["campaign-graph"]
        assert MARKER not in json.dumps(graph)
        assert {e["relation"] for e in graph["edges"]} == {"served", "preview_of", "repeated"}
        ids = {n["id"] for n in graph["nodes"]}
        assert all(e["source"] in ids and e["target"] in ids for e in graph["edges"])
        assert results["compare"]["same_source_address"] is False
        page = results["attack-timeline"]
        assert page["has_more"]
        path = prefix + "attack-timeline"
        second = (
            await api.get(path, params={"after_event_id": page["next_after_event_id"]})
        ).json()
        assert second["items"][0]["event_id"] == 3
        assert (await api.get(path + "?after_event_id=2")).status_code == 410
        assert (await api.get(path + "?limit=101")).status_code == 422
        assert (await api.get("/v1/sessions/missing/device-history")).status_code == 404
        assert (
            await owner.call_tool("get_attack_timeline", {"session_id": sid, "limit": 101})
        ).is_error
    assert db.db.total_changes == changes
    db.close()
