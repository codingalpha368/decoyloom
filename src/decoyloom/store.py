import ipaddress
import json
import secrets
import sqlite3
import threading
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import agents, architect, behavior, chains, delivery, investigations, links, workflows
from .decoy import DISCOVERY_DOCUMENTS
from .security import redact
from .sessions import classify_session, parse_stamp, timing_features, visitor_request_events
from .telemetry import SESSION_IDLE_SECONDS, client_fingerprint
from .ttp import TTP_ALERTS

DISCOVERY_ALERT_PATHS = frozenset(DISCOVERY_DOCUMENTS)


def now():
    return datetime.now(UTC).isoformat()


class Store:
    def __init__(self, settings):
        self.settings = settings
        Path(settings.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(settings.db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.networks = [ipaddress.ip_network(v) for v in settings.known_scanners]
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS events (
          id INTEGER PRIMARY KEY AUTOINCREMENT, observed_at TEXT NOT NULL,
          sensor_id TEXT NOT NULL, source_ip TEXT NOT NULL, request_id TEXT NOT NULL,
          event_uid TEXT NOT NULL,
          kind TEXT NOT NULL, authorization TEXT NOT NULL, data TEXT NOT NULL);
        CREATE UNIQUE INDEX IF NOT EXISTS events_uid ON events(sensor_id,event_uid);
        CREATE INDEX IF NOT EXISTS events_source ON events(source_ip, id);

        CREATE TABLE IF NOT EXISTS alerts (
          id INTEGER PRIMARY KEY AUTOINCREMENT, observed_at TEXT NOT NULL,
          source_ip TEXT NOT NULL, sensor_id TEXT NOT NULL, rule TEXT NOT NULL,
          severity TEXT NOT NULL, title TEXT NOT NULL,
          event_id INTEGER REFERENCES events(id) ON DELETE CASCADE);
        CREATE INDEX IF NOT EXISTS alerts_dedupe ON alerts(sensor_id,source_ip,rule,observed_at);
        CREATE TABLE IF NOT EXISTS analyses (
          id INTEGER PRIMARY KEY AUTOINCREMENT, observed_at TEXT NOT NULL,
          source_ip TEXT NOT NULL, through_event INTEGER NOT NULL,
          status TEXT NOT NULL, result TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions (
          id TEXT PRIMARY KEY, source_ip TEXT NOT NULL, fingerprint TEXT NOT NULL,
          started_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, request_count INTEGER NOT NULL,
          features TEXT NOT NULL, related TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS sessions_lookup ON sessions(source_ip, fingerprint, last_seen_at);
        """)
        self._migrate()
        self.db.executescript(agents.SCHEMA)
        self.db.executescript(architect.SCHEMA)
        self.db.executescript(links.SCHEMA)
        self.db.executescript(chains.SCHEMA)
        self.db.executescript(workflows.SCHEMA)
        self.db.executescript(delivery.SCHEMA)
        investigations.initialize(self.db)
        self._window = None

    def _columns(self, table):
        return {row[1] for row in self.db.execute(f"PRAGMA table_info({table})")}

    def _migrate(self):
        event_cols = self._columns("events")
        for name, decl in (
            ("ingested_at", "TEXT"),
            ("sequence", "INTEGER"),
            ("source_port", "INTEGER"),
            ("session_id", "TEXT"),
            ("fingerprint", "TEXT"),
        ):
            if name not in event_cols:
                self.db.execute(f"ALTER TABLE events ADD COLUMN {name} {decl}")
        alert_cols = self._columns("alerts")
        for name, decl in (("session_id", "TEXT"), ("fingerprint", "TEXT")):
            if name not in alert_cols:
                self.db.execute(f"ALTER TABLE alerts ADD COLUMN {name} {decl}")
        analysis_cols = self._columns("analyses")
        if "session_id" not in analysis_cols:
            self.db.execute("ALTER TABLE analyses ADD COLUMN session_id TEXT")
        self.db.execute("CREATE INDEX IF NOT EXISTS events_session ON events(session_id, id)")
        # Index both retention cutoffs and child references. A missing child index
        # forces SQLite to scan the entire alert table for every evicted event.
        self.db.executescript("""
        CREATE INDEX IF NOT EXISTS events_window ON events(observed_at,source_ip,session_id,kind);
        DROP INDEX IF EXISTS events_time;
        CREATE INDEX IF NOT EXISTS alerts_window ON alerts(observed_at,rule,severity,event_id);
        CREATE INDEX IF NOT EXISTS events_expiry ON events(coalesce(ingested_at, observed_at));
        CREATE INDEX IF NOT EXISTS events_request ON events(sensor_id, source_ip, request_id, id);
        CREATE INDEX IF NOT EXISTS alerts_event ON alerts(event_id);
        CREATE INDEX IF NOT EXISTS analyses_expiry ON analyses(observed_at);
        CREATE INDEX IF NOT EXISTS analyses_session ON analyses(session_id,id);
        CREATE TRIGGER IF NOT EXISTS prune_empty_session AFTER DELETE ON events
        WHEN OLD.session_id IS NOT NULL
        BEGIN
            DELETE FROM sessions WHERE id=OLD.session_id AND NOT EXISTS (
                SELECT 1 FROM events WHERE session_id=OLD.session_id
            );
        END;
        """)
        # Keep deletion evidence even after the last row expires. Older databases
        # only establish a missing prefix, not any pre-upgrade interior holes.
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS stream_history(
            stream TEXT PRIMARY KEY, source_id TEXT NOT NULL, last_deleted INTEGER NOT NULL
        );
        INSERT OR IGNORE INTO stream_history VALUES('events',lower(hex(randomblob(16))),
            coalesce((SELECT min(id)-1 FROM events),(SELECT seq FROM sqlite_sequence WHERE name='events'),0));
        INSERT OR IGNORE INTO stream_history VALUES('alerts',lower(hex(randomblob(16))),
            coalesce((SELECT min(id)-1 FROM alerts),(SELECT seq FROM sqlite_sequence WHERE name='alerts'),0));
        CREATE TRIGGER IF NOT EXISTS track_event_expiry AFTER DELETE ON events BEGIN
            UPDATE stream_history SET last_deleted=max(last_deleted,OLD.id) WHERE stream='events';
        END;
        CREATE TRIGGER IF NOT EXISTS track_alert_expiry AFTER DELETE ON alerts BEGIN
            UPDATE stream_history SET last_deleted=max(last_deleted,OLD.id) WHERE stream='alerts';
        END;
        """)
        # Existing databases may contain orphans from before the trigger.
        with self.db:
            self.db.execute(
                "DELETE FROM sessions WHERE NOT EXISTS "
                "(SELECT 1 FROM events WHERE events.session_id=sessions.id)"
            )

    def close(self):
        self.db.close()

    def _observation_time(self, event):
        parsed = parse_stamp(event.get("observed_at"))
        return parsed.isoformat() if parsed else now()

    def _fingerprint(self, event, data):
        if data.get("fingerprint"):
            return str(data["fingerprint"])[:32]
        request_id = event.get("request_id")
        if request_id:
            row = self.db.execute(
                "SELECT fingerprint FROM events WHERE sensor_id=? AND source_ip=? AND request_id=? AND fingerprint IS NOT NULL "
                "AND fingerprint != '' ORDER BY id LIMIT 1",
                (event["sensor_id"], str(ipaddress.ip_address(event["source_ip"])), request_id),
            ).fetchone()
            if row and row["fingerprint"]:
                return str(row["fingerprint"])[:32]
        headers = data.get("headers") if isinstance(data.get("headers"), dict) else {}
        extra = ""
        params = data.get("params") if isinstance(data.get("params"), dict) else {}
        info = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
        if info.get("name"):
            extra = str(info.get("name"))[:80]
        elif isinstance(params.get("_meta"), dict):
            meta_info = params["_meta"].get("io.modelcontextprotocol/clientInfo") or {}
            if isinstance(meta_info, dict) and meta_info.get("name"):
                extra = str(meta_info.get("name"))[:80]
        return client_fingerprint(headers, extra)

    def _assign_session(self, ip, fingerprint, observed_at, data):
        stamp = parse_stamp(observed_at) or datetime.now(UTC)
        row = self.db.execute(
            "SELECT id, last_seen_at, request_count, related FROM sessions "
            "WHERE source_ip=? AND fingerprint=? ORDER BY last_seen_at DESC LIMIT 1",
            (ip, fingerprint),
        ).fetchone()
        related = []
        session_id = None
        if row:
            last = parse_stamp(row["last_seen_at"])
            if last and (stamp - last).total_seconds() <= SESSION_IDLE_SECONDS:
                session_id = row["id"]
                related = json.loads(row["related"] or "[]")
        issued = data.get("issued_source")
        if issued and issued != ip and issued not in related:
            related.append(issued)
        marker_source = data.get("issued_source") if data.get("cross_source") else None
        if marker_source and marker_source not in related:
            related.append(marker_source)
        if session_id:
            self.db.execute(
                "UPDATE sessions SET last_seen_at=?, request_count=request_count+1, related=? WHERE id=?",
                (observed_at, json.dumps(related[:20]), session_id),
            )
        else:
            session_id = secrets.token_hex(8)
            self.db.execute(
                "INSERT INTO sessions(id,source_ip,fingerprint,started_at,last_seen_at,request_count,features,related) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (
                    session_id,
                    ip,
                    fingerprint,
                    observed_at,
                    observed_at,
                    1,
                    "{}",
                    json.dumps(related[:20]),
                ),
            )
        return session_id

    def _refresh_session(self, session_id):
        rows = self.db.execute(
            "SELECT observed_at, kind, data, request_id, sensor_id FROM events "
            "WHERE session_id=? ORDER BY id DESC LIMIT 257",
            (session_id,),
        ).fetchall()
        events = []
        for row in reversed(rows[:256]):
            item = {
                "request_id": row["request_id"],
                "sensor_id": row["sensor_id"],
                "observed_at": row["observed_at"],
                "kind": row["kind"],
                "data": json.loads(row["data"]),
            }
            events.append(item)
        request_stamps = [event["observed_at"] for event in visitor_request_events(events)]
        features = timing_features(request_stamps)
        classification = classify_session(events, features)
        classified = classification.get("features") or {}
        payload = {
            "window_truncated": len(rows) > 256,
            "timing": features,
            "classification": classification,
            "etag": {
                "replayed": classified.get("etag_replayed", 0),
                "cache_304": classified.get("etag_cache_304", 0),
                "revision_follow": classified.get("etag_revision_follow", 0),
            },
            "mcp_session": {
                "session_ids": classified.get("mcp_session_ids", []),
                "lifetime_ms": classified.get("mcp_lifetime_ms", 0),
                "get_stream": classified.get("mcp_get_stream", 0),
                "session_delete": classified.get("mcp_session_delete", 0),
                "transport_chatter": classified.get("mcp_transport_chatter", 0),
            },
            "ttp": classified.get("ttp") or {"flags": [], "counts": {}},
            "discovery": classified.get("discovery") or {"documents": []},
        }
        self.db.execute(
            "UPDATE sessions SET features=? WHERE id=?",
            (json.dumps(payload), session_id),
        )

    def add_event(self, event):
        ip = str(ipaddress.ip_address(event["source_ip"]))
        auth = (
            "known_scanner"
            if any(ipaddress.ip_address(ip) in n for n in self.networks)
            else "unknown"
        )
        observed = self._observation_time(event)
        ingested = now()
        with self.lock, self.db:
            previous = self.db.execute(
                "SELECT id FROM events WHERE sensor_id=? AND event_uid=?",
                (event["sensor_id"], event["event_uid"]),
            ).fetchone()
            if previous:
                return previous[0]
            self._window = None
            data = redact(event.get("data", {}))
            fingerprint = self._fingerprint(event, data)
            session_id = self._assign_session(ip, fingerprint, observed, data)
            source_port = event.get("source_port")
            if source_port is None:
                source_port = data.get("source_port")
            try:
                source_port = int(source_port) if source_port is not None else None
            except (TypeError, ValueError):
                source_port = None
            sequence = event.get("sequence")
            try:
                sequence = int(sequence) if sequence is not None else None
            except (TypeError, ValueError):
                sequence = None
            cur = self.db.execute(
                "INSERT INTO events(observed_at,ingested_at,sensor_id,source_ip,source_port,request_id,"
                "event_uid,sequence,session_id,fingerprint,kind,authorization,data) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    observed,
                    ingested,
                    event["sensor_id"],
                    ip,
                    source_port,
                    event["request_id"],
                    event["event_uid"],
                    sequence,
                    session_id,
                    fingerprint,
                    event["kind"],
                    auth,
                    json.dumps(data),
                ),
            )
            event_id = cur.lastrowid
            investigations.record(
                self.db, event_id, session_id, observed, event["sensor_id"], ip, event["kind"], data
            )
            links.record(self.db, event_id, session_id, event, data, ip, fingerprint, observed)
            chains.record(self.db, event_id, session_id, event, data, ip, observed)
            self._refresh_session(session_id)
            rules = []
            if event["kind"] == "canary.reused":
                rules.append(("canary_reused", "high", "Synthetic canary credential reused"))
            elif event["kind"] == "canary.followed":
                rules.append(("canary_followed", "medium", "Session notice canary repeated"))
            elif event["kind"] == "canary.issued":
                rules.append(
                    ("credential_requested", "medium", "Decoy service credential requested")
                )
            if event["kind"] == "canary.reused" and session_id:
                summary = chains.session_chains(self.db, session_id)
                if summary.get("patterns"):
                    rules.append(
                        (
                            "canary_chain",
                            "high",
                            "Multi-hop synthetic credential chain observed",
                        )
                    )
                    flags = list(data.get("ttp") or [])
                    if "multi_hop_canary_chain" not in flags:
                        flags.append("multi_hop_canary_chain")
                    data["ttp"] = flags
                    data["chain_patterns"] = summary.get("patterns") or []
                    self.db.execute(
                        "UPDATE events SET data=? WHERE id=?",
                        (json.dumps(data), event_id),
                    )
            elif data.get("command_field"):
                rules.append(("command_submitted", "medium", "Command field submitted to decoy"))
            elif data.get("rpc_method") == "tools/call" or event["kind"] == "decoy.tool":
                rules.append(("tool_invoked", "medium", "Decoy tool invoked"))
            elif data.get("rpc_method") == "resources/read":
                rules.append(("resource_read", "medium", "Decoy MCP resource read"))
            elif data.get("rpc_method") in (
                "tools/list",
                "resources/list",
                "prompts/list",
                "prompts/get",
                "server/discover",
            ):
                rules.append(("mcp_discovery", "low", "MCP service discovery observed"))
            elif event["kind"] == "model.request":
                rules.append(("model_endpoint_used", "medium", "Decoy model endpoint used"))
            elif event["kind"] == "request.rejected":
                rules.append(("request_rejected", "low", "Decoy request rejected"))
            elif data.get("path") in DISCOVERY_ALERT_PATHS:
                rules.append(("agent_discovery", "low", "Agent discovery document requested"))
            elif data.get("path") in ("/openapi.json", "/v1/models", "/api/tags"):
                rules.append(("api_discovery", "low", "Decoy API discovery observed"))
            elif str(data.get("path", "")).startswith("/api/"):
                rules.append(("api_invoked", "medium", "Decoy workspace API invoked"))
            ttp = data.get("ttp") if isinstance(data.get("ttp"), list) else []
            for flag in ttp:
                alert = TTP_ALERTS.get(flag)
                if alert:
                    rules.append(alert)
            for rule in rules:
                self.add_alert(
                    ip,
                    event["sensor_id"],
                    *rule,
                    event_id,
                    observed,
                    session_id,
                    fingerprint,
                    data.get("canary_id"),
                )
            cutoff = (datetime.now(UTC) - timedelta(days=self.settings.retention_days)).isoformat()
            self.db.execute(
                "DELETE FROM events WHERE coalesce(ingested_at, observed_at) < ?", (cutoff,)
            )
            self.db.execute(
                "DELETE FROM events WHERE id <= (SELECT coalesce(max(id),0)-? FROM events)",
                (self.settings.max_events,),
            )
            self.db.execute("DELETE FROM analyses WHERE observed_at < ?", (cutoff,))
            self.db.execute(
                "DELETE FROM analyses WHERE id <= (SELECT coalesce(max(id),0)-? FROM analyses)",
                (self.settings.max_events,),
            )
        return event_id

    def add_alert(
        self,
        ip,
        sensor,
        rule,
        severity,
        title,
        event_id,
        stamp=None,
        session_id=None,
        fingerprint=None,
        canary_id=None,
    ):
        stamp = stamp or now()
        cutoff = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
        # Repeated use of a single synthetic credential is distinct from a new credential.
        if rule == "canary_reused" and isinstance(canary_id, str) and canary_id:
            found = self.db.execute(
                "SELECT 1 FROM alerts a JOIN events e ON e.id=a.event_id "
                "WHERE a.source_ip=? AND a.sensor_id=? AND a.rule=? AND a.observed_at>? "
                "AND a.session_id=? AND json_extract(e.data,'$.canary_id')=? LIMIT 1",
                (ip, sensor, rule, cutoff, session_id, canary_id),
            ).fetchone()
        else:
            found = self.db.execute(
                "SELECT id FROM alerts WHERE source_ip=? AND sensor_id=? AND rule=? AND observed_at>? "
                "AND coalesce(fingerprint,'')=?",
                (ip, sensor, rule, cutoff, fingerprint or ""),
            ).fetchone()
        if not found:
            self.db.execute(
                "INSERT INTO alerts(observed_at,source_ip,sensor_id,rule,severity,title,event_id,session_id,fingerprint) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (stamp, ip, sensor, rule, severity, title, event_id, session_id, fingerprint),
            )

            if self.settings.agent_provider != "off" and severity == "high" and session_id:
                self.db.execute(
                    "INSERT OR IGNORE INTO agent_jobs(event_id,provider,queued) VALUES(?,?,?)",
                    (event_id, self.settings.agent_provider, now()),
                )

    def page(self, table, after_id=0, limit=100, source_ip=None, kind=None, session_id=None):
        if table not in ("events", "alerts", "analyses"):
            raise ValueError("Invalid table")
        if not 1 <= limit <= 500 or after_id < 0:
            raise ValueError("Invalid pagination")
        filters, params = ["id > ?"], [after_id]
        if source_ip:
            filters.append("source_ip = ?")
            params.append(str(ipaddress.ip_address(source_ip)))
        if kind and table == "events":
            filters.append("kind = ?")
            params.append(kind)
        if session_id and table in ("events", "alerts", "analyses"):
            filters.append("session_id = ?")
            params.append(session_id)
        with self.lock:
            rows = self.db.execute(
                f"SELECT * FROM {table} WHERE {' AND '.join(filters)} ORDER BY id LIMIT ?",
                (*params, limit + 1),
            ).fetchall()
            oldest = self.db.execute(f"SELECT min(id) FROM {table}").fetchone()[0]
            history = self.db.execute(
                "SELECT source_id,last_deleted,coalesce((SELECT seq FROM sqlite_sequence WHERE name=?),0) "
                "AS last_assigned FROM stream_history WHERE stream=?",
                (table, table),
            ).fetchone()
        items = [dict(row) for row in rows[:limit]]
        for item in items:
            for key in ("data", "result"):
                if key in item:
                    item[key] = json.loads(item[key])
        return {
            "items": items,
            "next_after_id": items[-1]["id"] if items else after_id,
            "has_more": len(rows) > limit,
            "oldest_available_id": oldest,
            **({"continuity": dict(history)} if history else {}),
            "cursor_expired": bool(
                after_id
                and (
                    after_id < history["last_deleted"]
                    if history
                    else oldest and after_id < oldest - 1
                )
            ),
            "content_trust": "untrusted_network_observations",
        }

    def update_delivery(self, report):
        with self.lock, self.db:
            delivery.record(self.db, report, now())
            cutoff = (datetime.now(UTC) - timedelta(days=self.settings.retention_days)).isoformat()
            self.db.execute("DELETE FROM sensor_delivery WHERE received_at<?", (cutoff,))

    def intelligence(self, minutes=60):
        """Counts from retained observations. Alert counts include deduplication."""
        if not 1 <= minutes <= 1440:
            raise ValueError("Invalid time window")
        cutoff = (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat()
        with self.lock:
            # Keep one result only while the exact window membership is unchanged.
            # total_changes covers this connection, data_version covers other writers.
            version = (self.db.total_changes, self.db.execute("PRAGMA data_version").fetchone()[0])
            cached = self._window
            if (
                cached
                and cached[0] == version
                and cached[1] <= cutoff
                and (cached[2] is None or cutoff <= cached[2])
                and not self.db.in_transaction
            ):
                result = deepcopy(cached[3])
            else:
                self._window = None
                result = self._window_counts(cutoff)
                if not self.db.in_transaction:
                    oldest = self.db.execute(
                        "SELECT min(t) FROM (SELECT min(observed_at) t FROM events WHERE observed_at>=? "
                        "UNION ALL SELECT min(observed_at) FROM alerts WHERE observed_at>=? "
                        "UNION ALL SELECT min(observed) FROM investigation_events WHERE observed>=?)",
                        (cutoff, cutoff, cutoff),
                    ).fetchone()[0]
                    self._window = (version, cutoff, oldest, deepcopy(result))
            result["since"] = cutoff
            result["delivery"] = delivery.summary(
                self.db, datetime.now(UTC), self.settings.retention_days
            )
            return result

    def _window_counts(self, cutoff):
        summary = dict(
            self.db.execute(
                "SELECT count(*) AS events, count(DISTINCT source_ip) AS sources, "
                "count(DISTINCT session_id) AS sessions, max(id) AS last_event_id "
                "FROM events WHERE observed_at>=?",
                (cutoff,),
            ).fetchone()
        )
        rules = self.db.execute(
            "SELECT rule, severity, count(*) AS alerts, max(event_id) AS evidence_id "
            "FROM alerts WHERE observed_at>=? GROUP BY rule,severity ORDER BY alerts DESC,rule",
            (cutoff,),
        ).fetchall()
        reports = investigations.recent(self.db, cutoff)
        recent_links = self.db.execute(
            "SELECT l.origin,l.echo,l.category,l.origin_session,l.echo_session,l.different_address "
            "FROM evidence_links l JOIN events e ON e.id=l.echo "
            "WHERE e.observed_at>=? ORDER BY l.echo DESC LIMIT 5",
            (cutoff,),
        ).fetchall()
        sources = self.db.execute(
            "SELECT source_ip, count(*) AS requests, max(id) AS evidence_id, "
            "max(observed_at) AS last_seen FROM events INDEXED BY events_window WHERE observed_at>=? "
            "AND kind='network.request' GROUP BY source_ip ORDER BY requests DESC,source_ip LIMIT 20",
            (cutoff,),
        ).fetchall()
        return {
            **summary,
            "rules": [dict(row) for row in rules],
            "top_sources": [dict(row) for row in sources],
            "recent_links": [links.describe(self.db, row) for row in recent_links],
            "recent_chains": chains.window_chains(self.db, cutoff),
            "investigations": reports,
            "content_trust": "untrusted_network_observations",
            "authorization": "not_established",
            "ai_attribution": "not_established",
            "model_attribution": "not_established",
        }

    def get_event(self, event_id):
        with self.lock:
            row = self.db.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
        if not row:
            return None
        result = dict(row)
        result["data"] = json.loads(result["data"])
        return result

    def page_sessions(self, after_id="", limit=100, source_ip=None, fingerprint=None):
        if not 1 <= limit <= 500:
            raise ValueError("Invalid pagination")
        filters, params = ["id > ?"], [after_id or ""]
        if source_ip:
            filters.append("source_ip = ?")
            params.append(str(ipaddress.ip_address(source_ip)))
        if fingerprint:
            filters.append("fingerprint = ?")
            params.append(fingerprint)
        with self.lock:
            rows = self.db.execute(
                f"SELECT * FROM sessions WHERE {' AND '.join(filters)} ORDER BY id LIMIT ?",
                (*params, limit + 1),
            ).fetchall()
        items = []
        for row in rows[:limit]:
            item = dict(row)
            item["features"] = json.loads(item["features"] or "{}")
            item["related"] = json.loads(item["related"] or "[]")
            items.append(item)
        return {
            "items": items,
            "next_after_id": items[-1]["id"] if items else after_id,
            "has_more": len(rows) > limit,
            "content_trust": "untrusted_network_observations",
        }

    def latest_analysis(self, session_id):
        with self.lock:
            row = self.db.execute(
                "SELECT through_event,status,result FROM analyses "
                "WHERE session_id=? ORDER BY id DESC LIMIT 1",
                (session_id,),
            ).fetchone()
        if not row:
            return None
        review = {"status": row["status"], "through_event": row["through_event"]}
        if row["status"] == "complete":
            result = json.loads(row["result"])
            for field in (
                "model",
                "intent",
                "review_suggestion",
                "response_following_probability",
                "actor_hypothesis",
            ):
                review[field] = result.get(field)
            if result.get("campaign_assessment"):
                review["campaign_assessment"] = result["campaign_assessment"]
        return review

    def get_session_chains(self, session_id):
        with self.lock:
            row = self.db.execute("SELECT id FROM sessions WHERE id=?", (session_id,)).fetchone()
            if not row:
                return None
            return chains.session_chains(self.db, session_id)

    def get_session(self, session_id):
        with self.lock:
            row = self.db.execute("SELECT * FROM sessions WHERE id=?", (session_id,)).fetchone()
            if not row:
                return None
            report = investigations.report(self.db, session_id)
            evidence_links = links.page(self.db, session_id)
            campaign = links.campaign(self.db, session_id)
            similar_workflows, recurrence = workflows.comparisons(self.db, session_id)
            canary_chains = chains.session_chains(self.db, session_id)
            events = self.db.execute(
                "SELECT id, observed_at, kind, data FROM events WHERE session_id=? AND kind='network.request' "
                "ORDER BY id DESC LIMIT 257",
                (session_id,),
            ).fetchall()
        item = dict(row)
        observations = [
            {"id": e["id"], "kind": e["kind"], "data": json.loads(e["data"])}
            for e in sorted(events[:256], key=lambda row: (row["observed_at"], row["id"]))
        ]
        story = behavior.summarize(observations)
        report["interaction_profile"] = {
            **behavior.interaction_profile(observations, story),
            "window_truncated": len(events) > 256,
        }
        report["same_sensor_workflows"] = recurrence
        item["investigation"] = report
        item["document_behavior"] = {**story, "window_truncated": len(events) > 256}
        item["evidence_links"] = evidence_links
        item["campaign"] = campaign
        item["similar_workflows"] = similar_workflows
        item["canary_chains"] = canary_chains
        item["features"] = json.loads(item["features"] or "{}")
        item["ttp"] = item["features"].get("ttp") or {"flags": [], "counts": {}}
        item["discovery"] = item["features"].get("discovery") or {"documents": []}
        item["related"] = json.loads(item["related"] or "[]")
        return item

    def stats(self):
        with self.lock:
            return {
                "events": self.db.execute("SELECT count(*) FROM events").fetchone()[0],
                "last_event_id": self.db.execute(
                    "SELECT coalesce(max(id),0) FROM events"
                ).fetchone()[0],
                "alerts": self.db.execute("SELECT count(*) FROM alerts").fetchone()[0],
                "sources": self.db.execute(
                    "SELECT count(DISTINCT source_ip) FROM events"
                ).fetchone()[0],
                "sessions": self.db.execute("SELECT count(*) FROM sessions").fetchone()[0],
                "ai_attribution": "not_established",
            }
