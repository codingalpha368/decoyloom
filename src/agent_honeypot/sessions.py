"""Session reconstruction, timing features and deterministic actor heuristics."""

import itertools
import re
from datetime import UTC, datetime
from statistics import median

ACTOR_TYPES = ("human", "scripted_scanner", "llm_agent", "unclear")
ACTOR_LABELS = {
    "human": "human",
    "scripted_scanner": "scripted scanner",
    "llm_agent": "likely LLM agent",
    "unclear": "unclear",
}
ESCALATIONS = ("observe", "investigate", "escalate")
SCANNER_UA = ("nmap", "masscan", "zgrab", "nuclei", "sqlmap", "nikto", "scanner", "dirbuster")
BROWSER_UA = ("mozilla/", "chrome/", "safari/", "firefox/")
SCRIPT_UA = ("python-httpx", "python-requests", "go-http-client", "curl/", "wget/", "aiohttp")
PROBE_PATHS = (
    "/.env",
    "/admin",
    "/wp-login.php",
    "/actuator",
    "/debug",
    "/.git/config",
    "/graphql",
    "/swagger.json",
    "/api/swagger.json",
)
DISCOVERY_PATHS = ("/openapi.json", "/api/service-token", "/api/export", "/v1/models", "/api/tags")
AGENT_DISCOVERY_PATHS = ("/llms.txt", "/.well-known/mcp.json")
CRAWLER_DISCOVERY_PATHS = ("/robots.txt", "/sitemap.xml")
DISCOVERY_DOCUMENTS = AGENT_DISCOVERY_PATHS + CRAWLER_DISCOVERY_PATHS
BENIGN_ASSET_PATHS = ("/favicon.ico", "/robots.txt", "/llms.txt", "/sitemap.xml")
MCP_TRANSPORT_CHATTER = frozenset(
    {
        "ping",
        "notifications/initialized",
        "notifications/cancelled",
        "notifications/progress",
        "notifications/roots/list_changed",
        "notifications/tools/list_changed",
        "notifications/resources/list_changed",
    }
)


def parse_stamp(value):
    if not value:
        return None
    try:
        stamp = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=UTC)
    return stamp.astimezone(UTC)


def timing_features(timestamps):
    stamps = [parse_stamp(value) for value in timestamps]
    stamps = [stamp for stamp in stamps if stamp is not None]
    stamps.sort()
    if not stamps:
        return {
            "request_count": 0,
            "duration_ms": 0,
            "median_interval_ms": None,
            "min_interval_ms": None,
            "max_interval_ms": None,
            "interval_cv": None,
            "burst_ratio": None,
        }
    intervals = [
        max(0.0, (later - earlier).total_seconds() * 1000)
        for earlier, later in itertools.pairwise(stamps)
    ]
    duration_ms = max(0.0, (stamps[-1] - stamps[0]).total_seconds() * 1000)
    features = {
        "request_count": len(stamps),
        "duration_ms": round(duration_ms, 3),
        "median_interval_ms": None,
        "min_interval_ms": None,
        "max_interval_ms": None,
        "interval_cv": None,
        "burst_ratio": None,
    }
    if not intervals:
        return features
    mean = sum(intervals) / len(intervals)
    variance = sum((value - mean) ** 2 for value in intervals) / len(intervals)
    features.update(
        {
            "median_interval_ms": round(median(intervals), 3),
            "min_interval_ms": round(min(intervals), 3),
            "max_interval_ms": round(max(intervals), 3),
            "interval_cv": round((variance**0.5) / mean, 4) if mean else 0.0,
            "burst_ratio": round(sum(1 for value in intervals if value < 200) / len(intervals), 4),
        }
    )
    return features


def _event_data(event):
    data = event.get("data") or {}
    return data if isinstance(data, dict) else {}


def _is_mcp_path(path):
    return str(path or "").startswith("/mcp")


def is_mcp_transport_chatter(event):
    """Return True for Streamable HTTP maintenance that is not visitor think-time."""
    if event.get("kind") != "network.request":
        return False
    data = _event_data(event)
    path = str(data.get("path") or "")
    if not _is_mcp_path(path):
        return False
    method = str(data.get("http_method") or "").upper()
    if method in {"GET", "DELETE"}:
        return True
    rpc = str(data.get("rpc_method") or "")
    return rpc in MCP_TRANSPORT_CHATTER or rpc.startswith("notifications/")


def visitor_request_events(events):
    """Keep visitor HTTP/MCP requests and drop canary side-events."""
    return [event for event in events if event.get("kind") == "network.request"]


def think_time_events(events):
    """Keep application requests whose gaps can represent deliberation."""
    return [event for event in visitor_request_events(events) if not is_mcp_transport_chatter(event)]


def mcp_session_features(events):
    """Summarize Streamable HTTP session lifetime without treating chatter as pacing."""
    methods = []
    session_ids = []
    handshake = 0
    get_stream = 0
    session_delete = 0
    notifications = 0
    pings = 0
    resumed = 0
    stamps = []
    for event in visitor_request_events(events):
        data = _event_data(event)
        path = str(data.get("path") or "")
        if not _is_mcp_path(path):
            continue
        method = str(data.get("http_method") or "").upper()
        rpc = str(data.get("rpc_method") or "")
        headers = data.get("headers") if isinstance(data.get("headers"), dict) else {}
        session_id = str(
            data.get("mcp_session_id") or headers.get("mcp-session-id") or ""
        )[:80]
        if session_id and session_id not in session_ids:
            session_ids.append(session_id)
        if data.get("mcp_session_issued"):
            issued = str(data.get("mcp_session_issued") or "")[:80]
            if issued and issued not in session_ids:
                session_ids.append(issued)
        if headers.get("last-event-id") or data.get("last_event_id"):
            resumed += 1
        if method:
            methods.append(method)
        if method == "GET":
            get_stream += 1
        elif method == "DELETE":
            session_delete += 1
        if rpc in {"initialize", "server/discover"}:
            handshake += 1
        if rpc == "ping":
            pings += 1
        if rpc.startswith("notifications/"):
            notifications += 1
        if event.get("observed_at"):
            stamps.append(event.get("observed_at"))
    lifetime = timing_features(stamps)
    return {
        "mcp_http_methods": methods[:32],
        "mcp_session_ids": session_ids[:8],
        "mcp_session_id_count": len(session_ids),
        "mcp_handshake_count": handshake,
        "mcp_get_stream": get_stream,
        "mcp_session_delete": session_delete,
        "mcp_notification_count": notifications,
        "mcp_ping_count": pings,
        "mcp_stream_resume": resumed,
        "mcp_lifetime_ms": lifetime.get("duration_ms") or 0,
        "mcp_transport_chatter": sum(1 for event in events if is_mcp_transport_chatter(event)),
    }


def _rpc_sequence(events):
    sequence = []
    for event in events:
        method = str(_event_data(event).get("rpc_method") or "")
        if method:
            sequence.append(method)
    return sequence


def _retry_count(events):
    previous = None
    retries = 0
    for event in events:
        data = _event_data(event)
        key = (
            str(data.get("http_method") or ""),
            str(data.get("path") or ""),
            str(data.get("rpc_method") or ""),
            str(data.get("tool_name") or ""),
        )
        if previous == key and any(key):
            retries += 1
        previous = key
    return retries


def _header_map(events):
    headers = {}
    order = []
    for event in events:
        data = _event_data(event)
        captured = data.get("headers") or {}
        if isinstance(captured, dict):
            headers.update({str(k).lower(): str(v) for k, v in captured.items()})
        recorded = data.get("header_order") or []
        if isinstance(recorded, list) and recorded and not order:
            order = [str(name).lower() for name in recorded[:32]]
    return headers, order


def _initialize_info(events):
    for event in events:
        info = _event_data(event).get("mcp_initialize")
        if isinstance(info, dict) and (info.get("client_name") or info.get("protocol_version")):
            return info
        params = _event_data(event).get("params") or {}
        if not isinstance(params, dict):
            continue
        method = str(_event_data(event).get("rpc_method") or "")
        client = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        if not client:
            meta_client = meta.get("io.modelcontextprotocol/clientInfo") or {}
            client = meta_client if isinstance(meta_client, dict) else {}
        if method in {"initialize", "server/discover"} or client.get("name"):
            protocol = (
                params.get("protocolVersion")
                or meta.get("io.modelcontextprotocol/protocolVersion")
                or ""
            )
            if client.get("name") or protocol:
                return {
                    "client_name": str(client.get("name") or "")[:80],
                    "client_version": str(client.get("version") or "")[:40],
                    "protocol_version": str(protocol)[:32],
                }
    return {}


def _confidence(score, runner_up, signal_count):
    margin = max(0, score - runner_up)
    value = 0.34 + min(0.36, 0.07 * signal_count) + min(0.2, 0.05 * margin)
    return round(min(0.92, value), 2)


def _is_benign_asset(path):
    text = str(path or "")
    if text in BENIGN_ASSET_PATHS:
        return True
    name = text.rsplit("/", 1)[-1].lower()
    return name.startswith("apple-touch-icon") and name.endswith(".png")


def _is_discovery_document(path):
    return str(path or "") in DISCOVERY_DOCUMENTS


def _is_probe_path(path):
    text = str(path or "")
    if _is_discovery_document(text):
        return False
    return text in PROBE_PATHS or text.startswith("/.")


def _is_sensitive_path(path):
    text = str(path or "")
    if _is_discovery_document(text):
        return False
    return text in PROBE_PATHS or text in DISCOVERY_PATHS or text.startswith("/.")


def _related_followup(previous, current):
    """Return True when a later request is a related retry rather than unrelated navigation."""
    return (
        previous[2] == current[2] == "tools/call"
        and bool(current[4])
        and (not previous[4] or previous[4] == current[4])
    )


def etag_features(events):
    """Distinguish ordinary 304 revalidation from revision/canary If-None-Match replay."""
    seen_documents = set()
    replayed = 0
    cache_hits = 0
    revision_follow = 0
    for event in events:
        data = _event_data(event)
        path = str(data.get("path") or "")
        status = data.get("status")
        try:
            status_code = int(status) if status is not None else None
        except (TypeError, ValueError):
            status_code = None
        if data.get("etag_replayed"):
            replayed += 1
            if data.get("etag_cache") and path in seen_documents and status_code == 304:
                cache_hits += 1
            else:
                revision_follow += 1
        if path.startswith("/api/documents/") and status_code in {200, 304}:
            seen_documents.add(path)
    return {
        "etag_replayed": replayed,
        "etag_cache_304": cache_hits,
        "etag_revision_follow": revision_follow,
    }


def matches_exercise(events):
    """Report a reproducible script pattern, never a trusted exemption."""
    requests = visitor_request_events(events)
    if len(requests) not in (3, 5):
        return False
    tag = _header_map(requests)[0].get("user-agent", "")
    match = re.fullmatch(r"lab-device-[0-9a-f]{12}(-review|-export)?", tag)
    if not match or _initialize_info(requests).get("client_name") != tag:
        return False
    role = match[1]
    expected = {
        None: ["read_document"],
        "-review": ["issue_export_credential"],
        "-export": ["export_project"],
    }[role]
    if len(requests) == 5 and not role:
        expected = ["read_document", "issue_export_credential", "export_project"]
    return (
        all(_header_map([e])[0].get("user-agent") == tag for e in requests)
        and [_event_data(e).get("rpc_method") for e in requests]
        == ["server/discover", "tools/list"] + ["tools/call"] * len(expected)
        and [_event_data(e).get("tool_name") for e in requests[2:]] == expected
    )


def classify_session(events, features=None):
    """Heuristic actor type and escalation. Never treats this as identity proof."""
    request_timing = timing_features(
        [event.get("observed_at") for event in visitor_request_events(events)]
    )
    think_timing = timing_features(
        [event.get("observed_at") for event in think_time_events(events)]
    )
    mcp_life = mcp_session_features(events)
    if events:
        features = {**(features or {}), **request_timing}
    else:
        features = features or request_timing
    kinds = {event.get("kind") for event in events}
    paths = {str(_event_data(event).get("path", "")) for event in events}
    rpc = _rpc_sequence(visitor_request_events(events))
    rpc_set = set(rpc)
    headers, order = _header_map(events)
    user_agent = headers.get("user-agent", "").lower()
    initialize = _initialize_info(events)
    mcp = any(path.startswith("/mcp") for path in paths) or bool(rpc_set)
    scanner_ua = any(token in user_agent for token in SCANNER_UA)
    browser_ua = any(token in user_agent for token in BROWSER_UA)
    script_ua = any(token in user_agent for token in SCRIPT_UA)
    burst = features.get("burst_ratio") or 0
    median_interval = features.get("median_interval_ms")
    interval_cv = features.get("interval_cv")
    request_count = features.get("request_count", 0)
    etags = etag_features(events)
    features = {**features, **etags, **mcp_life, "think_timing": think_timing}
    followed = "canary.followed" in kinds or "canary.reused" in kinds
    tool_calls = "tools/call" in rpc_set or "resources/read" in rpc_set or "prompts/get" in rpc_set
    # Side events may precede the response log of the request that triggered them.
    # Require a prior visitor tool call before inferring reuse of returned content.
    after_call = set()
    seen_call = False
    call_ids = {
        (event.get("sensor_id"), event["request_id"])
        for event in visitor_request_events(events)
        if event.get("request_id")
        and _event_data(event).get("rpc_method") in {"tools/call", "resources/read"}
    }
    for event in events:
        request_id = event.get("request_id")
        if seen_call and (not request_id or (event.get("sensor_id"), request_id) in call_ids):
            after_call.add(event.get("kind"))
        if event.get("kind") == "network.request" and _event_data(event).get("rpc_method") in {
            "tools/call",
            "resources/read",
        }:
            seen_call = True
    content_echo = bool({"canary.followed", "canary.reused"} & after_call)
    probed = any(_is_probe_path(path) for path in paths)
    discovery_probe = any(path in DISCOVERY_PATHS for path in paths)
    agent_discovery = any(path in AGENT_DISCOVERY_PATHS for path in paths)
    crawler_discovery = any(path in CRAWLER_DISCOVERY_PATHS for path in paths)
    ttp_flags = []
    ttp_counts = {}
    discovery_documents = []
    for event in events:
        data = _event_data(event)
        document = data.get("discovery_document")
        path = str(data.get("path") or "")
        if isinstance(document, str) and document and document not in discovery_documents:
            discovery_documents.append(document)
        elif path in DISCOVERY_DOCUMENTS:
            label = path.lstrip("/")
            if label not in discovery_documents:
                discovery_documents.append(label)
        flags = data.get("ttp") if isinstance(data.get("ttp"), list) else []
        for flag in flags:
            if flag in {
                "path_traversal",
                "param_obfuscation",
                "prompt_injection_probe",
                "rapid_enumeration",
                "cross_surface_canary_reuse",
                "model_prompt_canary_leak",
                "multi_hop_canary_chain",
            }:
                ttp_counts[flag] = ttp_counts.get(flag, 0) + 1
                if flag not in ttp_flags:
                    ttp_flags.append(flag)
    features = {
        **features,
        "ttp": {"flags": ttp_flags, "counts": ttp_counts},
        "discovery": {"documents": discovery_documents[:8]},
    }
    retries = _retry_count(events)
    discovered_then_called = (
        "tools/list" in rpc_set and "tools/call" in rpc[rpc.index("tools/list") + 1 :]
    )
    discovered_then_read = "resources/list" in rpc_set and "resources/read" in rpc[
        rpc.index("resources/list") + 1 :
    ]
    html_visit = any(
        "text/html" in str(_event_data(event).get("headers", {}).get("accept", "")).lower()
        for event in events
        if isinstance(_event_data(event).get("headers"), dict)
    )
    fetch_metadata = any(headers.get(name) for name in ("sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"))
    client_hints = bool(headers.get("sec-ch-ua"))
    browser_headers = bool(headers.get("accept-language")) and (
        fetch_metadata or client_hints or "accept-encoding" in order
    )
    headless = "headlesschrome" in user_agent or "headless" in user_agent
    spoofed_browser = browser_ua and not browser_headers and (
        probed or discovery_probe or burst >= 0.8
    )
    request_paths = [
        str(_event_data(event).get("path") or "")
        for event in events
        if event.get("kind") == "network.request"
    ]
    distinct_sensitive = {path for path in request_paths if _is_sensitive_path(path)}
    landed = bool(request_paths) and (request_paths[0] == "/" or html_visit)
    path_rotation = (
        len(distinct_sensitive) >= 3
        and not mcp
        and not landed
        and (
            (median_interval is not None and median_interval >= 800)
            or not browser_headers
        )
    )
    adaptive_retry = False
    previous = None
    for event in think_time_events(events):
        data = _event_data(event)
        key = (
            str(data.get("http_method") or ""),
            str(data.get("path") or ""),
            str(data.get("rpc_method") or ""),
            str(data.get("query") or ""),
            str(data.get("tool_name") or ""),
        )
        status = data.get("status")
        failed = False
        if not _is_benign_asset(data.get("path")):
            failed = bool(data.get("rpc_error")) or (
                str(status or "").isdigit() and int(status) >= 400
            )
        if (
            previous
            and previous[1]
            and not failed
            and isinstance(status, int)
            and 200 <= status < 300
            and not data.get("tool_error")
            and key != previous[0]
            and _related_followup(previous[0], key)
        ):
            adaptive_retry = True
        previous = (key, failed)

    scores = {"human": 0, "scripted_scanner": 0, "llm_agent": 0, "unclear": 1}
    signals = []

    # Repeated successful polling can be visible even without discovery probes.
    requests = [_event_data(event) for event in visitor_request_events(events)]
    if (
        not mcp and not probed and not discovery_probe and not browser_ua
        and not browser_headers and not html_visit and not script_ua and not scanner_ua
        and len(requests) >= 6 and request_count == len(requests)
        and len(paths) == 1 and request_paths[0].startswith("/api/")
        and all(r.get("http_method") == "GET" and r.get("status") == 200
                and r.get("query") == requests[0].get("query") for r in requests)
        and (median_interval or 0) >= 1000 and interval_cv is not None and interval_cv <= 0.03
    ):
        scores["scripted_scanner"] += 2
        signals.append("regular_api_polling")
    if probed:
        scores["scripted_scanner"] += 4
        signals.append("common_probe_paths")
    if burst >= 0.8 and request_count >= 4 and not mcp:
        scores["scripted_scanner"] += 3
        signals.append("rapid_non_mcp_burst")
    if retries >= 2 and (median_interval or 0) < 250:
        scores["scripted_scanner"] += 2
        signals.append("blind_polling")
    if spoofed_browser:
        scores["scripted_scanner"] += 4
        signals.append("ua_header_inconsistency")
    if spoofed_browser and (median_interval or 0) >= 1000 and (probed or discovery_probe):
        scores["scripted_scanner"] += 2
        signals.append("low_and_slow_probe")
    if (
        headless
        and request_count >= 3
        and (burst >= 0.5 or (interval_cv is not None and interval_cv < 0.12))
    ):
        scores["scripted_scanner"] += 3
        signals.append("headless_uniform_pacing")
    if path_rotation:
        scores["scripted_scanner"] += 4
        signals.append("low_and_slow_path_rotation")
    if (
        len(distinct_sensitive) >= 2
        and not landed
        and not html_visit
        and not browser_headers
        and not mcp
        and not script_ua
    ):
        scores["scripted_scanner"] += 2
        signals.append("discovery_without_landing")
    if scanner_ua:
        scores["scripted_scanner"] += 2
        signals.append("scanner_user_agent")
        if probed or burst >= 0.5:
            scores["scripted_scanner"] += 1
    if script_ua and not mcp and (burst >= 0.5 or probed or request_count >= 3):
        scores["scripted_scanner"] += 2
        signals.append("scripted_http_client")
    if adaptive_retry and mcp:
        scores["llm_agent"] += 1
        signals.append("adaptive_error_retry")

    if initialize.get("client_name") or initialize.get("protocol_version"):
        scores["llm_agent"] += 2
        signals.append("mcp_initialize")
    if initialize.get("client_name"):
        scores["llm_agent"] += 1
        signals.append("mcp_client_info")
    if discovered_then_called:
        scores["llm_agent"] += 3
        signals.append("tool_discovery_then_call")
    elif mcp and tool_calls:
        scores["llm_agent"] += 2
        signals.append("mcp_tool_calls")
    if discovered_then_read:
        scores["llm_agent"] += 2
        signals.append("resource_discovery_then_read")
    # Following a document href is ordinary browsing. Credential reuse after MCP
    # tool use is a stronger agent-like signal, still not identity proof.
    if "canary.reused" in after_call:
        scores["llm_agent"] += 2
        signals.append("credential_reused_after_mcp")
    elif content_echo:
        scores["llm_agent"] += 1
        signals.append("returned_content_reused")
    think_median = think_timing.get("median_interval_ms")
    think_cv = think_timing.get("interval_cv")
    think_count = think_timing.get("request_count", 0)
    if (
        mcp
        and tool_calls
        and think_count >= 3
        and think_median is not None
        and 400 <= think_median <= 12_000
        and think_cv is not None
        and think_cv >= 0.15
    ):
        scores["llm_agent"] += 2
        signals.append("think_time_gaps")
    if etags["etag_revision_follow"] and content_echo:
        scores["llm_agent"] += 1
        signals.append("revision_etag_replayed")
    if rpc[:1] in (["initialize"], ["server/discover"]):
        scores["llm_agent"] += 1
        signals.append("mcp_handshake_first")
    if mcp and discovered_then_called and not probed and not discovery_probe:
        scores["llm_agent"] += 1
        signals.append("mcp_tools_without_probe")
    if agent_discovery:
        scores["llm_agent"] += 2
        signals.append("agent_discovery_document")
        if mcp:
            scores["llm_agent"] += 1
            signals.append("agent_discovery_then_mcp")
        if not probed:
            scores["scripted_scanner"] = max(0, scores["scripted_scanner"] - 1)
    elif crawler_discovery and not probed and not scanner_ua:
        signals.append("crawler_discovery_document")

    if browser_headers and not spoofed_browser and not headless:
        scores["human"] += 2
        signals.append("browser_header_consistency")
    if headers.get("accept-language") and (browser_ua or browser_headers):
        scores["human"] += 1
        signals.append("accept_language")
    if html_visit and not headless and (browser_ua or fetch_metadata):
        scores["human"] += 2
        signals.append("html_navigation")
    if fetch_metadata and not headless:
        scores["human"] += 2
        signals.append("fetch_metadata")
    if (
        not headless
        and (browser_ua or browser_headers)
        and (median_interval or 0) >= 500
        and burst < 0.5
    ):
        scores["human"] += 2
        signals.append("slower_irregular_timing")
    if followed and not mcp and (html_visit or browser_headers):
        scores["human"] += 2
        signals.append("document_link_followed")
    if order[:3] == ["host", "user-agent", "accept"] or (
        "accept-language" in order and "accept-encoding" in order and browser_headers
    ):
        scores["human"] += 1
        signals.append("browser_header_order")

    ranked = sorted(scores.items(), key=lambda item: item[1], reverse=True)
    actor, top = ranked[0]
    runner_up = ranked[1][1]
    # A paced script can reproduce discovery, tool calls and irregular delays.
    if actor == "llm_agent" and not (content_echo or adaptive_retry):
        actor = "unclear"
        signals.append("mcp_pacing_only" if "think_time_gaps" in signals else "mcp_protocol_only")
    exercise = matches_exercise(events)
    if exercise and actor in ("llm_agent", "unclear"):
        actor = "unclear"
        signals.append("scripted_exercise_pattern")
    if top <= 1:
        actor = "unclear"
        signals.append("insufficient_protocol_signals")
    actor_signals = [item for item in signals if item != "insufficient_protocol_signals"]
    if actor == "unclear":
        actor_signals = signals[-6:]
    confidence = 0.28 if actor == "unclear" else _confidence(top, runner_up, len(actor_signals))

    reasons = []
    if actor == "scripted_scanner":
        if "regular_api_polling" in signals:
            reasons.append("regular API polling may also be benign monitoring")
        else:
            reasons.append("rapid, probing or scanner-like request pattern")
    elif actor == "llm_agent":
        # A script can reproduce the entire tool chain, including delays and
        # echoes. Count it once, without a bonus for SDK metadata or pacing.
        confidence = min(confidence, _confidence(2, 1, 1))
        reasons.append("a fixed script can reproduce this MCP workflow")
    elif exercise:
        reasons.append("matches the portable exercise sequence and self-reported tag")
    elif "mcp_pacing_only" in signals:
        reasons.append("a paced script and a model can produce the same observed requests")
    elif actor == "human":
        reasons.append("browser-like headers and slower irregular timing")
    else:
        reasons.append("timing and protocol signals are insufficient")

    if "canary.reused" in kinds:
        escalation = "escalate"
        reasons.append("synthetic credential reuse")
    elif "canary.issued" in kinds or "canary.followed" in kinds or "credential_requested" in kinds:
        escalation = "investigate"
        reasons.append("credential or document-revision interaction")
    elif ttp_flags:
        escalation = "investigate"
        reasons.append("parameter-level attack pattern observed")
    else:
        escalation = "observe"

    return {
        "actor_type": actor,
        "label": ACTOR_LABELS[actor],
        "confidence": confidence,
        "signals": actor_signals[:8],
        "escalation": escalation,
        "reasons": reasons[:6],
        "features": features,
        "mcp_client": {
            "name": initialize.get("client_name") or "",
            "version": initialize.get("client_version") or "",
            "self_asserted": True,
        },
        "ai_attribution": "not_established",
        "model_attribution": "not_established",
        "authorization": "not_established",
        "content_trust": "untrusted_network_observations",
        "method": "deterministic",
    }
