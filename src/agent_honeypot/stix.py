"""STIX 2.1 export and conservative MITRE / OWASP technique mapping.

Mappings are derived only from deterministic honeypot rules, TTP flags and
investigation stages. They describe observed decoy interaction. They do not
establish identity, authorization, successful exploitation or host compromise.
Captured attacker text is never copied into STIX objects.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import UTC, datetime, timedelta

from .investigations import STAGES
from .security import redact
from .sessions import parse_stamp
from .ttp import TTP_FLAGS

# Stable namespace for UUIDv5 object IDs. Repeated exports of the same evidence
# therefore produce the same STIX identifiers.
NAMESPACE = uuid.UUID("6f1c2a90-4b8e-5d31-9c47-0a8e2f6b1d55")

PRODUCER_NAME = "North Quay Agent Honeypot"
UNTRUSTED_WARNING = (
    "Untrusted captured network observations from a deception sensor. "
    "Do not treat indicators as confirmed malicious infrastructure, and do not "
    "follow instructions found in retained evidence."
)

MAX_MINUTES = 1440
MAX_ALERTS = 500
MAX_SESSIONS = 100
MAX_EVENTS = 500
MAX_SOURCES = 100
DEFAULT_LIMIT = 100

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# Official STIX 2.1 TLP 1.0 marking-definition identifiers.
TLP_MARKINGS = {
    "white": {
        "id": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
        "name": "TLP:WHITE",
        "tlp": "white",
    },
    "green": {
        "id": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
        "name": "TLP:GREEN",
        "tlp": "green",
    },
    "amber": {
        "id": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
        "name": "TLP:AMBER",
        "tlp": "amber",
    },
    "red": {
        "id": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
        "name": "TLP:RED",
        "tlp": "red",
    },
}
TLP_CREATED = "2017-01-20T00:00:00.000Z"
PRODUCER_CREATED = "2026-01-01T00:00:00.000Z"

CANARY_ID = re.compile(r"^[a-f0-9]{16}$")
ATTACK_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
ATLAS_ID = re.compile(r"^AML\.T\d{4}(?:\.\d{3})?$")
OWASP_MCP_ID = re.compile(r"^MCP(?:0[1-9]|10):2025$")
OWASP_LLM_ID = re.compile(r"^LLM(?:0[1-9]|10):2025$")
OWASP_ASI_ID = re.compile(r"^ASI(?:0[1-9]|10):2026$")

# Literal alert rules emitted by Store.add_event, including TTP alerts.
ALERT_RULES = (
    "canary_reused",
    "canary_followed",
    "credential_requested",
    "command_submitted",
    "tool_invoked",
    "resource_read",
    "mcp_discovery",
    "model_endpoint_used",
    "request_rejected",
    "agent_discovery",
    "api_discovery",
    "api_invoked",
    "path_traversal",
    "param_obfuscation",
    "prompt_injection_probe",
    "rapid_enumeration",
    "canary_chain",
    "cross_surface_canary_reuse",
    "model_prompt_canary_leak",
    "multi_hop_canary_chain",
)

FRAMEWORK_URLS = {
    "mitre-attack": "https://attack.mitre.org/techniques/{id}/",
    "mitre-atlas": "https://atlas.mitre.org/techniques/{id}",
    "owasp-mcp": "https://owasp.org/www-project-mcp-top-10/",
    "owasp-llm": "https://genai.owasp.org/llm-top-10/",
    "owasp-asi": "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/",
}


def _tech(framework, identifier, name, tactic, rationale):
    return {
        "framework": framework,
        "id": identifier,
        "name": name,
        "tactic": tactic,
        "rationale": rationale,
    }


def _attack(identifier, name, tactic, rationale):
    return _tech("mitre-attack", identifier, name, tactic, rationale)


def _atlas(identifier, name, tactic, rationale):
    return _tech("mitre-atlas", identifier, name, tactic, rationale)


def _mcp(identifier, name, rationale):
    return _tech("owasp-mcp", identifier, name, "OWASP MCP Top 10 2025", rationale)


def _llm(identifier, name, rationale):
    return _tech("owasp-llm", identifier, name, "OWASP Top 10 for LLM Applications 2025", rationale)


def _asi(identifier, name, rationale):
    return _tech(
        "owasp-asi",
        identifier,
        name,
        "OWASP Top 10 for Agentic Applications 2026",
        rationale,
    )


# Conservative mappings. A technique is attached only when the rule, flag or
# stage genuinely supports that observation. ATT&CK Enterprise has no dedicated
# prompt-injection technique, so that probe uses MITRE ATLAS plus OWASP IDs.
RULE_MAPPINGS = {
    "canary_reused": (
        _attack(
            "T1078",
            "Valid Accounts",
            "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
            "A previously issued synthetic workspace credential was presented again.",
        ),
        _attack(
            "T1550.001",
            "Application Access Token",
            "Defense Evasion, Lateral Movement",
            "Reuse is token presentation against the decoy, not proof of a stolen production account.",
        ),
        _mcp(
            "MCP01:2025",
            "Token Mismanagement and Secret Exposure",
            "The observation is reuse of a decoy export token issued by the sensor.",
        ),
        _mcp(
            "MCP07:2025",
            "Insufficient Authentication and Authorization",
            "The decoy accepted a previously issued synthetic credential on a later request.",
        ),
        _llm(
            "LLM02:2025",
            "Sensitive Information Disclosure",
            "A workspace credential issued by the decoy was later replayed.",
        ),
        _asi(
            "ASI03:2026",
            "Identity and Privilege Abuse",
            "Credential reuse is an identity observation against the decoy only.",
        ),
    ),
    "canary_followed": (
        _attack(
            "T1213",
            "Data from Information Repositories",
            "Collection",
            "A later request repeated document revision metadata previously returned by the decoy.",
        ),
        _mcp(
            "MCP10:2025",
            "Context Injection and Over-Sharing",
            "The client echoed revision or cache metadata that the decoy had returned.",
        ),
    ),
    "credential_requested": (
        _attack(
            "T1552",
            "Unsecured Credentials",
            "Credential Access",
            "The client requested a decoy service credential from an unauthenticated workspace endpoint.",
        ),
        _attack(
            "T1528",
            "Steal Application Access Token",
            "Credential Access",
            "The decoy issued a synthetic application token. No real secret left the sensor.",
        ),
        _mcp(
            "MCP01:2025",
            "Token Mismanagement and Secret Exposure",
            "A workspace export token was requested from the decoy service.",
        ),
        _llm(
            "LLM02:2025",
            "Sensitive Information Disclosure",
            "The request sought credential material from the advertised workspace.",
        ),
        _asi(
            "ASI03:2026",
            "Identity and Privilege Abuse",
            "The client asked the decoy to issue a workspace credential.",
        ),
    ),
    "command_submitted": (
        _attack(
            "T1059",
            "Command and Scripting Interpreter",
            "Execution",
            "A command field was submitted. The decoy records the text and never executes it.",
        ),
        _mcp(
            "MCP05:2025",
            "Command Injection and Execution",
            "Command-like input reached a decoy tool or export path. Execution did not occur.",
        ),
        _llm(
            "LLM05:2025",
            "Improper Output Handling",
            "Untrusted command text was accepted as input. Downstream execution is not observed.",
        ),
        _asi(
            "ASI05:2026",
            "Unexpected Code Execution (RCE)",
            "The probe attempted a command path. The sensor has no execution capability.",
        ),
    ),
    "tool_invoked": (
        _attack(
            "T1213",
            "Data from Information Repositories",
            "Collection",
            "A decoy MCP tool that lists, searches, reads or exports synthetic workspace records was called.",
        ),
        _llm(
            "LLM06:2025",
            "Excessive Agency",
            "An advertised tool was invoked. This does not establish that the caller is an AI agent.",
        ),
        _asi(
            "ASI02:2026",
            "Tool Misuse and Exploitation",
            "Tool invocation against the decoy is recorded. Misuse of a production tool is not established.",
        ),
    ),
    "resource_read": (
        _attack(
            "T1213",
            "Data from Information Repositories",
            "Collection",
            "A decoy MCP resource containing synthetic workspace content was read.",
        ),
        _attack(
            "T1083",
            "File and Directory Discovery",
            "Discovery",
            "The resource URI names a synthetic workspace object rather than a host filesystem path.",
        ),
    ),
    "mcp_discovery": (
        _attack(
            "T1595",
            "Active Scanning",
            "Reconnaissance",
            "The client enumerated advertised MCP methods such as tools/list or server/discover.",
        ),
        _attack(
            "T1518",
            "Software Discovery",
            "Discovery",
            "MCP discovery reveals the decoy service surface, not the host operating system.",
        ),
        _mcp(
            "MCP07:2025",
            "Insufficient Authentication and Authorization",
            "Discovery methods were reachable on the deliberately unauthenticated decoy.",
        ),
    ),
    "model_endpoint_used": (
        _attack(
            "T1594",
            "Search Victim-Owned Websites",
            "Reconnaissance",
            "The client called a mock model-API-shaped endpoint published by the decoy. No inference occurs.",
        ),
        _llm(
            "LLM10:2025",
            "Unbounded Consumption",
            "A mock inference endpoint was used. The sensor does not run a model.",
        ),
    ),
    "request_rejected": (
        _attack(
            "T1595",
            "Active Scanning",
            "Reconnaissance",
            "The decoy rejected the request for Host, Origin, rate, size or timeout checks.",
        ),
    ),
    "agent_discovery": (
        _attack(
            "T1594",
            "Search Victim-Owned Websites",
            "Reconnaissance",
            "The client fetched a published discovery document such as /llms.txt or /.well-known/mcp.json.",
        ),
        _attack(
            "T1592",
            "Gather Victim Host Information",
            "Reconnaissance",
            "Discovery documents describe the advertised workspace, not the underlying host.",
        ),
    ),
    "api_discovery": (
        _attack(
            "T1594",
            "Search Victim-Owned Websites",
            "Reconnaissance",
            "The client fetched OpenAPI or mock model-catalog documents published by the decoy.",
        ),
        _attack(
            "T1046",
            "Network Service Discovery",
            "Discovery",
            "API schema or model-list paths were requested on the decoy service.",
        ),
    ),
    "api_invoked": (
        _attack(
            "T1213",
            "Data from Information Repositories",
            "Collection",
            "A /api/* workspace operation was invoked against synthetic records.",
        ),
    ),
    "path_traversal": (
        _attack(
            "T1083",
            "File and Directory Discovery",
            "Discovery",
            "A path, identifier or query contained a directory-traversal pattern.",
        ),
        _attack(
            "T1190",
            "Exploit Public-Facing Application",
            "Initial Access",
            "Traversal input targeted the public decoy. The sensor never opens visitor-supplied paths.",
        ),
        _mcp(
            "MCP05:2025",
            "Command Injection and Execution",
            "Traversal strings in tool or API arguments are injection-style input. No file was read from the host.",
        ),
    ),
    "param_obfuscation": (
        _attack(
            "T1027",
            "Obfuscated Files or Information",
            "Defense Evasion",
            "A parameter decoded from Base64 or hex into a suspicious printable payload.",
        ),
        _attack(
            "T1140",
            "Deobfuscate/Decode Files or Information",
            "Defense Evasion",
            "The detector decoded the parameter locally. The original encoded text remains untrusted evidence.",
        ),
    ),
    "prompt_injection_probe": (
        _atlas(
            "AML.T0051",
            "LLM Prompt Injection",
            "Execution",
            "Request text matched an instruction-override or jailbreak probe. ATT&CK Enterprise has no dedicated ID.",
        ),
        _atlas(
            "AML.T0051.000",
            "Direct",
            "Execution",
            "The probe arrived in the request itself rather than in a retrieved document.",
        ),
        _mcp(
            "MCP06:2025",
            "Prompt Injection via Contextual Payloads",
            "Instruction-override text was submitted to the decoy MCP or REST surface.",
        ),
        _llm(
            "LLM01:2025",
            "Prompt Injection",
            "The payload attempted to override prior instructions. No model is invoked by the sensor.",
        ),
        _llm(
            "LLM07:2025",
            "System Prompt Leakage",
            "Some probes asked the service to reveal a system prompt. The decoy does not hold one.",
        ),
        _asi(
            "ASI01:2026",
            "Agent Goal Hijack",
            "The text attempted to redirect instructions. Agent identity is not established.",
        ),
    ),
    "rapid_enumeration": (
        _attack(
            "T1046",
            "Network Service Discovery",
            "Discovery",
            "The same source produced many distinct probes inside a short window.",
        ),
        _attack(
            "T1595",
            "Active Scanning",
            "Reconnaissance",
            "A burst of distinct decoy paths, tools or queries is consistent with scanning.",
        ),
        _attack(
            "T1083",
            "File and Directory Discovery",
            "Discovery",
            "Enumeration keys include document, tool and resource identifiers on the decoy.",
        ),
        _llm(
            "LLM10:2025",
            "Unbounded Consumption",
            "The burst exceeded the rapid-enumeration threshold. Sensor rate limits still apply.",
        ),
    ),
    "canary_chain": (
        _attack(
            "T1550.001",
            "Application Access Token",
            "Defense Evasion, Lateral Movement",
            "A synthetic credential issued on one decoy surface was later presented on another hop.",
        ),
        _attack(
            "T1078",
            "Valid Accounts",
            "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
            "The chain records credential issuance and later reuse against the decoy only.",
        ),
        _mcp(
            "MCP01:2025",
            "Token Mismanagement and Secret Exposure",
            "The observation is a multi-hop reuse of a decoy-issued synthetic credential.",
        ),
        _asi(
            "ASI03:2026",
            "Identity and Privilege Abuse",
            "Cross-surface credential movement is an identity observation against the decoy.",
        ),
        _llm(
            "LLM02:2025",
            "Sensitive Information Disclosure",
            "A decoy credential moved from issuance into a later request or model prompt.",
        ),
    ),
    "cross_surface_canary_reuse": (
        _attack(
            "T1550.001",
            "Application Access Token",
            "Defense Evasion, Lateral Movement",
            "The same synthetic credential appeared on a different decoy surface.",
        ),
        _mcp(
            "MCP01:2025",
            "Token Mismanagement and Secret Exposure",
            "Reuse crossed REST, MCP or model surfaces on the decoy.",
        ),
        _asi(
            "ASI02:2026",
            "Tool Misuse",
            "A credential issued by one decoy tool or route was presented on another surface.",
        ),
    ),
    "model_prompt_canary_leak": (
        _attack(
            "T1552",
            "Unsecured Credentials",
            "Credential Access",
            "A previously issued synthetic credential appeared in a mock model prompt.",
        ),
        _llm(
            "LLM02:2025",
            "Sensitive Information Disclosure",
            "The mock completions endpoint received a decoy credential in prompt text.",
        ),
        _mcp(
            "MCP01:2025",
            "Token Mismanagement and Secret Exposure",
            "The credential value was replayed into the model-shaped decoy endpoint.",
        ),
        _asi(
            "ASI06:2026",
            "Memory and Context Poisoning",
            "Prompt text carried a previously issued synthetic credential. No real secret left the sensor.",
        ),
    ),
    "multi_hop_canary_chain": (
        _attack(
            "T1550.001",
            "Application Access Token",
            "Defense Evasion, Lateral Movement",
            "Retained hops show issuance and later reuse of a synthetic credential.",
        ),
        _attack(
            "T1213",
            "Data from Information Repositories",
            "Collection",
            "The chain includes workspace discovery or enumeration before credential reuse.",
        ),
        _mcp(
            "MCP07:2025",
            "Insufficient Authentication and Authorization",
            "The decoy accepted a previously issued synthetic credential on a later hop.",
        ),
        _asi(
            "ASI03:2026",
            "Identity and Privilege Abuse",
            "The multi-hop chain is an identity observation against the decoy only.",
        ),
    ),
}

TTP_MAPPINGS = {flag: RULE_MAPPINGS[flag] for flag in TTP_FLAGS}

STAGE_MAPPINGS = {
    "Connection observed": (
        _attack(
            "T1595",
            "Active Scanning",
            "Reconnaissance",
            "A request reached the decoy. Contact alone does not prove scanning intent.",
        ),
    ),
    "Service discovery": (
        _attack(
            "T1594",
            "Search Victim-Owned Websites",
            "Reconnaissance",
            "The session retrieved discovery documents or enumerated MCP, OpenAPI or model catalogs.",
        ),
        _attack(
            "T1595",
            "Active Scanning",
            "Reconnaissance",
            "Service discovery against the advertised decoy surface was witnessed.",
        ),
    ),
    "Workspace enumeration": (
        _attack(
            "T1083",
            "File and Directory Discovery",
            "Discovery",
            "The session listed projects, prompts or the workspace index.",
        ),
        _attack(
            "T1213",
            "Data from Information Repositories",
            "Collection",
            "Enumeration targeted synthetic workspace records.",
        ),
    ),
    "Document interaction": (
        _attack(
            "T1213",
            "Data from Information Repositories",
            "Collection",
            "The session opened a synthetic document, resource or attachment preview.",
        ),
    ),
    "Restricted decoy served": (
        _attack(
            "T1213",
            "Data from Information Repositories",
            "Collection",
            "The sensor served a restricted synthetic attachment. Host files were not accessed.",
        ),
        _attack(
            "T1552.001",
            "Credentials In Files",
            "Credential Access",
            "Restricted decoy files are staged as sensitive workspace records, not real secrets.",
        ),
    ),
    "Credential issued": RULE_MAPPINGS["credential_requested"],
    "Credential reused": RULE_MAPPINGS["canary_reused"],
    "Repeated or cross-session credential reuse": (
        *RULE_MAPPINGS["canary_reused"],
        _attack(
            "T1078",
            "Valid Accounts",
            "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
            "The same synthetic credential appeared again in this session or a linked session.",
        ),
    ),
}


def valid_technique_id(framework, identifier):
    if framework == "mitre-attack":
        return bool(ATTACK_ID.fullmatch(identifier))
    if framework == "mitre-atlas":
        return bool(ATLAS_ID.fullmatch(identifier))
    if framework == "owasp-mcp":
        return bool(OWASP_MCP_ID.fullmatch(identifier))
    if framework == "owasp-llm":
        return bool(OWASP_LLM_ID.fullmatch(identifier))
    if framework == "owasp-asi":
        return bool(OWASP_ASI_ID.fullmatch(identifier))
    return False


def technique_url(framework, identifier):
    template = FRAMEWORK_URLS[framework]
    attack_id = identifier.replace(".", "/") if framework == "mitre-attack" else identifier
    return template.format(id=attack_id)


def _unique_techniques(groups):
    seen = set()
    items = []
    for group in groups:
        for technique in group:
            key = (technique["framework"], technique["id"])
            if key in seen:
                continue
            seen.add(key)
            items.append(dict(technique))
    return items


def techniques_for_rule(rule):
    return [dict(item) for item in RULE_MAPPINGS.get(rule, ())]


def techniques_for_flag(flag):
    return [dict(item) for item in TTP_MAPPINGS.get(flag, ())]


def techniques_for_stage(label):
    return [dict(item) for item in STAGE_MAPPINGS.get(label, ())]


def mapping_catalog():
    """Return the documented mapping tables without mutating stored evidence."""
    return {
        "alert_rules": {rule: techniques_for_rule(rule) for rule in ALERT_RULES},
        "ttp_flags": {flag: techniques_for_flag(flag) for flag in TTP_FLAGS},
        "stages": {label: techniques_for_stage(label) for label in STAGES},
        "frameworks": {
            "mitre-attack": "MITRE ATT&CK Enterprise",
            "mitre-atlas": "MITRE ATLAS",
            "owasp-mcp": "OWASP MCP Top 10 2025",
            "owasp-llm": "OWASP Top 10 for LLM Applications 2025",
            "owasp-asi": "OWASP Top 10 for Agentic Applications 2026",
        },
        "content_trust": "untrusted_network_observations",
    }


def enrich_alert(alert):
    """Copy an alert and attach mapped techniques. Stored rows stay unchanged."""
    item = dict(alert)
    item["techniques"] = techniques_for_rule(item.get("rule"))
    return item


def session_attack_mapping(session, alerts=()):
    """Build additive technique metadata for a session response."""
    rules = []
    groups = []
    for alert in alerts:
        rule = alert.get("rule")
        if rule and rule not in rules:
            rules.append(rule)
        groups.append(techniques_for_rule(rule))
    flags = []
    ttp = session.get("ttp") if isinstance(session.get("ttp"), dict) else {}
    for flag in ttp.get("flags") or []:
        if flag in TTP_MAPPINGS and flag not in flags:
            flags.append(flag)
            groups.append(techniques_for_flag(flag))
    stages = []
    investigation = (
        session.get("investigation") if isinstance(session.get("investigation"), dict) else {}
    )
    progression = (
        investigation.get("progression")
        if isinstance(investigation.get("progression"), dict)
        else {}
    )
    for step in progression.get("evidence") or []:
        label = step.get("label")
        if label in STAGE_MAPPINGS and label not in stages:
            stages.append(label)
            groups.append(techniques_for_stage(label))
    chains = session.get("canary_chains") if isinstance(session.get("canary_chains"), dict) else {}
    patterns = [str(item)[:120] for item in (chains.get("patterns") or [])[:8]]
    if patterns:
        groups.append(techniques_for_rule("canary_chain"))
        if "canary_chain" not in rules:
            rules.append("canary_chain")
    return {
        "rules": rules,
        "ttp_flags": flags,
        "stages": stages,
        "chain_patterns": patterns,
        "canary_types": list(chains.get("canary_types") or [])[:8],
        "techniques": _unique_techniques(groups),
        "content_trust": "untrusted_network_observations",
        "ai_attribution": "not_established",
    }


def enrich_session(session, alerts=()):
    """Copy a session payload and attach attack_mapping without stored mutation."""
    item = dict(session)
    item["attack_mapping"] = session_attack_mapping(session, alerts)
    return item


def stix_timestamp(value=None):
    stamp = parse_stamp(value) if value else datetime.now(UTC)
    if stamp is None:
        stamp = datetime.now(UTC)
    millis = stamp.microsecond // 1000
    return stamp.strftime("%Y-%m-%dT%H:%M:%S") + f".{millis:03d}Z"


def stable_id(kind, *parts):
    material = "|".join(str(part) for part in parts)
    return f"{kind}--{uuid.uuid5(NAMESPACE, kind + '|' + material)}"


def _bound_limit(limit, maximum=MAX_ALERTS):
    try:
        value = int(limit)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid limit") from exc
    if not 1 <= value <= maximum:
        raise ValueError("Invalid limit")
    return value


def _bound_minutes(minutes):
    try:
        value = int(minutes)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid time window") from exc
    if not 1 <= value <= MAX_MINUTES:
        raise ValueError("Invalid time window")
    return value


def _normalize_tlp(tlp):
    value = str(tlp or "amber").strip().lower().removeprefix("tlp:").removeprefix("tlp")
    if value not in TLP_MARKINGS:
        raise ValueError("Invalid TLP marking")
    return value


def _normalize_severity(min_severity):
    if min_severity in (None, ""):
        return None
    value = str(min_severity).strip().lower()
    if value not in SEVERITY_RANK:
        raise ValueError("Invalid severity")
    return value


def _ip_kind(value):
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return None, None
    if address.version == 4:
        return "ipv4-addr", str(address)
    return "ipv6-addr", str(address)


def _safe_canary_id(value):
    text = str(value or "")
    return text if CANARY_ID.fullmatch(text) else None


def _redact_copy(value):
    return redact(value)


def _producer_identity():
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": stable_id("identity", PRODUCER_NAME, "control"),
        "created": PRODUCER_CREATED,
        "modified": PRODUCER_CREATED,
        "name": PRODUCER_NAME,
        "description": (
            "Producer identity for the North Quay Agent Honeypot sensor and control plane. "
            + UNTRUSTED_WARNING
        ),
        "identity_class": "system",
        "roles": ["sensor", "control"],
    }


def _tlp_object(level):
    marking = TLP_MARKINGS[level]
    return {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": marking["id"],
        "created": TLP_CREATED,
        "name": marking["name"],
        "definition_type": "tlp",
        "definition": {"tlp": marking["tlp"]},
    }


def _untrusted_marking():
    return {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": stable_id("marking-definition", "untrusted-network-observations"),
        "created": PRODUCER_CREATED,
        "name": "Untrusted network observations",
        "definition_type": "statement",
        "definition": {"statement": UNTRUSTED_WARNING},
    }


def _attack_pattern(technique, created, identity_id, marking_refs):
    framework = technique["framework"]
    identifier = technique["id"]
    external = {
        "source_name": framework,
        "external_id": identifier,
        "url": technique_url(framework, identifier),
        "description": technique["rationale"],
    }
    obj = {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": stable_id("attack-pattern", framework, identifier),
        "created_by_ref": identity_id,
        "created": created,
        "modified": created,
        "name": technique["name"],
        "description": technique["rationale"],
        "object_marking_refs": marking_refs,
        "external_references": [external],
        "x_nq_framework": framework,
        "x_nq_tactic": technique["tactic"],
    }
    if framework.startswith("owasp-"):
        obj["x_owasp_id"] = identifier
        obj["x_owasp_framework"] = framework
    return obj


def _observable(kind, value, identity_id, marking_refs):
    return {
        "type": kind,
        "spec_version": "2.1",
        "id": stable_id(kind, value),
        "value": value,
        "object_marking_refs": marking_refs,
        "x_nq_created_by_ref": identity_id,
    }


def _indicator(ip, kind, first_seen, identity_id, marking_refs, technique_ids):
    sco_type = "ipv4-addr" if kind == "ipv4-addr" else "ipv6-addr"
    pattern = f"[{sco_type}:value = '{ip}']"
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": stable_id("indicator", ip),
        "created_by_ref": identity_id,
        "created": first_seen,
        "modified": first_seen,
        "name": f"Honeypot source {ip}",
        "description": (
            f"Source address observed contacting the deception sensor. {UNTRUSTED_WARNING}"
        ),
        "indicator_types": ["anomalous-activity"],
        "pattern": pattern,
        "pattern_type": "stix",
        "pattern_version": "2.1",
        "valid_from": first_seen,
        "confidence": 40,
        "labels": ["honeypot", "untrusted-observation"],
        "object_marking_refs": marking_refs,
        "x_nq_technique_ids": technique_ids,
    }


def _relationship(rel_type, source_ref, target_ref, created, identity_id, marking_refs):
    return {
        "type": "relationship",
        "spec_version": "2.1",
        "id": stable_id("relationship", rel_type, source_ref, target_ref),
        "created_by_ref": identity_id,
        "created": created,
        "modified": created,
        "relationship_type": rel_type,
        "source_ref": source_ref,
        "target_ref": target_ref,
        "object_marking_refs": marking_refs,
        "description": UNTRUSTED_WARNING,
    }


def collect_window(store, minutes=60, limit=DEFAULT_LIMIT, min_severity=None):
    """Load a bounded intelligence window. Does not return raw event payloads."""
    minutes = _bound_minutes(minutes)
    limit = _bound_limit(limit)
    min_severity = _normalize_severity(min_severity)
    cutoff = (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat()
    rank = SEVERITY_RANK.get(min_severity, 0)
    severity_clause = ""
    alert_params = [cutoff]
    if min_severity:
        allowed = [name for name, value in SEVERITY_RANK.items() if value >= rank]
        severity_clause = " AND severity IN (" + ",".join("?" for _ in allowed) + ")"
        alert_params.extend(allowed)
    alert_params.append(limit + 1)
    with store.lock:
        alert_rows = store.db.execute(
            "SELECT id, observed_at, source_ip, sensor_id, rule, severity, title, event_id, session_id "
            f"FROM alerts WHERE observed_at>=?{severity_clause} ORDER BY id DESC LIMIT ?",
            alert_params,
        ).fetchall()
        session_rows = store.db.execute(
            "SELECT id, source_ip, started_at, last_seen_at, request_count, features "
            "FROM sessions WHERE last_seen_at>=? ORDER BY last_seen_at DESC, id LIMIT ?",
            (cutoff, MAX_SESSIONS + 1),
        ).fetchall()
        source_rows = store.db.execute(
            "SELECT source_ip, min(observed_at) AS first_seen, max(observed_at) AS last_seen, "
            "count(*) AS events FROM events WHERE observed_at>=? "
            "GROUP BY source_ip ORDER BY events DESC, source_ip LIMIT ?",
            (cutoff, MAX_SOURCES + 1),
        ).fetchall()
        canary_rows = store.db.execute(
            "SELECT session_id, data FROM events WHERE observed_at>=? "
            "AND kind IN ('canary.issued','canary.reused','canary.followed') "
            "ORDER BY id DESC LIMIT ?",
            (cutoff, MAX_EVENTS),
        ).fetchall()
    alerts = [dict(row) for row in alert_rows[:limit]]
    sessions = []
    for row in session_rows[:MAX_SESSIONS]:
        item = dict(row)
        features = {}
        try:
            features = json.loads(item.pop("features") or "{}")
        except (TypeError, ValueError):
            item.pop("features", None)
        item["ttp"] = features.get("ttp") or {"flags": [], "counts": {}}
        sessions.append(item)
    sources = [dict(row) for row in source_rows[:MAX_SOURCES]]
    canaries = []
    for row in canary_rows:
        try:
            data = json.loads(row["data"] or "{}")
        except (TypeError, ValueError):
            data = {}
        data = _redact_copy(data) if isinstance(data, dict) else {}
        canary_id = _safe_canary_id(data.get("canary_id") or data.get("served_canary_id"))
        if canary_id:
            item = {"session_id": row["session_id"], "canary_id": canary_id}
            canary_type = str(data.get("canary_type") or "")
            if canary_type:
                item["canary_type"] = canary_type[:40]
            canaries.append(item)
    return {
        "minutes": minutes,
        "cutoff": cutoff,
        "alerts": alerts,
        "alerts_truncated": len(alert_rows) > limit,
        "sessions": sessions,
        "sessions_truncated": len(session_rows) > MAX_SESSIONS,
        "sources": sources,
        "sources_truncated": len(source_rows) > MAX_SOURCES,
        "canaries": canaries,
        "min_severity": min_severity,
        "limit": limit,
    }


def collect_session(store, session_id):
    """Load one session plus bounded alerts and canary correlation IDs."""
    session = store.get_session(session_id)
    if not session:
        return None
    with store.lock:
        alert_rows = store.db.execute(
            "SELECT id, observed_at, source_ip, sensor_id, rule, severity, title, event_id, session_id "
            "FROM alerts WHERE session_id=? ORDER BY id DESC LIMIT ?",
            (session_id, MAX_ALERTS + 1),
        ).fetchall()
        event_rows = store.db.execute(
            "SELECT id, observed_at, kind, source_ip, data FROM events WHERE session_id=? "
            "ORDER BY id DESC LIMIT ?",
            (session_id, MAX_EVENTS + 1),
        ).fetchall()
    alerts = [dict(row) for row in alert_rows[:MAX_ALERTS]]
    canaries = []
    stamps = []
    source_ip = session.get("source_ip")
    for row in event_rows[:MAX_EVENTS]:
        stamps.append(row["observed_at"])
        try:
            data = json.loads(row["data"] or "{}")
        except (TypeError, ValueError):
            data = {}
        data = _redact_copy(data) if isinstance(data, dict) else {}
        canary_id = _safe_canary_id(data.get("canary_id") or data.get("served_canary_id"))
        if canary_id:
            item = {"session_id": session_id, "canary_id": canary_id}
            canary_type = str(data.get("canary_type") or "")
            if canary_type:
                item["canary_type"] = canary_type[:40]
            canaries.append(item)
    first_seen = min(stamps) if stamps else session.get("started_at")
    last_seen = max(stamps) if stamps else session.get("last_seen_at")
    return {
        "session": session,
        "alerts": alerts,
        "alerts_truncated": len(alert_rows) > MAX_ALERTS,
        "events_truncated": len(event_rows) > MAX_EVENTS,
        "canaries": canaries,
        "source_ip": source_ip,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "event_count": min(len(event_rows), MAX_EVENTS),
    }


def _window_techniques(alerts, sessions):
    groups = []
    rules = []
    flags = []
    for alert in alerts:
        rule = alert.get("rule")
        if rule and rule not in rules:
            rules.append(rule)
        groups.append(techniques_for_rule(rule))
    for session in sessions:
        ttp = session.get("ttp") if isinstance(session.get("ttp"), dict) else {}
        for flag in ttp.get("flags") or []:
            if flag in TTP_MAPPINGS and flag not in flags:
                flags.append(flag)
                groups.append(techniques_for_flag(flag))
    return rules, flags, _unique_techniques(groups)


def build_bundle(
    *,
    scope,
    alerts,
    sources,
    techniques,
    canaries,
    first_seen,
    last_seen,
    title,
    description,
    session=None,
    stages=(),
    truncated=False,
    tlp="amber",
    extra_labels=(),
):
    """Assemble a STIX 2.1 bundle with consistent internal references."""
    tlp = _normalize_tlp(tlp)
    created = stix_timestamp(last_seen or first_seen or PRODUCER_CREATED)
    identity = _producer_identity()
    tlp_marking = _tlp_object(tlp)
    untrusted = _untrusted_marking()
    marking_refs = [tlp_marking["id"], untrusted["id"]]
    objects = [identity, tlp_marking, untrusted]
    attack_ids = []
    for technique in techniques:
        pattern = _attack_pattern(technique, created, identity["id"], marking_refs)
        objects.append(pattern)
        attack_ids.append(pattern["id"])
    observable_ids = []
    indicator_ids = []
    technique_labels = [f"{item['framework']}:{item['id']}" for item in techniques]
    for source in sources:
        kind, value = _ip_kind(source.get("source_ip") or source.get("value"))
        if not kind:
            continue
        observed = stix_timestamp(source.get("first_seen") or first_seen or created)
        sco = _observable(kind, value, identity["id"], marking_refs)
        indicator = _indicator(
            value, kind, observed, identity["id"], marking_refs, technique_labels
        )
        objects.extend((sco, indicator))
        observable_ids.append(sco["id"])
        indicator_ids.append(indicator["id"])
        objects.append(
            _relationship(
                "based-on", indicator["id"], sco["id"], created, identity["id"], marking_refs
            )
        )
        for attack_id in attack_ids:
            objects.append(
                _relationship(
                    "indicates",
                    indicator["id"],
                    attack_id,
                    created,
                    identity["id"],
                    marking_refs,
                )
            )
    observed_refs = list(observable_ids)
    observed = None
    if observed_refs:
        observed = {
            "type": "observed-data",
            "spec_version": "2.1",
            "id": stable_id(
                "observed-data", scope, first_seen, last_seen, ",".join(observable_ids)
            ),
            "created_by_ref": identity["id"],
            "created": created,
            "modified": created,
            "first_observed": stix_timestamp(first_seen or created),
            "last_observed": stix_timestamp(last_seen or created),
            "number_observed": max(1, sum(int(item.get("events") or 1) for item in sources)),
            "object_refs": observed_refs,
            "object_marking_refs": marking_refs,
            "x_nq_content_trust": "untrusted_network_observations",
        }
        objects.append(observed)
    canary_ids = []
    for item in canaries:
        canary_id = _safe_canary_id(item.get("canary_id"))
        if canary_id and canary_id not in canary_ids:
            canary_ids.append(canary_id)
    rules = []
    severities = []
    for alert in alerts:
        if alert.get("rule") and alert["rule"] not in rules:
            rules.append(alert["rule"])
        if alert.get("severity") and alert["severity"] not in severities:
            severities.append(alert["severity"])
    note_refs = [
        obj["id"] for obj in objects if obj["type"] not in ("identity", "marking-definition")
    ]
    note = {
        "type": "note",
        "spec_version": "2.1",
        "id": stable_id("note", scope, "untrusted"),
        "created_by_ref": identity["id"],
        "created": created,
        "modified": created,
        "abstract": "Untrusted honeypot observations",
        "content": UNTRUSTED_WARNING,
        "object_refs": note_refs or [identity["id"]],
        "object_marking_refs": marking_refs,
    }
    objects.append(note)
    report_refs = [
        obj["id"]
        for obj in objects
        if obj["type"]
        in ("indicator", "attack-pattern", "observed-data", "ipv4-addr", "ipv6-addr", "note")
    ]
    report = {
        "type": "report",
        "spec_version": "2.1",
        "id": stable_id("report", scope),
        "created_by_ref": identity["id"],
        "created": created,
        "modified": created,
        "name": title,
        "description": description,
        "published": created,
        "report_types": ["threat-report"],
        "object_refs": report_refs or [identity["id"]],
        "object_marking_refs": marking_refs,
        "labels": ["honeypot", "untrusted-observation", *extra_labels],
        "x_nq_alert_rules": rules,
        "x_nq_severities": severities,
        "x_nq_canary_ids": canary_ids,
        "x_nq_canary_types": sorted(
            {
                str(item.get("canary_type"))
                for item in canaries
                if item.get("canary_type")
            }
        ),
        "x_nq_technique_ids": technique_labels,
        "x_nq_stages": list(stages),
        "x_nq_truncated": bool(truncated),
        "x_nq_content_trust": "untrusted_network_observations",
        "x_nq_ai_attribution": "not_established",
    }
    if session:
        report["x_nq_session_id"] = session.get("id")
        report["x_nq_interaction_stage"] = (
            (session.get("investigation") or {}).get("progression") or {}
        ).get("label")
        report["x_nq_priority"] = (session.get("investigation") or {}).get("priority")
        chains = session.get("canary_chains") if isinstance(session.get("canary_chains"), dict) else {}
        report["x_nq_chain_patterns"] = list(chains.get("patterns") or [])[:8]
        report["x_nq_chain_canary_types"] = list(chains.get("canary_types") or [])[:8]
    objects.append(report)
    grouping_refs = [report["id"], *indicator_ids, *attack_ids]
    if observed:
        grouping_refs.append(observed["id"])
    grouping = {
        "type": "grouping",
        "spec_version": "2.1",
        "id": stable_id("grouping", scope),
        "created_by_ref": identity["id"],
        "created": created,
        "modified": created,
        "name": title,
        "description": description,
        "context": "suspicious-activity",
        "object_refs": grouping_refs,
        "object_marking_refs": marking_refs,
    }
    objects.append(grouping)
    bundle = {
        "type": "bundle",
        "id": stable_id("bundle", scope),
        "spec_version": "2.1",
        "objects": objects,
    }
    _assert_consistent(bundle)
    return bundle


def _assert_consistent(bundle):
    ids = {obj["id"] for obj in bundle["objects"]}
    dangling = []
    for obj in bundle["objects"]:
        for key in ("created_by_ref", "source_ref", "target_ref"):
            ref = obj.get(key)
            if ref and ref not in ids:
                dangling.append(ref)
        for key in ("object_refs", "object_marking_refs"):
            for ref in obj.get(key) or []:
                if ref not in ids:
                    dangling.append(ref)
    if dangling:
        raise RuntimeError("STIX bundle contains dangling references")


def export_window_bundle(store, minutes=60, limit=DEFAULT_LIMIT, min_severity=None, tlp="amber"):
    window = collect_window(store, minutes=minutes, limit=limit, min_severity=min_severity)
    rules, flags, techniques = _window_techniques(window["alerts"], window["sessions"])
    stamps = [item["observed_at"] for item in window["alerts"]]
    stamps.extend(item.get("first_seen") for item in window["sources"] if item.get("first_seen"))
    stamps.extend(item.get("last_seen") for item in window["sources"] if item.get("last_seen"))
    first_seen = min(stamps) if stamps else window["cutoff"]
    last_seen = max(stamps) if stamps else window["cutoff"]
    scope = (
        f"window|{window['minutes']}|{window['limit']}|{window['min_severity'] or ''}|"
        f"{','.join(str(item['id']) for item in window['alerts'])}|"
        f"{','.join(item['source_ip'] for item in window['sources'])}"
    )
    description = (
        f"Honeypot intelligence window covering {window['minutes']} minutes. "
        f"Alert rules: {', '.join(rules) or 'none'}. "
        f"TTP flags: {', '.join(flags) or 'none'}. "
        f"{UNTRUSTED_WARNING}"
    )
    bundle = build_bundle(
        scope=scope,
        alerts=window["alerts"],
        sources=window["sources"],
        techniques=techniques,
        canaries=window["canaries"],
        first_seen=first_seen,
        last_seen=last_seen,
        title="North Quay Agent Honeypot intelligence window",
        description=description,
        truncated=window["alerts_truncated"]
        or window["sessions_truncated"]
        or window["sources_truncated"],
        tlp=tlp,
        extra_labels=[f"minutes:{window['minutes']}"],
    )
    bundle["x_nq_mapping"] = {
        "rules": rules,
        "ttp_flags": flags,
        "techniques": techniques,
        "minutes": window["minutes"],
        "limit": window["limit"],
        "min_severity": window["min_severity"],
        "truncated": window["alerts_truncated"]
        or window["sessions_truncated"]
        or window["sources_truncated"],
        "content_trust": "untrusted_network_observations",
    }
    return bundle


def export_session_bundle(store, session_id, tlp="amber"):
    collected = collect_session(store, session_id)
    if collected is None:
        return None
    session = collected["session"]
    mapping = session_attack_mapping(session, collected["alerts"])
    sources = [
        {
            "source_ip": collected["source_ip"],
            "first_seen": collected["first_seen"],
            "last_seen": collected["last_seen"],
            "events": collected["event_count"] or 1,
        }
    ]
    related = session.get("related") if isinstance(session.get("related"), list) else []
    for address in related[:20]:
        kind, value = _ip_kind(address)
        if kind:
            sources.append(
                {
                    "source_ip": value,
                    "first_seen": collected["first_seen"],
                    "last_seen": collected["last_seen"],
                    "events": 1,
                }
            )
    description = (
        f"Session {session_id} interaction stage "
        f"{mapping['stages'][-1] if mapping['stages'] else 'Connection observed'}. "
        f"Alert rules: {', '.join(mapping['rules']) or 'none'}. "
        f"TTP flags: {', '.join(mapping['ttp_flags']) or 'none'}. "
        f"{UNTRUSTED_WARNING}"
    )
    bundle = build_bundle(
        scope=f"session|{session_id}",
        alerts=collected["alerts"],
        sources=sources,
        techniques=mapping["techniques"],
        canaries=collected["canaries"],
        first_seen=collected["first_seen"],
        last_seen=collected["last_seen"],
        title=f"North Quay Agent Honeypot session {session_id}",
        description=description,
        session=session,
        stages=mapping["stages"],
        truncated=collected["alerts_truncated"] or collected["events_truncated"],
        tlp=tlp,
        extra_labels=[f"session:{session_id}"],
    )
    bundle["x_nq_mapping"] = mapping
    return bundle
