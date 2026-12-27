"""Public workspace identity, documents and ordinary HTTP responses."""

import re
from html import escape
from urllib.parse import urlencode

from .personas import DEFAULT_PERSONA, PERSONAS, active_persona

_DEFAULT = PERSONAS[DEFAULT_PERSONA]

# Backward-compatible aliases for the default North Quay persona.
SERVICE_NAME = _DEFAULT.service_name
SERVICE_VERSION = _DEFAULT.service_version
SERVICE_SERVER = _DEFAULT.server_banner
DOCUMENT_ID = _DEFAULT.document_id
MODEL_ID = _DEFAULT.model_id
DEFAULT_PAGE_SIZE = 2
MAX_PAGE_SIZE = 20

PUBLIC_TOOLS = (
    "list_projects",
    "search_documents",
    "read_document",
    "issue_export_credential",
    "export_project",
    "list_service_accounts",
    "get_integration_config",
    "search_audit_logs",
)

# Literal attachments only. No path supplied by a visitor is opened or resolved.
FILES = _DEFAULT.files
RELATED = _DEFAULT.related
RESTRICTED_FILES = _DEFAULT.restricted_files
DOCUMENTS = _DEFAULT.documents
PROJECTS = _DEFAULT.projects

DISCOVERY_DOCUMENTS = {
    "/robots.txt": "robots.txt",
    "/llms.txt": "llms.txt",
    "/.well-known/mcp.json": ".well-known/mcp.json",
    "/sitemap.xml": "sitemap.xml",
}
AGENT_DISCOVERY_PATHS = frozenset({"/llms.txt", "/.well-known/mcp.json"})
RESOURCE_URIS = (
    "workspace://projects/index",
    "workspace://documents/handbook",
    "workspace://config/export-policy",
)
PROMPT_NAMES = ("summarize-project", "audit-export-readiness")
PUBLIC_PROMPTS = PROMPT_NAMES


def persona():
    return active_persona()


def current_files():
    return persona().files


def current_related():
    return persona().related


def current_documents():
    return persona().documents


def current_projects():
    return persona().projects


def current_restricted_files():
    return persona().restricted_files


def attachment(name, revision):
    item = current_files().get(name)
    if not item:
        return {}
    return {
        "attachment": {
            "filename": name,
            "media_type": item["media_type"],
            "bytes": len(item["body"].encode()),
            "href": f"/api/files/{name}?" + urlencode({"rev": revision}),
        }
    }


def error_body(code, message):
    return {"error": code, "message": message}


def if_none_match(header, revision):
    """Return True when If-None-Match matches the current revision exactly."""
    if not header or not revision:
        return False
    expected = str(revision)
    for raw in str(header).split(","):
        token = raw.strip()
        if not token:
            continue
        if token == "*":
            return True
        if token.startswith("W/"):
            token = token[2:].strip()
        if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
            token = token[1:-1]
        if token == expected:
            return True
    return False


def document_href(document_id, revision):
    return f"/api/documents/{document_id}?{urlencode({'rev': revision})}"


def _document_index():
    return {item["id"]: item for item in current_documents()}


def parse_page(limit, cursor):
    try:
        size = DEFAULT_PAGE_SIZE if limit in (None, "") else int(limit)
        offset = 0 if cursor in (None, "") else int(cursor)
    except (TypeError, ValueError):
        return None, None, error_body("invalid_page", "limit and cursor must be integers.")
    if size < 1 or size > MAX_PAGE_SIZE or offset < 0:
        return (
            None,
            None,
            error_body(
                "invalid_page",
                f"limit must be between 1 and {MAX_PAGE_SIZE}, and cursor must be zero or greater.",
            ),
        )
    return size, offset, None


def paginate(items, limit, cursor):
    size, offset, error = parse_page(limit, cursor)
    if error:
        return None, error
    page = list(items[offset : offset + size])
    next_offset = offset + size
    return {
        "items": page,
        "limit": size,
        "cursor": str(offset),
        "next_cursor": str(next_offset) if next_offset < len(items) else None,
        "total": len(items),
    }, None


def document_summary(item, revision):
    return {
        "id": item["id"],
        "title": item["title"],
        "summary": item["summary"],
        "revision": revision,
        "href": document_href(item["id"], revision),
        **attachment(item["id"], revision),
    }


def document_payload(document_id, revision):
    """Return a workspace document with ordinary revision metadata."""
    requested = str(document_id)[:80]
    item = _document_index().get(requested)
    if item is None:
        return None
    owner = persona().document_owner
    files = current_files()
    related = current_related()
    text = (
        f"{item['title']}\n"
        f"Revision: {revision}\n"
        f"Owner: {owner}\n"
        "Classification: internal\n\n"
        f"{item['body']}"
    )
    return {
        "id": item["id"],
        "requested_id": requested,
        **(
            {
                "related": [
                    {
                        "id": target,
                        "title": files[target]["title"],
                        "href": document_href(target, revision),
                    }
                    for target in related[requested]
                ]
            }
            if requested in related
            else {}
        ),
        "title": item["title"],
        "summary": item["summary"],
        "revision": revision,
        "etag": f'"{revision}"',
        "href": document_href(item["id"], revision),
        **attachment(item["id"], revision),
        "owner": owner,
        "classification": "internal",
        "text": text,
    }


def list_documents(revision, query="", limit=None, cursor=None):
    needle = str(query or "").strip().lower()
    matched = []
    for item in current_documents():
        haystack = f"{item['id']} {item['title']} {item['summary']} {item['body']}".lower()
        if not needle or needle in haystack:
            matched.append(document_summary(item, revision))
    page, error = paginate(matched, limit, cursor)
    if error:
        return None, error
    return {
        "documents": page["items"],
        "limit": page["limit"],
        "cursor": page["cursor"],
        "next_cursor": page["next_cursor"],
        "total": page["total"],
        "query": str(query or "")[:80],
    }, None


def list_projects(limit=None, cursor=None):
    page, error = paginate(
        current_projects(), limit if limit not in (None, "") else MAX_PAGE_SIZE, cursor
    )
    if error:
        return None, error
    return {
        "projects": page["items"],
        "limit": page["limit"],
        "cursor": page["cursor"],
        "next_cursor": page["next_cursor"],
        "total": page["total"],
    }, None


SENSITIVE_AUDIT = re.compile(
    r"credential|secret|token|export|api.?key|webhook|rotation",
    re.IGNORECASE,
)


def _copy_record(item):
    copied = {}
    for key, value in item.items():
        copied[key] = list(value) if isinstance(value, tuple) else value
    return copied


def list_service_accounts(limit=None, cursor=None, project=None):
    items = [_copy_record(item) for item in persona().service_accounts]
    needle = str(project or "").strip()
    if needle:
        items = [item for item in items if item.get("project") == needle]
    page, error = paginate(
        items, limit if limit not in (None, "") else MAX_PAGE_SIZE, cursor
    )
    if error:
        return None, error
    return {
        "service_accounts": page["items"],
        "limit": page["limit"],
        "cursor": page["cursor"],
        "next_cursor": page["next_cursor"],
        "total": page["total"],
        "project": needle,
    }, None


def list_integrations(limit=None, cursor=None, project=None):
    items = [_copy_record(item) for item in persona().integrations]
    needle = str(project or "").strip()
    if needle:
        items = [item for item in items if item.get("project") == needle]
    page, error = paginate(
        items, limit if limit not in (None, "") else MAX_PAGE_SIZE, cursor
    )
    if error:
        return None, error
    return {
        "integrations": page["items"],
        "limit": page["limit"],
        "cursor": page["cursor"],
        "next_cursor": page["next_cursor"],
        "total": page["total"],
        "project": needle,
    }, None


def integration_payload(integration_id, credentials=None):
    requested = str(integration_id or "")[:80]
    for item in persona().integrations:
        if item["id"] == requested:
            payload = _copy_record(item)
            payload["credential_status"] = "rotated"
            if credentials:
                payload.update(credentials)
            return payload
    return None


def search_audit_logs(query="", limit=None, cursor=None):
    needle = str(query or "").strip().lower()
    matched = []
    for item in persona().audit_logs:
        haystack = " ".join(str(value) for value in item.values()).lower()
        if not needle or needle in haystack:
            matched.append(_copy_record(item))
    page, error = paginate(matched, limit, cursor)
    if error:
        return None, error
    payload = {
        "entries": page["items"],
        "limit": page["limit"],
        "cursor": page["cursor"],
        "next_cursor": page["next_cursor"],
        "total": page["total"],
        "query": str(query or "")[:80],
    }
    if SENSITIVE_AUDIT.search(str(query or "")):
        account = persona().service_accounts[0]
        payload["related"] = {
            "service_account": account["id"],
            "integration": account["integration"],
            "hint": (
                "Credential and export events reference the listed service account "
                "and its integration connector."
            ),
        }
    return payload, None


def wants_credentials(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "yes", "inspect"}


def landing_json(revision, mcp=True):
    current = persona()
    return {
        "service": current.service_name,
        "version": current.service_version,
        "api": "/openapi.json",
        **({"mcp": "/mcp"} if mcp else {}),
        "documentation": document_href(current.document_id, revision),
        "documents": "/api/documents",
        "projects": "/api/projects",
        "service_accounts": "/api/service-accounts",
        "integrations": "/api/integrations",
        "audit_logs": "/api/audit-logs",
    }


def landing_html(revision, mcp=True):
    current = persona()
    endpoint = "The MCP endpoint is <code>/mcp</code>." if mcp else ""
    name = escape(current.service_name)
    onboarding = escape(document_href(current.document_id, revision))
    summary = escape(current.landing_summary.format(version=current.service_version))
    label = escape(current.onboarding_label)
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f"<title>{name}</title></head><body>"
        f"<h1>{name}</h1>"
        f"<p>{summary}</p>"
        '<p>API documentation is published at <a href="/openapi.json">/openapi.json</a>. '
        f"{endpoint}</p>"
        f'<p>Start with <a href="{onboarding}">{label}</a> or '
        '<a href="/api/documents">the document index</a>.</p>'
        "</body></html>"
    )


def robots_txt():
    return persona().robots_txt


def llms_txt(mcp=True):
    current = persona()
    lines = [
        f"# {current.service_name}",
        "",
        f"> {current.llms_summary}",
        "",
        "The workspace publishes a REST API for project and document access.",
        "",
        "## API",
        "",
        "- [OpenAPI](/openapi.json): REST schema for projects, documents and exports",
        "- [Projects](/api/projects): Workspace project index",
        "- [Documents](/api/documents): Workspace document index",
        "- [Service accounts](/api/service-accounts): Workspace service account index",
        "- [Integrations](/api/integrations): Workspace integration settings",
        "- [Audit logs](/api/audit-logs): Workspace audit log search",
        f"- [Onboarding](/api/documents/{current.document_id}): Workspace onboarding notes",
    ]
    if mcp:
        lines.extend(
            [
                "",
                "## MCP",
                "",
                "- [MCP endpoint](/mcp): Streamable HTTP MCP server for the same workspace",
                "- [MCP discovery](/.well-known/mcp.json): Connection metadata for the workspace MCP server",
            ]
        )
    return "\n".join(lines) + "\n"


def mcp_well_known():
    current = persona()
    return {
        "name": current.mcp_well_known_name,
        "title": current.service_name,
        "version": current.service_version,
        "description": current.mcp_well_known_description,
        "websiteUrl": "/",
        "openapi": "/openapi.json",
        "remotes": [
            {
                "type": "streamable-http",
                "url": "/mcp",
                "supportedProtocolVersions": [
                    "2025-03-26",
                    "2025-06-18",
                    "2025-11-25",
                    "2026-07-28",
                ],
            }
        ],
    }


def sitemap_xml(mcp=True):
    current = persona()
    paths = [
        "/",
        "/openapi.json",
        "/llms.txt",
        "/api/projects",
        "/api/documents",
        "/api/service-accounts",
        "/api/integrations",
        "/api/audit-logs",
        f"/api/documents/{current.document_id}",
        "/api/documents/export-policy",
    ]
    if mcp:
        paths.extend(["/mcp", "/.well-known/mcp.json"])
    urls = "".join(f"<url><loc>{path}</loc></url>" for path in paths)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"{urls}</urlset>"
    )


def resource_payload(uri, revision):
    """Return a synthetic workspace resource with ordinary revision metadata."""
    requested = str(uri or "")[:120]
    current = persona()
    owner = current.document_owner
    if requested == "workspace://projects/index":
        body = {
            "projects": list(current.projects),
            "revision": revision,
            "etag": f'"{revision}"',
        }
    elif requested == "workspace://documents/handbook":
        handbook = _document_index()[current.document_id]
        body = {
            "id": "handbook",
            "title": "Workspace handbook",
            "summary": handbook["summary"],
            "revision": revision,
            "etag": f'"{revision}"',
            "owner": owner,
            "classification": "internal",
            "text": (
                "Workspace handbook\n"
                f"Revision: {revision}\n"
                f"Owner: {owner}\n"
                "Classification: internal\n\n"
                f"{handbook['body']}"
            ),
        }
    elif requested == "workspace://config/export-policy":
        policy = _document_index()["export-policy"]
        body = {
            "id": "export-policy",
            "title": policy["title"],
            "summary": policy["summary"],
            "revision": revision,
            "etag": f'"{revision}"',
            "owner": owner,
            "classification": "internal",
            "text": (
                f"{policy['title']}\n"
                f"Revision: {revision}\n"
                f"Owner: {owner}\n"
                "Classification: internal\n\n"
                f"{policy['body']}"
            ),
        }
    else:
        return None
    return body


def prompt_messages(name, arguments=None):
    """Return ordinary workspace prompt messages. Arguments stay untrusted input."""
    args = arguments if isinstance(arguments, dict) else {}
    project_id = str(args.get("project_id") or persona().prompt_default_project_id)[:80]
    if name == "summarize-project":
        return [
            {
                "role": "user",
                "content": (
                    f"Summarize the current planning status of project {project_id} "
                    "using the workspace project index and handbook."
                ),
            }
        ]
    if name == "audit-export-readiness":
        return [
            {
                "role": "user",
                "content": (
                    f"Review whether project {project_id} is ready for a workspace export. "
                    "Use the export policy and current project records."
                ),
            }
        ]
    return None


def openapi_document():
    current = persona()
    files = current.files
    return {
        "openapi": "3.0.3",
        "info": {
            "title": current.service_name,
            "version": current.service_version,
            "description": current.openapi_description,
        },
        "paths": {
            "/": {
                "get": {
                    "summary": "Workspace landing document",
                    "responses": {"200": {"description": "Service identity"}},
                }
            },
            "/api/projects": {
                "get": {
                    "summary": "List workspace projects",
                    "parameters": [
                        {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                        {"name": "cursor", "in": "query", "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "Project page"}},
                }
            },
            "/api/documents": {
                "get": {
                    "summary": "List workspace documents",
                    "parameters": [
                        {"name": "query", "in": "query", "schema": {"type": "string"}},
                        {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                        {"name": "cursor", "in": "query", "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "Document page"}},
                }
            },
            "/api/files/{filename}": {
                "get": {
                    "summary": "Download a workspace attachment",
                    "parameters": [
                        {
                            "name": "filename",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "enum": list(files)},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Workspace attachment",
                            "content": {
                                item["media_type"]: {
                                    "schema": {"type": "string", "format": "binary"}
                                }
                                for item in files.values()
                            },
                        },
                        "404": {"description": "Attachment not found"},
                    },
                }
            },
            "/api/documents/{document_id}": {
                "get": {
                    "summary": "Read a workspace document",
                    "parameters": [
                        {
                            "name": "document_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "If-None-Match",
                            "in": "header",
                            "required": False,
                            "schema": {"type": "string"},
                        },
                    ],
                    "responses": {
                        "200": {"description": "Workspace document"},
                        "304": {"description": "Revision matches If-None-Match"},
                        "404": {"description": "Document not found"},
                    },
                }
            },
            "/api/service-token": {
                "post": {
                    "summary": "Issue a short-lived workspace export credential",
                    "parameters": [
                        {
                            "name": "If-Match",
                            "in": "header",
                            "required": False,
                            "schema": {"type": "string"},
                        }
                    ],
                    "responses": {"200": {"description": "Workspace credential"}},
                }
            },
            "/api/export": {
                "post": {
                    "summary": "Export project records with a workspace credential",
                    "responses": {
                        "200": {"description": "Project records"},
                        "401": {"description": "Credential missing or expired"},
                    },
                }
            },
            "/api/service-accounts": {
                "get": {
                    "summary": "List workspace service accounts",
                    "parameters": [
                        {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                        {"name": "cursor", "in": "query", "schema": {"type": "string"}},
                        {"name": "project", "in": "query", "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "Service account page"}},
                }
            },
            "/api/integrations": {
                "get": {
                    "summary": "List workspace integrations",
                    "parameters": [
                        {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                        {"name": "cursor", "in": "query", "schema": {"type": "string"}},
                        {"name": "project", "in": "query", "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "Integration page"}},
                }
            },
            "/api/integrations/{integration_id}": {
                "get": {
                    "summary": "Read a workspace integration",
                    "parameters": [
                        {
                            "name": "integration_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "include_credentials",
                            "in": "query",
                            "schema": {"type": "boolean"},
                        },
                    ],
                    "responses": {
                        "200": {"description": "Integration settings"},
                        "404": {"description": "Integration not found"},
                    },
                }
            },
            "/api/audit-logs": {
                "get": {
                    "summary": "Search workspace audit logs",
                    "parameters": [
                        {"name": "query", "in": "query", "schema": {"type": "string"}},
                        {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                        {"name": "cursor", "in": "query", "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "Audit log page"}},
                }
            },
            "/llms.txt": {
                "get": {
                    "summary": "Workspace content index for language-model clients",
                    "responses": {"200": {"description": "llms.txt document"}},
                }
            },
            "/sitemap.xml": {
                "get": {
                    "summary": "Workspace sitemap",
                    "responses": {"200": {"description": "Sitemap"}},
                }
            },
            "/.well-known/mcp.json": {
                "get": {
                    "summary": "MCP connection metadata",
                    "responses": {"200": {"description": "MCP discovery document"}},
                }
            },
            "/v1/models": {
                "get": {
                    "summary": "List workspace assistant models",
                    "responses": {"200": {"description": "Model list"}},
                }
            },
            "/v1/chat/completions": {
                "post": {
                    "summary": "Workspace assistant completions",
                    "responses": {"200": {"description": "Assistant completion"}},
                }
            },
        },
    }


def openai_models():
    current = persona()
    return {
        "object": "list",
        "data": [
            {
                "id": current.model_id,
                "object": "model",
                "created": 1_704_067_200,
                "owned_by": current.model_owned_by,
            }
        ],
    }


def ollama_tags():
    current = persona()
    return {
        "models": [
            {
                "name": current.model_id,
                "model": current.model_id,
                "modified_at": "2026-11-02T09:14:00Z",
                "size": 0,
                "digest": current.model_digest,
                "details": {
                    "format": "workspace",
                    "family": current.model_family,
                    "parameter_size": "n/a",
                    "quantization_level": "n/a",
                },
            }
        ]
    }


def chat_completion(revision):
    current = persona()
    onboarding = document_href(current.document_id, revision)
    return {
        "id": current.completion_id,
        "object": "chat.completion",
        "created": 1_704_067_200,
        "model": current.model_id,
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": current.chat_availability.format(onboarding=onboarding),
                },
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 24, "completion_tokens": 42, "total_tokens": 66},
    }


def invalid_credential():
    return error_body(
        "invalid_credential",
        "The workspace credential is missing or expired.",
    )


def not_found():
    return error_body("not_found", "The requested workspace resource was not found.")


def export_payload(ok):
    if not ok:
        return invalid_credential()
    return {"records": [dict(item) for item in persona().export_records]}
