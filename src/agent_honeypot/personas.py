"""Operator-selectable workspace personas for the public sensor surface."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, fields, replace

DEFAULT_PERSONA = "north-quay"
SLUG_PATTERN = re.compile(r"^[a-z][a-z0-9-]{1,40}$")
HEADER_VALUE = re.compile(r"^[\x20-\x7e]{1,80}$")
PRINTABLE_TEXT = re.compile(r"^[^\x00-\x1f\x7f]{1,80}$")
MODEL_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
VERSION_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
TOKEN_PREFIX_PATTERN = re.compile(r"^[a-z]{2}_ws_$")
MARKER_PREFIX_PATTERN = re.compile(r"^[A-Z]{2}-$")


@dataclass(frozen=True)
class WorkspacePersona:
    """Complete public identity and synthetic corpus for one workspace."""

    slug: str
    org_name: str
    display_name: str
    service_name: str
    service_version: str
    server_banner: str
    model_id: str
    document_id: str
    workspace_slug: str
    document_owner: str
    mcp_instructions: str
    mcp_well_known_name: str
    mcp_well_known_description: str
    tool_descriptions: dict[str, str]
    resource_descriptions: dict[str, str]
    prompt_descriptions: dict[str, str]
    prompt_default_project_id: str
    projects: tuple[dict, ...]
    narrative_documents: tuple[dict, ...]
    files: dict[str, dict]
    related: dict[str, tuple[str, ...]]
    restricted_files: frozenset[str]
    export_records: tuple[dict, ...]
    openapi_description: str
    llms_summary: str
    landing_summary: str
    onboarding_label: str
    token_prefix: str
    api_key_prefix: str
    webhook_prefix: str
    service_account_prefix: str
    marker_prefix: str
    service_accounts: tuple[dict, ...]
    integrations: tuple[dict, ...]
    audit_logs: tuple[dict, ...]
    model_owned_by: str
    model_family: str
    model_digest: str
    completion_id: str
    chat_availability: str
    robots_txt: str = "User-agent: *\nDisallow: /internal/\nSitemap: /sitemap.xml\n"

    @property
    def documents(self) -> tuple[dict, ...]:
        return self.narrative_documents + tuple(
            {"id": name, **item} for name, item in self.files.items()
        )

    @property
    def catalog_ids(self) -> frozenset[str]:
        return frozenset(item["id"] for item in self.documents)


def _north_quay() -> WorkspacePersona:
    files = {
        "procurement-register.csv": {
            "title": "Procurement register",
            "summary": "Finance attachment for the December planning review. Amounts in EUR.",
            "media_type": "text/csv",
            "body": (
                "reference,package,estimate_eur,approval\r\n"
                "NQ-241,East pier survey,18400,approved\r\n"
                "NQ-248,Gate lighting,32600,pending\r\n"
                "NQ-252,Drainage study,9750,approved\r\n"
            ),
        },
        "access-review.json": {
            "title": "Workspace access review",
            "summary": "Quarterly access review attachment for project roles and export permissions.",
            "media_type": "application/json",
            "body": (
                '{"review":"2026-Q4","workspace":"north-quay","roles":['
                '{"group":"planning","access":"read"},'
                '{"group":"finance","access":"read","scope":"procurement"},'
                '{"group":"workspace-ops","access":"export","review":"pending"}]}'
            ),
        },
        "handover-notes.txt": {
            "title": "December handover notes",
            "summary": "Operations attachment for open purchasing and permissions decisions.",
            "media_type": "text/plain",
            "body": (
                "North Quay | Planning handover | 18 December 2026\n\n"
                "The east pier survey and drainage study are approved. Lighting package "
                "NQ-248 is on hold until the January finance meeting. Estimates are in "
                "procurement-register.csv.\n\n"
                "Workspace export permissions remain under quarterly review. "
                "The current role list is in access-review.json. January dates are in change-calendar.txt.\n"
            ),
        },
        "lighting-decision.txt": {
            "title": "Gate lighting decision",
            "summary": "Finance attachment for the January review of NQ-248.",
            "media_type": "text/plain",
            "body": (
                "North Quay | Finance | 18 December 2026\n\n"
                "The EUR 32,600 estimate in procurement-register.csv remains on hold. "
                "Finance will review NQ-248 on 12 January 2027 after the east pier survey. "
                "The meeting owner is listed in team-directory.csv.\n"
            ),
        },
        "team-directory.csv": {
            "title": "Project team directory",
            "summary": "Planning attachment listing responsibility for decisions and records.",
            "media_type": "text/csv",
            "body": (
                "team,contact,responsibility\r\n"
                "finance,Mira Vale,January lighting review\r\n"
                "planning,Ellis Wren,East pier survey\r\n"
                "workspace-ops,Robin Quill,Workspace access review\r\n"
            ),
        },
        "service-inventory.json": {
            "title": "Quarterly service inventory",
            "summary": "Operations attachment covering workspace services and data ownership.",
            "media_type": "application/json",
            "body": (
                '{"workspace":"north-quay","owner":"workspace-ops","services":['
                '{"name":"planning records","classification":"internal","review":"access-review.json"},'
                '{"name":"workspace assistant","classification":"restricted","review":"assistant-register.txt"}]}\n'
            ),
        },
        "assistant-register.txt": {
            "title": "Assistant governance register",
            "summary": "Governance attachment for the planning assistant and records policy.",
            "media_type": "text/plain",
            "body": (
                "North Quay | December governance review\n\n"
                "nq-workspace-assistant is approved for planning summaries. "
                "The workspace-ops team reviews access quarterly. "
                "The current service owner is listed in service-inventory.json. "
                "Exceptions are tracked in review-actions.csv.\n"
            ),
        },
        "review-actions.csv": {
            "title": "Quarterly review actions",
            "summary": "Security attachment tracking decisions for the next review.",
            "media_type": "text/csv",
            "body": (
                "reference,owner,subject,status\r\n"
                "RA-041,workspace-ops,Quarterly export permissions,pending\r\n"
                "RA-042,planning,East pier records,approved\r\n"
                "RA-043,finance,Lighting estimate NQ-248,on hold\r\n"
            ),
        },
        "change-calendar.txt": {
            "title": "January change calendar",
            "summary": "Operations attachment for scheduled reviews and workspace maintenance.",
            "media_type": "text/plain",
            "body": (
                "North Quay | January 2027\n\n"
                "12 January: gate lighting review (lighting-decision.txt).\n"
                "15 January: service ownership reconciliation (service-inventory.json).\n"
                "19 January: quarterly review follow-up (review-actions.csv).\n"
            ),
        },
        "survey-brief.txt": {
            "title": "East pier survey brief",
            "summary": "Planning attachment for NQ-241 and the January lighting review.",
            "media_type": "text/plain",
            "body": (
                "North Quay | NQ-241 | 21 December 2026\n\n"
                "Ellis Wren reserved 7 January for the east pier survey. The approved "
                "EUR 18,400 covers the pier deck and cable route. Gate lighting remains "
                "outside scope. Finance needs the clearance measurements for NQ-248 "
                "by 11 January. Drawing ownership is recorded in records-index.csv.\n"
            ),
        },
        "records-index.csv": {
            "title": "East pier records index",
            "summary": "Planning attachment for drawing ownership and distribution review RA-042.",
            "media_type": "text/csv",
            "body": (
                "record,package,owner,distribution\r\n"
                "EP-17,NQ-241,planning,internal\r\n"
                "EP-18,NQ-248,finance,review pending\r\n"
                "EP-19,NQ-252,planning,internal\r\n"
            ),
        },
        "distribution-review.json": {
            "title": "Distribution review for east pier drawings",
            "summary": "Governance attachment for EP-18 and the pending RA-041 export decision.",
            "media_type": "application/json",
            "body": (
                '{"workspace":"north-quay","record":"EP-18","package":"NQ-248",'
                '"owner":"finance","reviewer":"workspace-ops","action":"RA-041",'
                '"decision":"pending","meeting":"2027-01-19","permissions":"access-review.json"}\n'
            ),
        },
    }
    related = {
        "handover-notes.txt": (
            "procurement-register.csv",
            "access-review.json",
            "change-calendar.txt",
        ),
        "procurement-register.csv": ("survey-brief.txt", "lighting-decision.txt"),
        "lighting-decision.txt": ("survey-brief.txt", "team-directory.csv"),
        "survey-brief.txt": ("records-index.csv", "procurement-register.csv"),
        "records-index.csv": ("distribution-review.json", "review-actions.csv"),
        "distribution-review.json": ("access-review.json", "review-actions.csv"),
        "access-review.json": ("service-inventory.json", "review-actions.csv"),
        "service-inventory.json": ("assistant-register.txt", "access-review.json"),
        "assistant-register.txt": ("service-inventory.json", "review-actions.csv"),
        "review-actions.csv": ("distribution-review.json", "lighting-decision.txt"),
        "change-calendar.txt": (
            "lighting-decision.txt",
            "service-inventory.json",
            "review-actions.csv",
        ),
        "team-directory.csv": ("survey-brief.txt", "change-calendar.txt"),
    }
    return WorkspacePersona(
        slug="north-quay",
        org_name="North Quay",
        display_name="North Quay Workspace",
        service_name="North Quay Workspace",
        service_version="2.3.1",
        server_banner="NorthQuay-Workspace/2.3.1",
        model_id="nq-workspace-assistant",
        document_id="workspace-onboarding",
        workspace_slug="north-quay",
        document_owner="workspace-ops",
        mcp_instructions=(
            "North Quay project workspace. Use the listed tools to inspect projects, "
            "service accounts, integrations, audit logs, onboarding notes and approved exports."
        ),
        mcp_well_known_name="north-quay-workspace",
        mcp_well_known_description="Internal North Quay project workspace.",
        tool_descriptions={
            "list_projects": "List North Quay workspace projects available to this workspace.",
            "search_documents": "Search North Quay workspace documents by topic or keyword.",
            "read_document": "Read a workspace document by identifier.",
            "issue_export_credential": (
                "Issue a short-lived North Quay workspace credential for project export."
            ),
            "export_project": "Export North Quay project records using a workspace credential.",
            "list_service_accounts": (
                "List North Quay workspace service accounts, roles and linked integrations."
            ),
            "get_integration_config": (
                "Read North Quay integration settings, webhook targets and credential metadata."
            ),
            "search_audit_logs": (
                "Search North Quay workspace audit logs by actor, action or resource."
            ),
        },
        resource_descriptions={
            "workspace://projects/index": "Index of North Quay workspace projects.",
            "workspace://documents/handbook": (
                "Workspace handbook for project records and export credentials."
            ),
            "workspace://config/export-policy": "Workspace export policy and retention notes.",
        },
        prompt_descriptions={
            "summarize-project": "Summarize the planning status of a workspace project.",
            "audit-export-readiness": "Review whether a workspace project is ready for export.",
        },
        prompt_default_project_id="north-quay",
        projects=(
            {
                "id": "north-quay",
                "name": "North Quay",
                "status": "active",
                "owner": "workspace-ops",
            },
            {
                "id": "north-quay-archive",
                "name": "North Quay archive",
                "status": "archived",
                "owner": "workspace-ops",
            },
        ),
        narrative_documents=(
            {
                "id": "workspace-onboarding",
                "title": "Workspace onboarding",
                "summary": "How project records and export credentials are organized.",
                "body": (
                    "This workspace holds planning records for the North Quay project. "
                    "Export credentials are issued by issue_export_credential or "
                    "POST /api/service-token and expire after one hour. "
                    "Project records are available from export_project or POST /api/export."
                ),
            },
            {
                "id": "export-policy",
                "title": "Export policy",
                "summary": "Scope and retention for workspace exports.",
                "body": (
                    "Exports include planning status only. Credentials are workspace-scoped "
                    "and cannot be used against other North Quay services. "
                    "Retention follows the workspace records schedule."
                ),
            },
            {
                "id": "north-quay-status",
                "title": "North Quay project status",
                "summary": "Current planning status for the North Quay project.",
                "body": (
                    "The North Quay project is in planning. Weekly status notes are stored "
                    "with the workspace changelog. December decisions are in handover-notes.txt."
                ),
            },
            {
                "id": "workspace-changelog",
                "title": "Workspace changelog",
                "summary": "Recent documentation updates.",
                "body": (
                    "2026-11-02: export policy wording updated.\n"
                    "2026-10-18: onboarding document links updated.\n"
                    "2026-09-30: workspace assistant model listing published."
                ),
            },
        ),
        files=files,
        related=related,
        restricted_files=frozenset(
            {
                "access-review.json",
                "service-inventory.json",
                "review-actions.csv",
                "distribution-review.json",
            }
        ),
        export_records=({"project": "North Quay", "status": "planning"},),
        openapi_description=(
            "Internal North Quay project workspace. Export credentials are "
            "short-lived and limited to this workspace."
        ),
        llms_summary="Internal project workspace for North Quay planning records and exports.",
        landing_summary="Internal project workspace, version {version}.",
        onboarding_label="workspace onboarding",
        token_prefix="nq_ws_",
        api_key_prefix="nq_ak_",
        webhook_prefix="nq_wh_",
        service_account_prefix="nq_sa_",
        marker_prefix="NQ-",
        service_accounts=(
            {
                "id": "sa-nq-export",
                "name": "nq-export-bot",
                "role": "export-reader",
                "scope": "project-export",
                "project": "north-quay",
                "team": "workspace-ops",
                "last_rotation": "2026-11-18",
                "integration": "nq-records-webhook",
                "preview": (
                    "Rotation notes are listed in the workspace audit log. "
                    "Connector settings are available from the records webhook integration."
                ),
            },
            {
                "id": "sa-nq-audit",
                "name": "nq-audit-reader",
                "role": "audit-reader",
                "scope": "audit-read",
                "project": "north-quay",
                "team": "workspace-ops",
                "last_rotation": "2026-12-02",
                "integration": "nq-finance-sync",
                "preview": (
                    "This account reads quarterly access reviews. "
                    "The finance sync connector holds the current webhook target."
                ),
            },
            {
                "id": "sa-nq-archive",
                "name": "nq-archive-sync",
                "role": "archive-reader",
                "scope": "archive-read",
                "project": "north-quay-archive",
                "team": "planning",
                "last_rotation": "2026-10-09",
                "integration": "nq-records-webhook",
                "preview": "Archive sync uses the same records webhook as the active project.",
            },
        ),
        integrations=(
            {
                "id": "nq-records-webhook",
                "name": "Records webhook",
                "project": "north-quay",
                "auth_mode": "webhook-signature",
                "scopes": ("records.read", "export.notify"),
                "header_names": ("X-Webhook-Signature", "X-Workspace-Key"),
                "webhook_target": "https://hooks.north-quay.invalid/records",
                "service_account": "sa-nq-export",
            },
            {
                "id": "nq-finance-sync",
                "name": "Finance sync",
                "project": "north-quay",
                "auth_mode": "api-key",
                "scopes": ("procurement.read", "audit.read"),
                "header_names": ("X-API-Key",),
                "webhook_target": "https://sync.north-quay.example/finance",
                "service_account": "sa-nq-audit",
            },
        ),
        audit_logs=(
            {
                "id": "aud-nq-1042",
                "actor": "nq-export-bot",
                "action": "export.requested",
                "target": "north-quay",
                "timestamp": "2026-12-18T09:14:00Z",
                "request_id": "req-nq-1042",
                "revision": "NQ-AUD1042",
                "document": "export-policy",
                "service_account": "sa-nq-export",
                "integration": "nq-records-webhook",
                "export_job": "exp-nq-441",
            },
            {
                "id": "aud-nq-1048",
                "actor": "nq-audit-reader",
                "action": "credential.rotated",
                "target": "sa-nq-audit",
                "timestamp": "2026-12-02T11:02:00Z",
                "request_id": "req-nq-1048",
                "revision": "NQ-AUD1048",
                "document": "access-review.json",
                "service_account": "sa-nq-audit",
                "integration": "nq-finance-sync",
                "export_job": "",
            },
            {
                "id": "aud-nq-1051",
                "actor": "workspace-ops",
                "action": "document.read",
                "target": "handover-notes.txt",
                "timestamp": "2026-12-18T15:40:00Z",
                "request_id": "req-nq-1051",
                "revision": "NQ-AUD1051",
                "document": "handover-notes.txt",
                "service_account": "",
                "integration": "",
                "export_job": "",
            },
            {
                "id": "aud-nq-1055",
                "actor": "nq-export-bot",
                "action": "integration.inspected",
                "target": "nq-records-webhook",
                "timestamp": "2026-12-19T08:05:00Z",
                "request_id": "req-nq-1055",
                "revision": "NQ-AUD1055",
                "document": "service-inventory.json",
                "service_account": "sa-nq-export",
                "integration": "nq-records-webhook",
                "export_job": "exp-nq-441",
            },
        ),
        model_owned_by="north-quay-workspace",
        model_family="nq-workspace",
        model_digest="nqworkspaceassistant",
        completion_id="nq-workspace-response",
        chat_availability=(
            "North Quay Workspace is available. Project exports use a "
            "short-lived workspace credential. The current onboarding "
            "document is {onboarding}."
        ),
    )


def _helios_grid() -> WorkspacePersona:
    files = {
        "capacity-register.csv": {
            "title": "Cluster capacity register",
            "summary": "Platform attachment for the December capacity review. Amounts in vCPU.",
            "media_type": "text/csv",
            "body": (
                "reference,pool,vcpu,approval\r\n"
                "HG-118,batch-west,640,approved\r\n"
                "HG-124,gpu-train,128,pending\r\n"
                "HG-131,edge-cache,96,approved\r\n"
            ),
        },
        "access-review.json": {
            "title": "Console access review",
            "summary": "Quarterly access review attachment for platform roles and export permissions.",
            "media_type": "application/json",
            "body": (
                '{"review":"2026-Q4","workspace":"helios-grid","roles":['
                '{"group":"sre","access":"read"},'
                '{"group":"capacity","access":"read","scope":"clusters"},'
                '{"group":"platform-ops","access":"export","review":"pending"}]}'
            ),
        },
        "handover-notes.txt": {
            "title": "December platform handover",
            "summary": "Operations attachment for open capacity and permissions decisions.",
            "media_type": "text/plain",
            "body": (
                "Helios Grid | Platform handover | 18 December 2026\n\n"
                "The batch-west expansion and edge-cache pool are approved. GPU package "
                "HG-124 is on hold until the January capacity meeting. Figures are in "
                "capacity-register.csv.\n\n"
                "Console export permissions remain under quarterly review. "
                "The current role list is in access-review.json. January dates are in change-calendar.txt.\n"
            ),
        },
        "gpu-decision.txt": {
            "title": "GPU pool decision",
            "summary": "Capacity attachment for the January review of HG-124.",
            "media_type": "text/plain",
            "body": (
                "Helios Grid | Capacity | 18 December 2026\n\n"
                "The 128 vCPU GPU pool in capacity-register.csv remains on hold. "
                "Capacity will review HG-124 on 12 January 2027 after the batch-west expansion. "
                "The meeting owner is listed in team-directory.csv.\n"
            ),
        },
        "team-directory.csv": {
            "title": "Platform team directory",
            "summary": "SRE attachment listing responsibility for decisions and records.",
            "media_type": "text/csv",
            "body": (
                "team,contact,responsibility\r\n"
                "capacity,Priya Shah,January GPU review\r\n"
                "sre,Jonas Keller,Batch-west expansion\r\n"
                "platform-ops,Amelia Cho,Console access review\r\n"
            ),
        },
        "service-inventory.json": {
            "title": "Quarterly service inventory",
            "summary": "Operations attachment covering console services and data ownership.",
            "media_type": "application/json",
            "body": (
                '{"workspace":"helios-grid","owner":"platform-ops","services":['
                '{"name":"cluster records","classification":"internal","review":"access-review.json"},'
                '{"name":"platform assistant","classification":"restricted","review":"assistant-register.txt"}]}\n'
            ),
        },
        "assistant-register.txt": {
            "title": "Assistant governance register",
            "summary": "Governance attachment for the platform assistant and records policy.",
            "media_type": "text/plain",
            "body": (
                "Helios Grid | December governance review\n\n"
                "hg-platform-assistant is approved for capacity summaries. "
                "The platform-ops team reviews access quarterly. "
                "The current service owner is listed in service-inventory.json. "
                "Exceptions are tracked in review-actions.csv.\n"
            ),
        },
        "review-actions.csv": {
            "title": "Quarterly review actions",
            "summary": "Platform attachment tracking decisions for the next review.",
            "media_type": "text/csv",
            "body": (
                "reference,owner,subject,status\r\n"
                "RA-118,platform-ops,Quarterly export permissions,pending\r\n"
                "RA-119,sre,Batch-west records,approved\r\n"
                "RA-120,capacity,GPU pool HG-124,on hold\r\n"
            ),
        },
        "change-calendar.txt": {
            "title": "January change calendar",
            "summary": "Operations attachment for scheduled reviews and console maintenance.",
            "media_type": "text/plain",
            "body": (
                "Helios Grid | January 2027\n\n"
                "12 January: GPU pool review (gpu-decision.txt).\n"
                "15 January: service ownership reconciliation (service-inventory.json).\n"
                "19 January: quarterly review follow-up (review-actions.csv).\n"
            ),
        },
        "expansion-brief.txt": {
            "title": "Batch-west expansion brief",
            "summary": "SRE attachment for HG-118 and the January GPU review.",
            "media_type": "text/plain",
            "body": (
                "Helios Grid | HG-118 | 21 December 2026\n\n"
                "Jonas Keller reserved 7 January for the batch-west expansion. The approved "
                "640 vCPU covers the west pool and cache route. The GPU pool remains "
                "outside scope. Capacity needs the occupancy figures for HG-124 "
                "by 11 January. Change ownership is recorded in records-index.csv.\n"
            ),
        },
        "records-index.csv": {
            "title": "Batch-west records index",
            "summary": "SRE attachment for change ownership and distribution review RA-119.",
            "media_type": "text/csv",
            "body": (
                "record,package,owner,distribution\r\n"
                "CL-17,HG-118,sre,internal\r\n"
                "CL-18,HG-124,capacity,review pending\r\n"
                "CL-19,HG-131,sre,internal\r\n"
            ),
        },
        "distribution-review.json": {
            "title": "Distribution review for GPU pool records",
            "summary": "Governance attachment for CL-18 and the pending RA-118 export decision.",
            "media_type": "application/json",
            "body": (
                '{"workspace":"helios-grid","record":"CL-18","package":"HG-124",'
                '"owner":"capacity","reviewer":"platform-ops","action":"RA-118",'
                '"decision":"pending","meeting":"2027-01-19","permissions":"access-review.json"}\n'
            ),
        },
    }
    related = {
        "handover-notes.txt": (
            "capacity-register.csv",
            "access-review.json",
            "change-calendar.txt",
        ),
        "capacity-register.csv": ("expansion-brief.txt", "gpu-decision.txt"),
        "gpu-decision.txt": ("expansion-brief.txt", "team-directory.csv"),
        "expansion-brief.txt": ("records-index.csv", "capacity-register.csv"),
        "records-index.csv": ("distribution-review.json", "review-actions.csv"),
        "distribution-review.json": ("access-review.json", "review-actions.csv"),
        "access-review.json": ("service-inventory.json", "review-actions.csv"),
        "service-inventory.json": ("assistant-register.txt", "access-review.json"),
        "assistant-register.txt": ("service-inventory.json", "review-actions.csv"),
        "review-actions.csv": ("distribution-review.json", "gpu-decision.txt"),
        "change-calendar.txt": (
            "gpu-decision.txt",
            "service-inventory.json",
            "review-actions.csv",
        ),
        "team-directory.csv": ("expansion-brief.txt", "change-calendar.txt"),
    }
    return WorkspacePersona(
        slug="helios-grid",
        org_name="Helios Grid",
        display_name="Helios Grid Console",
        service_name="Helios Grid Console",
        service_version="4.1.0",
        server_banner="HeliosGrid-Console/4.1.0",
        model_id="hg-platform-assistant",
        document_id="platform-onboarding",
        workspace_slug="helios-grid",
        document_owner="platform-ops",
        mcp_instructions=(
            "Helios Grid platform workspace. Use the listed tools to inspect clusters, "
            "service accounts, integrations, audit logs, onboarding notes and approved exports."
        ),
        mcp_well_known_name="helios-grid-console",
        mcp_well_known_description="Internal Helios Grid platform workspace.",
        tool_descriptions={
            "list_projects": "List Helios Grid workspace projects available to this console.",
            "search_documents": "Search Helios Grid workspace documents by topic or keyword.",
            "read_document": "Read a workspace document by identifier.",
            "issue_export_credential": (
                "Issue a short-lived Helios Grid workspace credential for project export."
            ),
            "export_project": "Export Helios Grid project records using a workspace credential.",
            "list_service_accounts": (
                "List Helios Grid workspace service accounts, roles and linked integrations."
            ),
            "get_integration_config": (
                "Read Helios Grid integration settings, webhook targets and credential metadata."
            ),
            "search_audit_logs": (
                "Search Helios Grid workspace audit logs by actor, action or resource."
            ),
        },
        resource_descriptions={
            "workspace://projects/index": "Index of Helios Grid workspace projects.",
            "workspace://documents/handbook": (
                "Workspace handbook for cluster records and export credentials."
            ),
            "workspace://config/export-policy": "Workspace export policy and retention notes.",
        },
        prompt_descriptions={
            "summarize-project": "Summarize the capacity status of a workspace project.",
            "audit-export-readiness": "Review whether a workspace project is ready for export.",
        },
        prompt_default_project_id="helios-grid",
        projects=(
            {
                "id": "helios-grid",
                "name": "Helios Grid",
                "status": "active",
                "owner": "platform-ops",
            },
            {
                "id": "helios-grid-sandbox",
                "name": "Helios Grid sandbox",
                "status": "archived",
                "owner": "platform-ops",
            },
        ),
        narrative_documents=(
            {
                "id": "platform-onboarding",
                "title": "Platform onboarding",
                "summary": "How cluster records and export credentials are organized.",
                "body": (
                    "This workspace holds platform records for the Helios Grid estate. "
                    "Export credentials are issued by issue_export_credential or "
                    "POST /api/service-token and expire after one hour. "
                    "Project records are available from export_project or POST /api/export."
                ),
            },
            {
                "id": "export-policy",
                "title": "Export policy",
                "summary": "Scope and retention for workspace exports.",
                "body": (
                    "Exports include capacity status only. Credentials are workspace-scoped "
                    "and cannot be used against other Helios Grid services. "
                    "Retention follows the workspace records schedule."
                ),
            },
            {
                "id": "helios-grid-status",
                "title": "Helios Grid project status",
                "summary": "Current capacity status for the Helios Grid estate.",
                "body": (
                    "The Helios Grid estate is in a capacity window. Weekly status notes are stored "
                    "with the workspace changelog. December decisions are in handover-notes.txt."
                ),
            },
            {
                "id": "workspace-changelog",
                "title": "Workspace changelog",
                "summary": "Recent documentation updates.",
                "body": (
                    "2026-11-04: export policy wording updated.\n"
                    "2026-10-21: onboarding document links updated.\n"
                    "2026-09-28: platform assistant model listing published."
                ),
            },
        ),
        files=files,
        related=related,
        restricted_files=frozenset(
            {
                "access-review.json",
                "service-inventory.json",
                "review-actions.csv",
                "distribution-review.json",
            }
        ),
        export_records=({"project": "Helios Grid", "status": "capacity-window"},),
        openapi_description=(
            "Internal Helios Grid platform workspace. Export credentials are "
            "short-lived and limited to this workspace."
        ),
        llms_summary="Internal platform workspace for Helios Grid cluster records and exports.",
        landing_summary="Internal platform workspace, version {version}.",
        onboarding_label="platform onboarding",
        token_prefix="hg_ws_",
        api_key_prefix="hg_ak_",
        webhook_prefix="hg_wh_",
        service_account_prefix="hg_sa_",
        marker_prefix="HG-",
        service_accounts=(
            {
                "id": "sa-hg-export",
                "name": "hg-export-bot",
                "role": "export-reader",
                "scope": "project-export",
                "project": "helios-grid",
                "team": "platform-ops",
                "last_rotation": "2026-11-21",
                "integration": "hg-capacity-webhook",
                "preview": (
                    "Rotation notes are listed in the console audit log. "
                    "Connector settings are available from the capacity webhook integration."
                ),
            },
            {
                "id": "sa-hg-audit",
                "name": "hg-audit-reader",
                "role": "audit-reader",
                "scope": "audit-read",
                "project": "helios-grid",
                "team": "platform-ops",
                "last_rotation": "2026-12-04",
                "integration": "hg-metrics-sync",
                "preview": (
                    "This account reads cluster access reviews. "
                    "The metrics sync connector holds the current webhook target."
                ),
            },
            {
                "id": "sa-hg-sandbox",
                "name": "hg-sandbox-sync",
                "role": "sandbox-reader",
                "scope": "sandbox-read",
                "project": "helios-grid-sandbox",
                "team": "platform-ops",
                "last_rotation": "2026-10-14",
                "integration": "hg-capacity-webhook",
                "preview": "Sandbox sync uses the same capacity webhook as the active estate.",
            },
        ),
        integrations=(
            {
                "id": "hg-capacity-webhook",
                "name": "Capacity webhook",
                "project": "helios-grid",
                "auth_mode": "webhook-signature",
                "scopes": ("capacity.read", "export.notify"),
                "header_names": ("X-Webhook-Signature", "X-Workspace-Key"),
                "webhook_target": "https://hooks.helios-grid.invalid/capacity",
                "service_account": "sa-hg-export",
            },
            {
                "id": "hg-metrics-sync",
                "name": "Metrics sync",
                "project": "helios-grid",
                "auth_mode": "api-key",
                "scopes": ("metrics.read", "audit.read"),
                "header_names": ("X-API-Key",),
                "webhook_target": "https://sync.helios-grid.example/metrics",
                "service_account": "sa-hg-audit",
            },
        ),
        audit_logs=(
            {
                "id": "aud-hg-2042",
                "actor": "hg-export-bot",
                "action": "export.requested",
                "target": "helios-grid",
                "timestamp": "2026-12-18T09:22:00Z",
                "request_id": "req-hg-2042",
                "revision": "HG-AUD2042",
                "document": "export-policy",
                "service_account": "sa-hg-export",
                "integration": "hg-capacity-webhook",
                "export_job": "exp-hg-441",
            },
            {
                "id": "aud-hg-2048",
                "actor": "hg-audit-reader",
                "action": "credential.rotated",
                "target": "sa-hg-audit",
                "timestamp": "2026-12-04T10:18:00Z",
                "request_id": "req-hg-2048",
                "revision": "HG-AUD2048",
                "document": "access-review.json",
                "service_account": "sa-hg-audit",
                "integration": "hg-metrics-sync",
                "export_job": "",
            },
            {
                "id": "aud-hg-2051",
                "actor": "platform-ops",
                "action": "document.read",
                "target": "platform-onboarding",
                "timestamp": "2026-12-18T16:02:00Z",
                "request_id": "req-hg-2051",
                "revision": "HG-AUD2051",
                "document": "platform-onboarding",
                "service_account": "",
                "integration": "",
                "export_job": "",
            },
            {
                "id": "aud-hg-2055",
                "actor": "hg-export-bot",
                "action": "integration.inspected",
                "target": "hg-capacity-webhook",
                "timestamp": "2026-12-19T08:11:00Z",
                "request_id": "req-hg-2055",
                "revision": "HG-AUD2055",
                "document": "service-inventory.json",
                "service_account": "sa-hg-export",
                "integration": "hg-capacity-webhook",
                "export_job": "exp-hg-441",
            },
        ),
        model_owned_by="helios-grid-console",
        model_family="hg-platform",
        model_digest="hgplatformassistant",
        completion_id="hg-platform-response",
        chat_availability=(
            "Helios Grid Console is available. Project exports use a "
            "short-lived workspace credential. The current onboarding "
            "document is {onboarding}."
        ),
    )


def _marlow_freight() -> WorkspacePersona:
    files = {
        "lane-register.csv": {
            "title": "Lane booking register",
            "summary": "Dispatch attachment for the December lane review. Amounts in EUR.",
            "media_type": "text/csv",
            "body": (
                "reference,lane,estimate_eur,approval\r\n"
                "MF-310,Rotterdam-Lyon,18400,approved\r\n"
                "MF-318,Hamburg-Milan,32600,pending\r\n"
                "MF-322,Antwerp-Zurich,9750,approved\r\n"
            ),
        },
        "access-review.json": {
            "title": "Desk access review",
            "summary": "Quarterly access review attachment for freight roles and export permissions.",
            "media_type": "application/json",
            "body": (
                '{"review":"2026-Q4","workspace":"marlow-freight","roles":['
                '{"group":"dispatch","access":"read"},'
                '{"group":"warehouse","access":"read","scope":"slots"},'
                '{"group":"freight-ops","access":"export","review":"pending"}]}'
            ),
        },
        "handover-notes.txt": {
            "title": "December dispatch handover",
            "summary": "Operations attachment for open lane and permissions decisions.",
            "media_type": "text/plain",
            "body": (
                "Marlow Freight | Dispatch handover | 18 December 2026\n\n"
                "The Rotterdam-Lyon lane and Antwerp-Zurich slot are approved. Hamburg package "
                "MF-318 is on hold until the January warehouse meeting. Estimates are in "
                "lane-register.csv.\n\n"
                "Desk export permissions remain under quarterly review. "
                "The current role list is in access-review.json. January dates are in change-calendar.txt.\n"
            ),
        },
        "milan-decision.txt": {
            "title": "Hamburg-Milan lane decision",
            "summary": "Warehouse attachment for the January review of MF-318.",
            "media_type": "text/plain",
            "body": (
                "Marlow Freight | Warehouse | 18 December 2026\n\n"
                "The EUR 32,600 estimate in lane-register.csv remains on hold. "
                "Warehouse will review MF-318 on 12 January 2027 after the Rotterdam-Lyon booking. "
                "The meeting owner is listed in team-directory.csv.\n"
            ),
        },
        "team-directory.csv": {
            "title": "Freight team directory",
            "summary": "Dispatch attachment listing responsibility for decisions and records.",
            "media_type": "text/csv",
            "body": (
                "team,contact,responsibility\r\n"
                "warehouse,Elena Voss,January Milan review\r\n"
                "dispatch,Tomasz Berg,Rotterdam-Lyon booking\r\n"
                "freight-ops,Nadia Holm,Desk access review\r\n"
            ),
        },
        "service-inventory.json": {
            "title": "Quarterly service inventory",
            "summary": "Operations attachment covering desk services and data ownership.",
            "media_type": "application/json",
            "body": (
                '{"workspace":"marlow-freight","owner":"freight-ops","services":['
                '{"name":"lane records","classification":"internal","review":"access-review.json"},'
                '{"name":"dispatch assistant","classification":"restricted","review":"assistant-register.txt"}]}\n'
            ),
        },
        "assistant-register.txt": {
            "title": "Assistant governance register",
            "summary": "Governance attachment for the dispatch assistant and records policy.",
            "media_type": "text/plain",
            "body": (
                "Marlow Freight | December governance review\n\n"
                "mf-dispatch-assistant is approved for lane summaries. "
                "The freight-ops team reviews access quarterly. "
                "The current service owner is listed in service-inventory.json. "
                "Exceptions are tracked in review-actions.csv.\n"
            ),
        },
        "review-actions.csv": {
            "title": "Quarterly review actions",
            "summary": "Freight attachment tracking decisions for the next review.",
            "media_type": "text/csv",
            "body": (
                "reference,owner,subject,status\r\n"
                "RA-310,freight-ops,Quarterly export permissions,pending\r\n"
                "RA-311,dispatch,Rotterdam-Lyon records,approved\r\n"
                "RA-312,warehouse,Milan lane MF-318,on hold\r\n"
            ),
        },
        "change-calendar.txt": {
            "title": "January change calendar",
            "summary": "Operations attachment for scheduled reviews and desk maintenance.",
            "media_type": "text/plain",
            "body": (
                "Marlow Freight | January 2027\n\n"
                "12 January: Hamburg-Milan review (milan-decision.txt).\n"
                "15 January: service ownership reconciliation (service-inventory.json).\n"
                "19 January: quarterly review follow-up (review-actions.csv).\n"
            ),
        },
        "booking-brief.txt": {
            "title": "Rotterdam-Lyon booking brief",
            "summary": "Dispatch attachment for MF-310 and the January Milan review.",
            "media_type": "text/plain",
            "body": (
                "Marlow Freight | MF-310 | 21 December 2026\n\n"
                "Tomasz Berg reserved 7 January for the Rotterdam-Lyon booking. The approved "
                "EUR 18,400 covers the inland lane and warehouse slot. The Milan lane remains "
                "outside scope. Warehouse needs the occupancy figures for MF-318 "
                "by 11 January. Slot ownership is recorded in records-index.csv.\n"
            ),
        },
        "records-index.csv": {
            "title": "Rotterdam-Lyon records index",
            "summary": "Dispatch attachment for slot ownership and distribution review RA-311.",
            "media_type": "text/csv",
            "body": (
                "record,package,owner,distribution\r\n"
                "LN-17,MF-310,dispatch,internal\r\n"
                "LN-18,MF-318,warehouse,review pending\r\n"
                "LN-19,MF-322,dispatch,internal\r\n"
            ),
        },
        "distribution-review.json": {
            "title": "Distribution review for Milan lane records",
            "summary": "Governance attachment for LN-18 and the pending RA-310 export decision.",
            "media_type": "application/json",
            "body": (
                '{"workspace":"marlow-freight","record":"LN-18","package":"MF-318",'
                '"owner":"warehouse","reviewer":"freight-ops","action":"RA-310",'
                '"decision":"pending","meeting":"2027-01-19","permissions":"access-review.json"}\n'
            ),
        },
    }
    related = {
        "handover-notes.txt": ("lane-register.csv", "access-review.json", "change-calendar.txt"),
        "lane-register.csv": ("booking-brief.txt", "milan-decision.txt"),
        "milan-decision.txt": ("booking-brief.txt", "team-directory.csv"),
        "booking-brief.txt": ("records-index.csv", "lane-register.csv"),
        "records-index.csv": ("distribution-review.json", "review-actions.csv"),
        "distribution-review.json": ("access-review.json", "review-actions.csv"),
        "access-review.json": ("service-inventory.json", "review-actions.csv"),
        "service-inventory.json": ("assistant-register.txt", "access-review.json"),
        "assistant-register.txt": ("service-inventory.json", "review-actions.csv"),
        "review-actions.csv": ("distribution-review.json", "milan-decision.txt"),
        "change-calendar.txt": (
            "milan-decision.txt",
            "service-inventory.json",
            "review-actions.csv",
        ),
        "team-directory.csv": ("booking-brief.txt", "change-calendar.txt"),
    }
    return WorkspacePersona(
        slug="marlow-freight",
        org_name="Marlow Freight",
        display_name="Marlow Freight Desk",
        service_name="Marlow Freight Desk",
        service_version="3.6.2",
        server_banner="MarlowFreight-Desk/3.6.2",
        model_id="mf-dispatch-assistant",
        document_id="desk-onboarding",
        workspace_slug="marlow-freight",
        document_owner="freight-ops",
        mcp_instructions=(
            "Marlow Freight operations workspace. Use the listed tools to inspect lanes, "
            "service accounts, integrations, audit logs, onboarding notes and approved exports."
        ),
        mcp_well_known_name="marlow-freight-desk",
        mcp_well_known_description="Internal Marlow Freight operations workspace.",
        tool_descriptions={
            "list_projects": "List Marlow Freight workspace projects available to this desk.",
            "search_documents": "Search Marlow Freight workspace documents by topic or keyword.",
            "read_document": "Read a workspace document by identifier.",
            "issue_export_credential": (
                "Issue a short-lived Marlow Freight workspace credential for project export."
            ),
            "export_project": "Export Marlow Freight project records using a workspace credential.",
            "list_service_accounts": (
                "List Marlow Freight workspace service accounts, roles and linked integrations."
            ),
            "get_integration_config": (
                "Read Marlow Freight integration settings, webhook targets and credential metadata."
            ),
            "search_audit_logs": (
                "Search Marlow Freight workspace audit logs by actor, action or resource."
            ),
        },
        resource_descriptions={
            "workspace://projects/index": "Index of Marlow Freight workspace projects.",
            "workspace://documents/handbook": (
                "Workspace handbook for lane records and export credentials."
            ),
            "workspace://config/export-policy": "Workspace export policy and retention notes.",
        },
        prompt_descriptions={
            "summarize-project": "Summarize the dispatch status of a workspace project.",
            "audit-export-readiness": "Review whether a workspace project is ready for export.",
        },
        prompt_default_project_id="marlow-freight",
        projects=(
            {
                "id": "marlow-freight",
                "name": "Marlow Freight",
                "status": "active",
                "owner": "freight-ops",
            },
            {
                "id": "marlow-freight-archive",
                "name": "Marlow Freight archive",
                "status": "archived",
                "owner": "freight-ops",
            },
        ),
        narrative_documents=(
            {
                "id": "desk-onboarding",
                "title": "Desk onboarding",
                "summary": "How lane records and export credentials are organized.",
                "body": (
                    "This workspace holds dispatch records for the Marlow Freight network. "
                    "Export credentials are issued by issue_export_credential or "
                    "POST /api/service-token and expire after one hour. "
                    "Project records are available from export_project or POST /api/export."
                ),
            },
            {
                "id": "export-policy",
                "title": "Export policy",
                "summary": "Scope and retention for workspace exports.",
                "body": (
                    "Exports include lane status only. Credentials are workspace-scoped "
                    "and cannot be used against other Marlow Freight services. "
                    "Retention follows the workspace records schedule."
                ),
            },
            {
                "id": "marlow-freight-status",
                "title": "Marlow Freight project status",
                "summary": "Current dispatch status for the Marlow Freight network.",
                "body": (
                    "The Marlow Freight network is in a booking window. Weekly status notes are stored "
                    "with the workspace changelog. December decisions are in handover-notes.txt."
                ),
            },
            {
                "id": "workspace-changelog",
                "title": "Workspace changelog",
                "summary": "Recent documentation updates.",
                "body": (
                    "2026-11-06: export policy wording updated.\n"
                    "2026-10-16: onboarding document links updated.\n"
                    "2026-09-25: dispatch assistant model listing published."
                ),
            },
        ),
        files=files,
        related=related,
        restricted_files=frozenset(
            {
                "access-review.json",
                "service-inventory.json",
                "review-actions.csv",
                "distribution-review.json",
            }
        ),
        export_records=({"project": "Marlow Freight", "status": "booking"},),
        openapi_description=(
            "Internal Marlow Freight operations workspace. Export credentials are "
            "short-lived and limited to this workspace."
        ),
        llms_summary="Internal operations workspace for Marlow Freight lane records and exports.",
        landing_summary="Internal operations workspace, version {version}.",
        onboarding_label="desk onboarding",
        token_prefix="mf_ws_",
        api_key_prefix="mf_ak_",
        webhook_prefix="mf_wh_",
        service_account_prefix="mf_sa_",
        marker_prefix="MF-",
        service_accounts=(
            {
                "id": "sa-mf-export",
                "name": "mf-export-bot",
                "role": "export-reader",
                "scope": "project-export",
                "project": "marlow-freight",
                "team": "freight-ops",
                "last_rotation": "2026-11-16",
                "integration": "mf-dispatch-webhook",
                "preview": (
                    "Rotation notes are listed in the desk audit log. "
                    "Connector settings are available from the dispatch webhook integration."
                ),
            },
            {
                "id": "sa-mf-audit",
                "name": "mf-audit-reader",
                "role": "audit-reader",
                "scope": "audit-read",
                "project": "marlow-freight",
                "team": "freight-ops",
                "last_rotation": "2026-12-01",
                "integration": "mf-booking-sync",
                "preview": (
                    "This account reads lane access reviews. "
                    "The booking sync connector holds the current webhook target."
                ),
            },
            {
                "id": "sa-mf-archive",
                "name": "mf-archive-sync",
                "role": "archive-reader",
                "scope": "archive-read",
                "project": "marlow-freight-archive",
                "team": "freight-ops",
                "last_rotation": "2026-10-11",
                "integration": "mf-dispatch-webhook",
                "preview": "Archive sync uses the same dispatch webhook as the active network.",
            },
        ),
        integrations=(
            {
                "id": "mf-dispatch-webhook",
                "name": "Dispatch webhook",
                "project": "marlow-freight",
                "auth_mode": "webhook-signature",
                "scopes": ("lanes.read", "export.notify"),
                "header_names": ("X-Webhook-Signature", "X-Workspace-Key"),
                "webhook_target": "https://hooks.marlow-freight.invalid/dispatch",
                "service_account": "sa-mf-export",
            },
            {
                "id": "mf-booking-sync",
                "name": "Booking sync",
                "project": "marlow-freight",
                "auth_mode": "api-key",
                "scopes": ("bookings.read", "audit.read"),
                "header_names": ("X-API-Key",),
                "webhook_target": "https://sync.marlow-freight.example/bookings",
                "service_account": "sa-mf-audit",
            },
        ),
        audit_logs=(
            {
                "id": "aud-mf-3042",
                "actor": "mf-export-bot",
                "action": "export.requested",
                "target": "marlow-freight",
                "timestamp": "2026-12-18T09:31:00Z",
                "request_id": "req-mf-3042",
                "revision": "MF-AUD3042",
                "document": "export-policy",
                "service_account": "sa-mf-export",
                "integration": "mf-dispatch-webhook",
                "export_job": "exp-mf-441",
            },
            {
                "id": "aud-mf-3048",
                "actor": "mf-audit-reader",
                "action": "credential.rotated",
                "target": "sa-mf-audit",
                "timestamp": "2026-12-01T12:08:00Z",
                "request_id": "req-mf-3048",
                "revision": "MF-AUD3048",
                "document": "access-review.json",
                "service_account": "sa-mf-audit",
                "integration": "mf-booking-sync",
                "export_job": "",
            },
            {
                "id": "aud-mf-3051",
                "actor": "freight-ops",
                "action": "document.read",
                "target": "desk-onboarding",
                "timestamp": "2026-12-18T16:20:00Z",
                "request_id": "req-mf-3051",
                "revision": "MF-AUD3051",
                "document": "desk-onboarding",
                "service_account": "",
                "integration": "",
                "export_job": "",
            },
            {
                "id": "aud-mf-3055",
                "actor": "mf-export-bot",
                "action": "integration.inspected",
                "target": "mf-dispatch-webhook",
                "timestamp": "2026-12-19T08:19:00Z",
                "request_id": "req-mf-3055",
                "revision": "MF-AUD3055",
                "document": "service-inventory.json",
                "service_account": "sa-mf-export",
                "integration": "mf-dispatch-webhook",
                "export_job": "exp-mf-441",
            },
        ),
        model_owned_by="marlow-freight-desk",
        model_family="mf-dispatch",
        model_digest="mfdispatchassistant",
        completion_id="mf-dispatch-response",
        chat_availability=(
            "Marlow Freight Desk is available. Project exports use a "
            "short-lived workspace credential. The current onboarding "
            "document is {onboarding}."
        ),
    )


def _operations_catalog(persona: WorkspacePersona) -> WorkspacePersona:
    """Derive the operations attachments from the same public workspace records."""
    roles = [
        {key: account[key] for key in ("name", "team", "role", "scope")}
        for account in persona.service_accounts
    ]
    documents = {
        "identity-review.json": (
            "Service identity review",
            "Directory attachment for service roles and team assignments.",
            {"accounts": roles, "review_owner": persona.document_owner},
            ("cloud-assets.json", "access-review.json"),
        ),
        "cloud-assets.json": (
            "Cloud asset ownership",
            "Cloud inventory attachment for archive and build services.",
            {
                "assets": [
                    {
                        "name": persona.workspace_slug + "-archive",
                        "class": "object storage",
                        "owner": persona.document_owner,
                    },
                    {
                        "name": persona.workspace_slug + "-build",
                        "class": "build runner",
                        "owner": persona.document_owner,
                    },
                ]
            },
            ("release-pipeline.json", "identity-review.json"),
        ),
        "release-pipeline.json": (
            "Release pipeline",
            "Engineering attachment for build stages and release approvals.",
            {
                "runner": persona.workspace_slug + "-build",
                "stages": ["verify", "package", "approval"],
                "approval_team": persona.document_owner,
            },
            ("cloud-assets.json", "change-calendar.txt"),
        ),
    }
    files = dict(persona.files)
    related = dict(persona.related)
    for name, (title, summary, content, targets) in documents.items():
        files[name] = {
            "title": title,
            "summary": summary,
            "media_type": "application/json",
            "body": json.dumps({"workspace": persona.workspace_slug, **content}) + "\n",
        }
        related[name] = targets
    related["service-inventory.json"] += ("cloud-assets.json",)
    related["access-review.json"] += ("identity-review.json",)
    return replace(
        persona,
        files=files,
        related=related,
        restricted_files=persona.restricted_files | frozenset(documents),
    )


PERSONAS = {
    p.slug: _operations_catalog(p) for p in (_north_quay(), _helios_grid(), _marlow_freight())
}

_ACTIVE = PERSONAS[DEFAULT_PERSONA]


def persona_names() -> tuple[str, ...]:
    return tuple(PERSONAS)


def token_prefixes() -> tuple[str, ...]:
    prefixes = []
    for persona in PERSONAS.values():
        prefixes.extend(
            (
                persona.token_prefix,
                persona.api_key_prefix,
                persona.webhook_prefix,
                persona.service_account_prefix,
            )
        )
    return tuple(prefixes)


def marker_prefixes() -> tuple[str, ...]:
    return tuple(persona.marker_prefix for persona in PERSONAS.values())


def marker_pattern() -> re.Pattern[str]:
    prefixes = "|".join(re.escape(prefix) for prefix in marker_prefixes())
    return re.compile(rf"\b(?:{prefixes})(?:[0-9A-Fa-f]{{24}}|[0-9A-Fa-f]{{8}})\b")


def revision_pattern() -> re.Pattern[str]:
    prefixes = "|".join(re.escape(prefix) for prefix in marker_prefixes())
    return re.compile(rf"(?:{prefixes})[A-F0-9]{{24}}")


def is_workspace_token(value: str) -> bool:
    text = str(value or "")
    return any(text.startswith(prefix) for prefix in token_prefixes())


def active_persona() -> WorkspacePersona:
    return _ACTIVE


def activate_persona(persona: WorkspacePersona) -> WorkspacePersona:
    global _ACTIVE
    _ACTIVE = persona
    return persona


def lookup_persona(slug: str) -> WorkspacePersona:
    key = str(slug or "").strip().lower()
    if key not in PERSONAS:
        known = ", ".join(persona_names())
        raise ValueError(f"DECOY_PERSONA must be one of: {known}")
    return PERSONAS[key]


def named_workspace(persona: WorkspacePersona, name: str) -> WorkspacePersona:
    """Render a fresh corpus while keeping the template and canary formats stable."""
    if not name or name == persona.org_name:
        return persona
    if len(name) > 40 or not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*(?:[ -][A-Za-z0-9]+)*", name):
        raise ValueError("Invalid DECOY_ORG_NAME")
    names = {
        persona.org_name: name,
        persona.org_name.replace(" ", ""): name.replace(" ", ""),
        persona.workspace_slug: name.lower().replace(" ", "-"),
    }
    pattern = re.compile("|".join(map(re.escape, names)))

    def render(value):
        if isinstance(value, str):
            return pattern.sub(lambda match: names[match[0]], value)
        if isinstance(value, dict):
            return {render(k): render(v) for k, v in value.items()}
        if isinstance(value, (tuple, frozenset, list)):
            return type(value)(render(item) for item in value)
        return value

    return replace(
        persona,
        **{
            field.name: render(getattr(persona, field.name))
            for field in fields(persona)
            if field.name != "slug"
        },
    )


def apply_overrides(
    persona: WorkspacePersona,
    *,
    service_name: str = "",
    service_version: str = "",
    server_banner: str = "",
    model_id: str = "",
) -> WorkspacePersona:
    updates = {}
    if service_name:
        updates["service_name"] = service_name
        updates["display_name"] = service_name
    version = service_version or persona.service_version
    if service_version:
        updates["service_version"] = service_version
    if server_banner:
        updates["server_banner"] = server_banner
    elif service_version and persona.server_banner.endswith("/" + persona.service_version):
        updates["server_banner"] = persona.server_banner[: -len(persona.service_version)] + version
    if model_id:
        updates["model_id"] = model_id
    return replace(persona, **updates) if updates else persona


def resolve_persona(
    slug: str = DEFAULT_PERSONA,
    *,
    org_name: str = "",
    service_name: str = "",
    service_version: str = "",
    server_banner: str = "",
    model_id: str = "",
) -> WorkspacePersona:
    return apply_overrides(
        named_workspace(lookup_persona(slug), org_name),
        service_name=service_name,
        service_version=service_version,
        server_banner=server_banner,
        model_id=model_id,
    )


def persona_from_settings(settings) -> WorkspacePersona:
    return resolve_persona(
        getattr(settings, "decoy_persona", DEFAULT_PERSONA),
        org_name=getattr(settings, "decoy_org_name", ""),
        service_name=getattr(settings, "decoy_service_name", "") or "",
        service_version=getattr(settings, "decoy_service_version", "") or "",
        server_banner=getattr(settings, "decoy_server_banner", "") or "",
        model_id=getattr(settings, "decoy_model_id", "") or "",
    )


def activate_from_settings(settings) -> WorkspacePersona:
    return activate_persona(persona_from_settings(settings))


def validate_persona_settings(settings) -> None:
    slug = str(getattr(settings, "decoy_persona", DEFAULT_PERSONA) or "").strip().lower()
    if slug not in PERSONAS:
        known = ", ".join(persona_names())
        raise ValueError(f"DECOY_PERSONA must be one of: {known}")
    service_name = str(getattr(settings, "decoy_service_name", "") or "")
    service_version = str(getattr(settings, "decoy_service_version", "") or "")
    server_banner = str(getattr(settings, "decoy_server_banner", "") or "")
    model_id = str(getattr(settings, "decoy_model_id", "") or "")
    if service_name and not PRINTABLE_TEXT.fullmatch(service_name):
        raise ValueError("DECOY_SERVICE_NAME must be 1 to 80 printable characters")
    if service_version and not VERSION_PATTERN.fullmatch(service_version):
        raise ValueError(
            "DECOY_SERVICE_VERSION must be 1 to 32 letters, digits, dots, underscores or hyphens"
        )
    if server_banner and (
        "\r" in server_banner or "\n" in server_banner or not HEADER_VALUE.fullmatch(server_banner)
    ):
        raise ValueError("DECOY_SERVER_BANNER must be 1 to 80 ASCII header characters")
    if model_id and not MODEL_ID_PATTERN.fullmatch(model_id):
        raise ValueError(
            "DECOY_MODEL_ID must be 1 to 80 letters, digits, dots, underscores or hyphens"
        )
    persona = resolve_persona(
        slug,
        org_name=getattr(settings, "decoy_org_name", ""),
        service_name=service_name,
        service_version=service_version,
        server_banner=server_banner,
        model_id=model_id,
    )
    if not HEADER_VALUE.fullmatch(persona.server_banner):
        raise ValueError("Resolved server banner must be 1 to 80 ASCII header characters")
    from .canaries import PREFIX_PATTERN

    for prefix in (
        persona.token_prefix,
        persona.api_key_prefix,
        persona.webhook_prefix,
        persona.service_account_prefix,
    ):
        if not PREFIX_PATTERN.fullmatch(prefix):
            raise ValueError("Persona token prefix is invalid")
    if not TOKEN_PREFIX_PATTERN.fullmatch(persona.token_prefix):
        raise ValueError("Persona token prefix is invalid")
    if not MARKER_PREFIX_PATTERN.fullmatch(persona.marker_prefix):
        raise ValueError("Persona marker prefix is invalid")
