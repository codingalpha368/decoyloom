import os
import re
from dataclasses import dataclass, field
from pathlib import Path

PROFILES = {
    "local": {"retention_days": 7, "max_events": 100_000, "rate_per_minute": 120},
    "lan": {"retention_days": 7, "max_events": 100_000, "rate_per_minute": 60},
    "internet": {"retention_days": 3, "max_events": 50_000, "rate_per_minute": 30},
}


def secret(name: str) -> str:
    filename = os.getenv(name + "_FILE")
    return Path(filename).read_text().strip() if filename else os.getenv(name, "")


def csv(name: str, default: str) -> list[str]:
    return [v.strip() for v in os.getenv(name, default).split(",") if v.strip()]


def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    return int(raw) if raw not in (None, "") else default


@dataclass
class Settings:
    db_path: str = "data/events.db"
    spool_path: str = "data/spool.db"
    sensor_id: str = "sensor-1"
    collector_url: str = field(default="http://127.0.0.1:8081", repr=False)
    ingest_token: str = field(default="", repr=False)
    read_token: str = field(default="", repr=False)
    metrics_token: str = field(default="", repr=False)
    admin_token: str = field(default="", repr=False)
    ingress_token: str = field(default="", repr=False)
    hosts: list[str] = field(
        default_factory=lambda: ["localhost", "127.0.0.1", "::1", "sensor", "control", "testserver"]
    )
    origins: list[str] = field(default_factory=list)
    known_scanners: list[str] = field(default_factory=list)
    cloudfront_viewer: bool = False
    lan_clients: str | None = None
    trusted_proxy_cidrs: list[str] = field(default_factory=list)
    retention_days: int = 7
    max_events: int = 100_000
    max_body: int = 8_192
    rate_per_minute: int = 120
    decoy_mcp: bool = True
    architect_mode: str = "off"
    architect_interval_hours: int = 6
    agent_provider: str = "off"
    agent_model: str = ""
    agent_key: str = field(default="", repr=False)
    agent_hourly_budget: int = 10
    jev_enabled: bool = False
    jev_key: str = field(default="", repr=False)
    jev_model: str = "jev-1.16.0"
    jev_interval: int = 60
    jev_hourly_budget: int = 20
    deployment_profile: str = "local"
    decoy_latency_ms: int = 0
    decoy_latency_jitter_ms: int = 0
    decoy_persona: str = "north-quay"
    decoy_org_name: str = ""
    decoy_service_name: str = ""
    decoy_service_version: str = ""
    decoy_server_banner: str = ""
    decoy_model_id: str = ""
    pseudonym_salt: str = field(default="local-test-pseudonym-salt", repr=False)
    jev_pseudonymize_ips: bool = True

    @classmethod
    def from_env(cls):
        profile = os.getenv("DEPLOYMENT_PROFILE", "local").strip().lower() or "local"
        if profile not in PROFILES:
            raise ValueError("DEPLOYMENT_PROFILE must be local, lan or internet")
        defaults = PROFILES[profile]
        salt = secret("PSEUDONYM_SALT") or os.getenv("PSEUDONYM_SALT", "")
        return cls(
            db_path=os.getenv("DATABASE_PATH", "data/events.db"),
            spool_path=os.getenv("SPOOL_PATH", "data/spool.db"),
            sensor_id=os.getenv("SENSOR_ID", "sensor-1"),
            collector_url=os.getenv("COLLECTOR_URL", "http://127.0.0.1:8081"),
            ingest_token=secret("INGEST_TOKEN"),
            read_token=secret("READ_TOKEN"),
            metrics_token=secret("METRICS_TOKEN"),
            admin_token=secret("ADMIN_TOKEN"),
            ingress_token=secret("INGRESS_TOKEN"),
            hosts=csv("ALLOWED_HOSTS", "localhost,127.0.0.1,::1,sensor,control,testserver"),
            origins=csv("ALLOWED_ORIGINS", ""),
            known_scanners=csv("KNOWN_SCANNER_CIDRS", ""),
            lan_clients=os.getenv("LAN_CLIENTS"),
            cloudfront_viewer=os.getenv("CLOUDFRONT_VIEWER", "false").lower() == "true",
            trusted_proxy_cidrs=csv("TRUSTED_PROXY_CIDRS", ""),
            retention_days=_int_env("RETENTION_DAYS", defaults["retention_days"]),
            max_events=_int_env("MAX_EVENTS", defaults["max_events"]),
            rate_per_minute=_int_env("RATE_PER_MINUTE", defaults["rate_per_minute"]),
            decoy_mcp=os.getenv("DECOY_MCP", "true").lower() == "true",
            architect_mode=os.getenv("ARCHITECT_MODE", "off").strip().lower(),
            architect_interval_hours=_int_env("ARCHITECT_INTERVAL_HOURS", 6),
            agent_provider=os.getenv("INVESTIGATOR_PROVIDER", "off").strip().lower(),
            agent_model=os.getenv("INVESTIGATOR_MODEL", "").strip(),
            agent_key=secret("INVESTIGATOR_API_KEY"),
            agent_hourly_budget=_int_env("INVESTIGATOR_HOURLY_BUDGET", 10),
            jev_enabled=os.getenv("JEV_ENABLED", "false").lower() == "true",
            jev_key=secret("TYPESAFE_API_KEY"),
            jev_model=os.getenv("JEV_MODEL", "jev-1.16.0"),
            jev_interval=int(os.getenv("JEV_INTERVAL_SECONDS", "60")),
            jev_hourly_budget=int(os.getenv("JEV_HOURLY_BUDGET", "20")),
            deployment_profile=profile,
            decoy_latency_ms=_int_env("DECOY_LATENCY_MS", 0 if profile == "local" else 80),
            decoy_latency_jitter_ms=_int_env(
                "DECOY_LATENCY_JITTER_MS", 0 if profile == "local" else 40
            ),
            decoy_persona=os.getenv("DECOY_PERSONA", "north-quay").strip().lower() or "north-quay",
            decoy_org_name=os.getenv("DECOY_ORG_NAME", ""),
            decoy_service_name=os.getenv("DECOY_SERVICE_NAME", "").strip(),
            decoy_service_version=os.getenv("DECOY_SERVICE_VERSION", "").strip(),
            decoy_server_banner=os.getenv("DECOY_SERVER_BANNER", "").strip(),
            decoy_model_id=os.getenv("DECOY_MODEL_ID", "").strip(),
            pseudonym_salt=salt,
            jev_pseudonymize_ips=os.getenv("JEV_PSEUDONYMIZE_IPS", "true").lower() != "false",
        )

    def require(self, *names):
        values = [getattr(self, name) for name in names]
        if any(len(value) < 32 for value in values) or len(set(values)) != len(values):
            raise ValueError("Set distinct secrets of at least 32 characters: " + ", ".join(names))
        if "ingest_token" in names and (not self.sensor_id.strip() or len(self.sensor_id) > 80):
            raise ValueError("SENSOR_ID must contain 1 to 80 characters")
        if self.max_events < 100 or self.retention_days < 1:
            raise ValueError("Invalid storage limits")
        if (
            self.agent_provider not in ("off", "local", "openai", "claude", "chatgpt")
            or not 0 <= self.agent_hourly_budget <= 100
        ):
            raise ValueError("Invalid investigator provider or budget")
        if (
            self.architect_mode not in ("off", "local", "advisor")
            or not 1 <= self.architect_interval_hours <= 168
        ):
            raise ValueError("Invalid architect mode or interval")
        if self.architect_mode == "advisor" and self.agent_provider not in (
            "openai",
            "claude",
            "chatgpt",
        ):
            raise ValueError("Architect advisor requires a configured cloud investigator")
        if self.agent_provider in ("openai", "claude", "chatgpt") and not re.fullmatch(
            r"[a-zA-Z0-9._-]{1,100}", self.agent_model
        ):
            raise ValueError("Set an explicit investigator model ID")
        if self.agent_provider == "chatgpt" and self.agent_key:
            raise ValueError("ChatGPT sign-in cannot use an investigator API key")
        if self.agent_provider in ("openai", "claude") and (
            not self.agent_key
            or self.agent_key
            in (
                self.read_token,
                self.ingest_token,
                self.admin_token,
                self.metrics_token,
                self.ingress_token,
                self.jev_key,
                self.pseudonym_salt,
            )
        ):
            raise ValueError("Use a dedicated investigator key")
        if self.jev_interval < 5 or self.jev_hourly_budget < 0:
            raise ValueError("Invalid JEV execution limits")
        if self.deployment_profile not in PROFILES:
            raise ValueError("Invalid deployment profile")
        if self.decoy_latency_ms < 0 or self.decoy_latency_ms > 2_000:
            raise ValueError("Invalid decoy latency")
        if self.decoy_latency_jitter_ms < 0 or self.decoy_latency_jitter_ms > 2_000:
            raise ValueError("Invalid decoy latency jitter")
        from .personas import validate_persona_settings

        validate_persona_settings(self)
        if self.rate_per_minute < 1:
            raise ValueError("Invalid rate limit")
        if self.jev_enabled and (not self.jev_pseudonymize_ips or self.jev_model != "jev-1.16.0"):
            raise ValueError("JEV requires IP pseudonymization and jev-1.16.0")
        if self.jev_enabled and len(self.pseudonym_salt) < 16:
            raise ValueError("A pseudonym salt of at least 16 characters is required")
        from ipaddress import ip_network

        for cidr in self.trusted_proxy_cidrs:
            ip_network(cidr, strict=False)
