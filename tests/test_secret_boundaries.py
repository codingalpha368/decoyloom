from urllib.parse import urlencode

from test_local_console import script

from agent_honeypot.config import Settings
from agent_honeypot.security import redact
from agent_honeypot.telemetry import capture_headers, redact_query


def test_settings_repr_omits_access_material():
    fields = (
        "ingest_token",
        "read_token",
        "admin_token",
        "ingress_token",
        "metrics_token",
        "agent_key",
        "jev_key",
        "pseudonym_salt",
        "collector_url",
    )
    assert "private-fixture" not in repr(Settings(**dict.fromkeys(fields, "private-fixture")))


def test_redaction_across_evidence_surfaces():
    marker = "gh" + "o_" + "Z" * 34
    fields = dict.fromkeys(
        (
            "refresh_token",
            "session_token",
            "code",
            "X-Amz-Signature",
            "client_secret",
            "code_verifier",
        ),
        "private-fixture",
    )
    fields.update({marker: "ok", "page": "42", "q": marker})
    for result in (str(redact(fields)), redact_query(urlencode(fields))):
        assert "private-fixture" not in result and marker not in result
        assert "page" in result and "42" in result
    headers = capture_headers({"mcp-api-key": "private-fixture", "user-agent": marker})
    assert "mcp-api-key" not in headers and marker not in str(headers)
    for value in (
        '{"api_key": "private-fixture"}',
        "token=Bearer private-fixture",
        "https://name:private-fixture@example.org",
        "-----BEGIN PRIVATE KEY-----\nprivate-fixture",
    ):
        assert "private-fixture" not in redact(value)


def test_forward_confirmation_only_displays_origin(tmp_path, monkeypatch, capsys):
    wizard = script("install")
    monkeypatch.chdir(tmp_path)
    wizard.write(
        wizard.ROOT / "secrets/collectors/https/receiver.toml",
        'url = "https://example.org:9443/private-fixture?q=hidden"\n# private-fixture',
    )
    monkeypatch.setattr(wizard, "yes", lambda _: False)
    wizard.forward({"receiver": "https", "events": False})
    assert capsys.readouterr().out.strip() == "Receiver origin https://example.org:9443"
