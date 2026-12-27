import base64
import hashlib
import json
import threading
import time
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from test_local_console import script

from agent_honeypot import advisors
from agent_honeypot import chatgpt as oauth
from agent_honeypot.config import Settings

ISSUED = "oaiapp_fixture"
PLAN = Settings(agent_provider="chatgpt", agent_model="fixture", architect_mode="advisor")
GRANT = {
    "access_token": "access-fixture",
    "refresh_token": "refresh-fixture",
    "scope": oauth.SCOPE,
    "token_type": "Bearer",
    "expires_in": 3600,
}
CHOICE = {"pivot": "session_history", "objective": "unclear", "exercise": "none"}


@pytest.fixture
def session(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.setattr(oauth, "ROOT", tmp_path)
    path = tmp_path / "session.json"
    oauth.save(
        path,
        oauth.credentials(
            {"host": "fixture", "client_id": ISSUED, "model": "fixture", "subject": "owner"}, GRANT
        ),
    )
    return path


def test_registration_and_pkce():
    params, verifier = oauth.authorization(
        {"host": "fixture"}, "http://127.0.0.1:1234/auth/callback"
    )
    assert params["client_id"] == oauth.DYNAMIC
    assert params["code_challenge"] == base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()
    ).decode().rstrip("=")
    base = "state=" + params["state"] + "&code=fixture"
    assert oauth.callback(base + "&client_id=" + ISSUED, params) == (ISSUED, "fixture")
    for bad in (
        base,
        base + "&client_id=dynamic_agent_client",
        base + "&client_id=x&state=y",
        base + "&client_id=x&error=access_denied",
        "state=invalid&client_id=x&code=f",
    ):
        with pytest.raises(ValueError):
            oauth.callback(bad, params)
    params, _ = oauth.authorization(
        {"host": "fixture", "client_id": ISSUED}, "http://127.0.0.1:1234/auth/callback"
    )
    assert "agent_name_hint" not in params
    base = "state=" + params["state"] + "&code=fixture"
    assert oauth.callback(base, params) == (ISSUED, "fixture")
    with pytest.raises(ValueError):
        oauth.callback(base + "&client_id=other", params)


def test_loopback_callback(monkeypatch, capsys):
    threads = []

    def visit(local):
        with httpx.Client(trust_env=False) as client:
            target = client.get(local).headers["location"]
            assert target.startswith(oauth.AUTH + "/api/accounts/authorize?")
            fields = parse_qs(urlsplit(target).query)
            redirect = fields["redirect_uri"][0]
            assert redirect.startswith("http://127.0.0.1:")
            client.get(
                redirect,
                params={"state": fields["state"][0], "client_id": ISSUED, "code": "code-fixture"},
            ).raise_for_status()

    def launch(local):
        threads.append(threading.Thread(target=visit, args=(local,)))
        threads[-1].start()
        return True

    monkeypatch.setattr(oauth.webbrowser, "open", launch)
    issued, nonce, grant = oauth.browser({"host": "fixture"})
    threads[0].join()
    assert issued == ISSUED and nonce and grant["code"] == "code-fixture"
    assert "code-fixture" not in str(capsys.readouterr())


def test_signed_identity_and_model_choice(session, monkeypatch, capsys):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True) | {
        "kid": "k",
        "alg": "RS256",
    }
    claims = {
        "iss": oauth.AUTH,
        "aud": ISSUED,
        "iat": int(time.time()),
        "exp": int(time.time()) + 600,
        "nonce": "n",
        "sub": "owner",
    }
    token = jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k"})

    def reply(request):
        if request.url == oauth.TOKEN:
            assert parse_qs(request.content.decode())["client_id"] == [ISSUED]
            return httpx.Response(200, json=GRANT | {"id_token": token})
        if request.url == oauth.RESOURCE + "/models":
            assert request.headers["Authorization"] == "Bearer access-fixture"
            return httpx.Response(
                200,
                json={
                    "models": [
                        {"visibility": "hide", "slug": "hidden"},
                        {"visibility": "list", "slug": "fixture"},
                    ]
                },
            )
        assert request.url == oauth.AUTH + "/.well-known/jwks.json"
        return httpx.Response(200, json={"keys": [public]})

    monkeypatch.setattr(oauth, "browser", lambda state: (ISSUED, "n", {}))
    monkeypatch.setattr("builtins.input", lambda label: "1")
    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        for nonce, previous in [("bad", "owner"), ("n", "different")]:
            with pytest.raises(ValueError):
                oauth.validate_identity(client, token, ISSUED, nonce, previous)
        with pytest.raises(jwt.InvalidAudienceError):
            oauth.validate_identity(client, token, "wrong", "n", None)
        oauth.login(client, session, {})
    assert session.stat().st_mode & 0o077 == 0
    assert json.loads(session.read_text())["model"] == "fixture"
    assert "access-fixture" not in str(capsys.readouterr())


def test_consent_and_separation():
    PLAN.require()
    with pytest.raises(ValueError):
        replace(PLAN, agent_key="api-key").require()
    with pytest.raises(ValueError):
        oauth.credentials({}, GRANT | {"scope": "openid email profile"})


def test_refresh_rotates_and_locks(session):
    state = json.loads(session.read_text())
    oauth.save(session, state | {"expires": 0})

    def reply(request):
        assert request.url == oauth.TOKEN
        assert parse_qs(request.content.decode())["grant_type"] == ["refresh_token"]
        with pytest.raises(BlockingIOError), oauth.locked(session.parent):
            pass
        return httpx.Response(200, json=GRANT | {"refresh_token": "rotated", "access_token": "new"})

    assert oauth.access(httpx.MockTransport(reply), "fixture") == "new"
    assert json.loads(session.read_text())["refresh_token"] == "rotated"
    assert oauth.access(None, "fixture") == "new"


def test_invalid_grant_clears_and_keeps_registration(session):
    oauth.save(session, json.loads(session.read_text()) | {"expires": 0})
    transport = httpx.MockTransport(lambda r: httpx.Response(400, json={"error": "invalid_grant"}))
    with pytest.raises(httpx.HTTPError):
        oauth.access(transport, "fixture")
    state = json.loads(session.read_text())
    assert (
        state["client_id"] == ISSUED
        and "access_token" not in state
        and "refresh_token" not in state
    )


async def test_fixed_stream(session):
    def reply(request):
        assert request.url == oauth.RESOURCE + "/responses"
        assert request.headers["Authorization"] == "Bearer access-fixture"
        body = json.loads(request.content)
        assert not body["store"] and body["stream"] and isinstance(body["input"], list)
        assert {"tools", "max_output_tokens", "background"}.isdisjoint(body)
        result = {
            "status": "completed",
            "output": [
                {
                    "type": "message",
                    "content": [{"type": "output_text", "text": json.dumps(CHOICE)}],
                }
            ],
        }
        return httpx.Response(
            200,
            text="event: response.completed\r\ndata: "
            + json.dumps({"type": "response.completed", "response": result})
            + "\r\n\r\n",
        )

    assert await advisors.decide(PLAN, {}, httpx.MockTransport(reply)) == CHOICE


@pytest.mark.parametrize("code", [400, 401, 403, 429])
async def test_pause_no_fallback_to_api(session, code):
    calls = []

    def reply(request):
        calls.append(request)
        return httpx.Response(code)

    for _ in range(2):
        with pytest.raises(advisors.PROVIDER_ERRORS):
            await advisors.decide(PLAN, {}, httpx.MockTransport(reply))
    assert len(calls) == 1 and json.loads(session.read_text())["paused"]


def test_logout(session):
    def reply(request):
        assert request.url == oauth.AUTH + "/api/accounts/oauth/revoke"
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        oauth.logout(client, session, json.loads(session.read_text()))
    assert "refresh-fixture" not in session.read_text()


def test_wizard_without_key(monkeypatch):
    wizard = script("install")
    values = iter(["", "", "5", "2", "3", "", ""])
    monkeypatch.setattr("builtins.input", lambda label: next(values))
    env, files, _ = wizard.interview()
    assert env["INVESTIGATOR_PROVIDER"] == "chatgpt" and env["ARCHITECT_MODE"] == "advisor"
    assert "investigator_key" not in files


@pytest.mark.parametrize(
    "event", ["response.failed", "response.incomplete", "response.output_text.delta", "error"]
)
def test_never_accept_partial_stream(event):
    with pytest.raises(ValueError):
        advisors.completed_stream(
            ("data: " + json.dumps({"type": event, "delta": "{}"}) + "\n\n").encode()
        )


async def test_two_workers_and_signed_out_fallback(session):
    from contextlib import closing

    from test_agents import trigger

    from agent_honeypot.agents import Orchestrator
    from agent_honeypot.architect import Architect
    from agent_honeypot.store import Store

    calls = []

    def mock(request):
        body = json.loads(request.content)
        assert "never-send-me" not in request.content.decode()
        assert "visitor.invalid" not in request.content.decode()
        assert "access-fixture" not in request.content.decode()
        properties = body["text"]["format"]["schema"]["properties"]
        decision = {k: v["enum"][0] for k, v in properties.items()}
        calls.append(set(decision))
        result = {
            "status": "completed",
            "output": [
                {
                    "type": "message",
                    "content": [{"type": "output_text", "text": json.dumps(decision)}],
                }
            ],
        }
        return httpx.Response(
            200,
            text="data: " + json.dumps({"type": "response.completed", "response": result}) + "\n\n",
        )

    with closing(Store(replace(PLAN, db_path=str(session.parent / "evidence.db")))) as store:
        transport = httpx.MockTransport(mock)
        investigator = Orchestrator(store, transport)
        architect = Architect(store, transport)
        trigger(store)
        assert await investigator.run_one() and await architect.run_due()
        assert investigator.reports()["items"][0]["decision_source"] == "chatgpt"
        assert architect.reports()["items"][0]["decision_source"] == "chatgpt"
        assert calls == [set(CHOICE), {"topic", "format"}]
        session.unlink()
        trigger(store, 2)
        assert await investigator.run_one()
        report = investigator.reports()["items"][-1]
        assert report["decision_source"] == "local" and report["status"] == "provider_failed"
        assert len(calls) == 2


def test_private_wizard_mount(tmp_path, monkeypatch):
    from pathlib import Path

    wizard = script("install")
    root = Path(__file__).parents[1]
    monkeypatch.chdir(tmp_path)
    for name in ("compose.yaml", "compose.chatgpt.yaml"):
        Path(name).write_text((root / name).read_text())
    values = iter(["", "", "5", "3", "3", "", ""])
    monkeypatch.setattr("builtins.input", lambda label: next(values))
    env, files, options = wizard.interview()

    def fake_login(command, folder):
        assert command == "login"
        folder.mkdir(mode=0o700)
        oauth.save(folder / "session.json", GRANT | {"model": "fixture"})

    monkeypatch.setattr(wizard, "chatgpt", fake_login)
    env["INVESTIGATOR_MODEL"] = wizard.sign_in()
    wizard.configure(env, files, options)
    monkeypatch.setattr(
        wizard,
        "docker",
        lambda *a, **kw: json.dumps(
            {
                "services": {
                    "control": {"ports": [{"host_ip": "127.0.0.1", "published": 8081}]},
                    "ingress": {"ports": [{"host_ip": "127.0.0.1", "published": 8080}]},
                }
            }
        ),
    )
    args = wizard.compose()
    assert "installation/chatgpt.yaml" in args
    assert "installation/advisor.yaml" not in args
    assert "access-fixture" not in (wizard.ROOT / ".env").read_text()


@pytest.mark.parametrize(
    "value,ok",
    [
        (3600, True),
        ("3600", True),
        (True, False),
        (False, False),
        (3600.0, False),
        ("3600.0", False),
        ("0", False),
        (0, False),
        (-1, False),
        ("-1", False),
        ("abc", False),
        ("", False),
        (None, False),
        ("03600", False),
    ],
)
def test_expires_in_lifetime(value, ok):
    grant = GRANT | {"expires_in": value}
    if ok:
        saved = oauth.credentials({"host": "fixture"}, grant)
        assert saved["expires"] > time.time()
    else:
        with pytest.raises(ValueError, match="Incomplete grant"):
            oauth.credentials({"host": "fixture"}, grant)


def test_callback_declined_and_safe_oauth_error():
    params, _ = oauth.authorization({"host": "fixture"}, "http://127.0.0.1:1234/auth/callback")
    with pytest.raises(ValueError, match="Authorization declined"):
        oauth.callback("state=" + params["state"] + "&error=access_denied", params)
    with pytest.raises(ValueError, match="Authorization failed: temporarily_unavailable"):
        oauth.callback("state=" + params["state"] + "&error=temporarily_unavailable", params)
    with pytest.raises(ValueError, match="Invalid OAuth state"):
        oauth.callback("state=wrong&error=access_denied", params)


def test_operator_messages_redact_secrets():
    leaked = oauth.operator_message(ValueError("access_token=secret-token code=abc"))
    assert "secret-token" not in leaked and "abc" not in leaked
    assert "private interactive terminal" in oauth.operator_message(
        ValueError("Private terminal required")
    )
    assert "declined" in oauth.operator_message(ValueError("Authorization declined")).lower()
    redacted = oauth.redact("Bearer secret-token refresh_token=abc123")
    assert "secret-token" not in redacted and "abc123" not in redacted


def test_cli_reports_terminal_and_permission_errors(tmp_path, monkeypatch):
    monkeypatch.setattr(oauth.sys, "argv", ["chatgpt", "login", str(tmp_path / "oauth")])
    monkeypatch.setattr(oauth.sys.stdin, "isatty", lambda: False)
    with pytest.raises(SystemExit, match="private interactive terminal"):
        oauth.run()
    tmp_path.chmod(0o755)
    monkeypatch.setattr(oauth.sys, "argv", ["chatgpt", "status", str(tmp_path)])
    with pytest.raises(SystemExit, match="private directory"):
        oauth.run()


def test_status_reports_pause_reason_without_tokens(session, monkeypatch, capsys):
    oauth.pause(
        "access-fixture",
        429,
        "Paused. Review ChatGPT plan usage limits before signing in again.",
    )
    monkeypatch.setattr(oauth.sys, "argv", ["chatgpt", "status", str(session.parent)])
    oauth.main()
    output = capsys.readouterr().out
    assert "usage limits" in output
    assert "access-fixture" not in output and "refresh-fixture" not in output


async def test_stream_usage_limit_pauses_and_falls_back(session):
    calls = []

    def reply(request):
        calls.append(request)
        event = {
            "type": "response.failed",
            "response": {
                "status": "failed",
                "error": {"code": "subscription_sharing_usage_limit_exceeded"},
            },
        }
        return httpx.Response(200, text="data: " + json.dumps(event) + "\n\n")

    for _ in range(2):
        with pytest.raises(advisors.PROVIDER_ERRORS):
            await advisors.decide(PLAN, {}, httpx.MockTransport(reply))
    state = json.loads(session.read_text())
    assert len(calls) == 1
    assert state["paused"] == 429
    assert "usage limits" in state["pause_reason"]
    assert "access-fixture" not in state["pause_reason"]


async def test_stream_availability_error_does_not_pause(session):
    def reply(request):
        event = {
            "type": "response.failed",
            "response": {
                "status": "failed",
                "error": {"code": "subscription_sharing_usage_unavailable"},
            },
        }
        return httpx.Response(200, text="data: " + json.dumps(event) + "\n\n")

    with pytest.raises(advisors.PROVIDER_ERRORS):
        await advisors.decide(PLAN, {}, httpx.MockTransport(reply))
    assert not json.loads(session.read_text()).get("paused")


async def test_http_400_structured_output_pause_reason(session):
    def reply(request):
        return httpx.Response(
            400,
            json={
                "error": {
                    "code": "subscription_sharing_unsupported_capability",
                    "param": "text.format",
                    "message": "access-fixture should never be copied",
                }
            },
        )

    with pytest.raises(advisors.PROVIDER_ERRORS):
        await advisors.decide(PLAN, {}, httpx.MockTransport(reply))
    state = json.loads(session.read_text())
    assert state["paused"] == 400
    assert "structured" in state["pause_reason"]
    assert "access-fixture" not in state["pause_reason"]
    assert "text.format" not in state["pause_reason"]


async def test_http_503_does_not_pause(session):
    def reply(request):
        return httpx.Response(503, json={"error": {"code": "subscription_sharing_usage_unavailable"}})

    with pytest.raises(advisors.PROVIDER_ERRORS):
        await advisors.decide(PLAN, {}, httpx.MockTransport(reply))
    assert not json.loads(session.read_text()).get("paused")


def test_refresh_accepts_string_expires_in(session):
    oauth.save(session, json.loads(session.read_text()) | {"expires": 0})

    def reply(request):
        return httpx.Response(
            200,
            json=GRANT | {"expires_in": "3600", "refresh_token": "rotated", "access_token": "new"},
        )

    assert oauth.access(httpx.MockTransport(reply), "fixture") == "new"
    assert json.loads(session.read_text())["refresh_token"] == "rotated"


def test_login_mock_accepts_string_expires_in(session, monkeypatch, capsys):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True) | {
        "kid": "k",
        "alg": "RS256",
    }
    claims = {
        "iss": oauth.AUTH,
        "aud": ISSUED,
        "iat": int(time.time()),
        "exp": int(time.time()) + 600,
        "nonce": "n",
        "sub": "owner",
    }
    token = jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k"})

    def reply(request):
        if request.url == oauth.TOKEN:
            return httpx.Response(200, json=GRANT | {"expires_in": "3600", "id_token": token})
        if request.url == oauth.RESOURCE + "/models":
            return httpx.Response(
                200, json={"models": [{"visibility": "list", "slug": "fixture"}]}
            )
        return httpx.Response(200, json={"keys": [public]})

    monkeypatch.setattr(oauth, "browser", lambda state: (ISSUED, "n", {}))
    monkeypatch.setattr("builtins.input", lambda label: "1")
    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        oauth.login(client, session, {})
    saved = json.loads(session.read_text())
    assert saved["model"] == "fixture" and saved["expires"] > time.time()
    assert "access-fixture" not in str(capsys.readouterr())


def test_wizard_surfaces_chatgpt_cli_failure(monkeypatch):
    wizard = script("install")

    def failed(*args, **kwargs):
        class Result:
            returncode = 1

        return Result()

    monkeypatch.setattr(wizard.shutil, "which", lambda name: "/usr/bin/uv")
    monkeypatch.setattr(wizard.subprocess, "run", failed)
    with pytest.raises(ValueError, match="ChatGPT login did not complete"):
        wizard.chatgpt("login", "secrets/chatgpt")


@pytest.mark.parametrize("filename", ["session.lock", "session.json"])
def test_oauth_refuses_symlinks(session, filename):
    other = session.rename(session.parent / "other")
    (session.parent / filename).symlink_to(other)
    with pytest.raises((ValueError, OSError)), oauth.locked(session.parent):
        pytest.fail("Linked OAuth file accepted")
