"""Owner-authorized ChatGPT plan usage. No global OpenAI or Codex credentials."""

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import time
import uuid
import webbrowser
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt

AUTH = "https://auth.openai.com"
TOKEN = AUTH + "/api/accounts/oauth/token"
RESOURCE = "https://api.openai.com/v1"
USAGE = "https://chatgpt.com/settings/usage"
SCOPE = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
DYNAMIC = "dynamic_agent_client"
REQUIRED = {"chatgpt.tokens.use.direct", "resource.invoke", "offline_access"}
ROOT = Path("/run/chatgpt")
TERMINAL = {
    "invalid_grant",
    "invalid_refresh_token",
    "token_expired",
    "refresh_token_expired",
    "refresh_token_invalidated",
    "refresh_token_reused",
}
PAUSE_HTTP = {400, 401, 403, 429}
PLAN_PAUSE = {
    "subscription_sharing_usage_limit_exceeded": 429,
    "subscription_sharing_user_not_eligible": 403,
    "subscription_sharing_route_not_supported": 403,
    "subscription_sharing_invalid_user": 401,
    "subscription_sharing_unsupported_capability": 400,
    "chatpass_v2_scope_not_authorized": 403,
    "chatpass_v2_invalid_authorization_context": 403,
}
PLAN_RETRY = {
    "subscription_sharing_usage_unavailable",
    "subscription_sharing_user_unavailable",
}
SAFE_MESSAGES = {
    "Private terminal required": "Use a private interactive terminal for ChatGPT sign-in.",
    "Private OAuth directory required": (
        "ChatGPT credential directory must be a private directory owned by this user."
    ),
    "Private OAuth file required": (
        "ChatGPT credential file must be a private file owned by this user."
    ),
    "Invalid OAuth state": "ChatGPT sign-in returned an invalid OAuth state. Start sign-in again.",
    "Authorization declined": "ChatGPT authorization was declined. Approve plan access or cancel.",
    "Invalid client registration": (
        "ChatGPT sign-in returned an invalid client registration. Start sign-in again."
    ),
    "No valid authorization": "ChatGPT sign-in did not complete. Start sign-in again.",
    "Sign-in timed out": "ChatGPT sign-in timed out after five minutes. Start sign-in again.",
    "Invalid signing key": "ChatGPT identity token used an unexpected signing key.",
    "Identity mismatch": "ChatGPT identity did not match this installation. Use the original account.",
    "Incomplete grant": "ChatGPT token response was incomplete. Start sign-in again.",
    "Plan permission missing": (
        "ChatGPT plan permission was not granted. Enable plan usage or choose another provider."
    ),
    "No available models": "The signed-in ChatGPT account has no usable models for reviews.",
    "Invalid selection": "Choose a listed ChatGPT model number.",
    "ChatGPT sign-in required": "ChatGPT sign-in is required before plan reviews can run.",
}
SAFE_PARAM = re.compile(r"[a-zA-Z0-9_.]{1,64}")
SAFE_ERROR = re.compile(r"[a-z_]{1,64}")
SECRETISH = re.compile(
    r"(?i)(bearer\s+\S+|(?:access_token|refresh_token|id_token|code_verifier|"
    r"authorization_code|code)(?:=|\s+)\S+|[?&]code=[^&\s]+|eyJ[a-zA-Z0-9_-]{10,})"
)


def private_file(path, create=False):
    """Check the opened descriptor so a link swap cannot bypass validation."""
    flags = os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_CREAT | os.O_RDWR if create else os.O_RDONLY)
    fd = os.open(path, flags, 0o600)
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        os.close(fd)
        raise ValueError("Private OAuth file required")
    return os.fdopen(fd, "r+" if create else "r")


@contextmanager
def locked(root):
    import fcntl

    info = root.lstat()
    if not root.is_dir() or root.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Private OAuth directory required")
    with private_file(root / "session.lock", create=True) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = root / "session.json"
        try:
            with private_file(path) as stream:
                state = json.load(stream)
        except FileNotFoundError:
            state = {}
        yield path, state


def save(path, state):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        try:
            json.dump(state, out)
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, path)
        finally:
            Path(out.name).unlink(missing_ok=True)


def authorization(state, redirect):
    verifier = secrets.token_urlsafe(48)
    params = {
        "client_id": state.get("client_id", DYNAMIC),
        "ext_agent_host_id": state["host"],
        "response_type": "code",
        "redirect_uri": redirect,
        "scope": SCOPE,
        "resource": RESOURCE,
        "state": secrets.token_urlsafe(32),
        "nonce": secrets.token_urlsafe(32),
        "code_challenge_method": "S256",
        "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("="),
    }
    if "client_id" not in state:
        params["agent_name_hint"] = "Decoyloom"
    return params, verifier


def callback(query, params):
    fields = parse_qs(query, keep_blank_values=True, max_num_fields=16)
    if any(len(v) != 1 for v in fields.values()) or fields.get("state") != [params["state"]]:
        raise ValueError("Invalid OAuth state")
    if "error" in fields or not fields.get("code", [""])[0]:
        error = fields.get("error", [""])[0]
        if error in {
            "temporarily_unavailable",
            "invalid_request",
            "invalid_scope",
            "server_error",
            "unauthorized_client",
        }:
            raise ValueError("Authorization failed: " + error)
        raise ValueError("Authorization declined")
    previous = params["client_id"]
    issued = fields.get("client_id", [previous])[0]
    if (
        issued == DYNAMIC
        or not re.fullmatch(r"[a-zA-Z0-9._-]{1,256}", issued)
        or previous not in (DYNAMIC, issued)
    ):
        raise ValueError("Invalid client registration")
    return issued, fields["code"][0]


def browser(state):
    result = []
    start = "/start/" + secrets.token_urlsafe(24)

    class Handler(BaseHTTPRequestHandler):
        timeout = 3

        def log_message(self, *args):
            pass

        def do_GET(self):
            url = urlsplit(self.path)
            if self.headers.get("Host") != authority or url.netloc:
                return self.send_error(400)
            if self.path == start:
                self.send_response(302)
                self.send_header("Location", AUTH + "/api/accounts/authorize?" + urlencode(params))
            elif url.path == "/auth/callback":
                try:
                    result.append(callback(url.query, params))
                except ValueError as exc:
                    result.append(exc)
                self.send_response(200 if result and not isinstance(result[0], Exception) else 400)
            else:
                return self.send_error(404)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Return to the Decoyloom terminal to check sign-in.")

    class Listener(HTTPServer):
        def handle_error(self, request, client_address):
            # Never include the callback request or URL in a traceback.
            pass

    with Listener(("127.0.0.1", 0), Handler) as server:
        authority = f"127.0.0.1:{server.server_port}"
        local = "http://" + authority
        params, verifier = authorization(state, local + "/auth/callback")
        server.timeout = 1
        server.socket.settimeout(1)
        print("Continue with ChatGPT in your browser. This sign-in expires in five minutes.")
        if not webbrowser.open(local + start):
            print("Open on this host:", local + start)
        deadline = time.monotonic() + 300
        while not result and time.monotonic() < deadline:
            server.handle_request()
    if not result:
        raise ValueError("Sign-in timed out")
    if isinstance(result[0], Exception):
        raise result[0]
    issued, code = result[0]
    return (
        issued,
        params["nonce"],
        {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": params["redirect_uri"],
        },
    )


def validate_identity(client, token, issued, nonce, previous):
    header = jwt.get_unverified_header(token)
    jwks = client.get(AUTH + "/.well-known/jwks.json").raise_for_status().json()
    key = jwt.PyJWKSet.from_dict(jwks)[header["kid"]]
    if key.key_type != "RSA" or key.public_key_use not in (None, "sig"):
        raise ValueError("Invalid signing key")
    claims = jwt.decode(
        token,
        key.key,
        algorithms=["RS256"],
        audience=issued,
        issuer=AUTH,
        options={"require": ["exp", "iat", "sub", "nonce"]},
    )
    if (
        claims["nonce"] != nonce
        or not claims["sub"]
        or claims.get("azp", issued) != issued
        or (previous and previous != claims["sub"])
    ):
        raise ValueError("Identity mismatch")
    return claims["sub"]


def lifetime(value):
    """Accept a positive JSON integer or a canonical positive integer string."""
    if type(value) is int:
        seconds = value
    elif type(value) is str and re.fullmatch(r"[1-9][0-9]{0,9}", value):
        seconds = int(value)
    else:
        raise ValueError("Incomplete grant")
    if seconds <= 0:
        raise ValueError("Incomplete grant")
    return seconds


def credentials(state, data):
    expires_in = lifetime(data.get("expires_in"))
    token_type = data.get("token_type")
    if (
        not isinstance(token_type, str)
        or token_type.lower() != "bearer"
        or not data.get("access_token")
        or not data.get("refresh_token")
    ):
        raise ValueError("Incomplete grant")
    scope = data.get("scope", state.get("scope", ""))
    if not REQUIRED <= set(scope.split()):
        raise ValueError("Plan permission missing")
    updated = {
        **state,
        "access_token": data["access_token"],
        "refresh_token": data["refresh_token"],
        "scope": scope,
        "expires": time.time() + expires_in,
        "paused": False,
    }
    updated.pop("id_token", None)
    updated.pop("pause_reason", None)
    return updated


def error_fields(payload):
    if not isinstance(payload, dict):
        return None, None
    error = payload.get("error", payload.get("response", payload))
    if isinstance(error, dict) and isinstance(error.get("error"), dict):
        error = error["error"]
    if isinstance(error, str) and SAFE_ERROR.fullmatch(error):
        return error, None
    if not isinstance(error, dict):
        code = payload.get("code")
        return (code if isinstance(code, str) and SAFE_ERROR.fullmatch(code) else None), None
    code = error.get("code")
    param = error.get("param")
    return (
        code if isinstance(code, str) and SAFE_ERROR.fullmatch(code) else None,
        param if isinstance(param, str) and SAFE_PARAM.fullmatch(param) else None,
    )


def pause_message(status, code=None, param=None):
    if code == "subscription_sharing_usage_limit_exceeded" or status == 429:
        return "Paused. Review ChatGPT plan usage limits before signing in again."
    if code == "subscription_sharing_unsupported_capability" or (
        status == 400 and param in {"text", "format", "text.format", "response_format"}
    ):
        return (
            "Paused. ChatGPT plan usage rejected this structured request. "
            "Check the selected model and structured-output support."
        )
    return {
        400: "Paused. Check model and request compatibility.",
        401: "Paused. Check account authorization.",
        403: "Paused. Check workspace eligibility and plan permissions.",
        429: "Paused. Review ChatGPT plan usage limits before signing in again.",
    }.get(status, "Paused. Check ChatGPT sign-in status before retrying.")


def inference_pause(http_status, raw=b""):
    """Return a pause status and operator reason, or (None, None) to keep retrying."""
    payload = None
    if raw:
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
            payload = None
    code, param = error_fields(payload) if payload is not None else (None, None)
    if code in PLAN_RETRY or http_status == 503:
        return None, None
    status = PLAN_PAUSE.get(code)
    if status is None and http_status in PAUSE_HTTP:
        status = http_status
    if status is None:
        return None, None
    return status, pause_message(status, code, param)


def stream_pause(event):
    if not isinstance(event, dict):
        return None, None
    code, param = error_fields(event)
    if code is None and isinstance(event.get("response"), dict):
        code, param = error_fields(event["response"])
    if code in PLAN_RETRY:
        return None, None
    status = PLAN_PAUSE.get(code)
    if status is None:
        return None, None
    return status, pause_message(status, code, param)


def redact(text):
    cleaned = SECRETISH.sub("[redacted]", str(text))
    return cleaned[:240]


def operator_message(exc):
    if isinstance(exc, (KeyboardInterrupt, EOFError)):
        return "Cancelled."
    if isinstance(exc, BlockingIOError):
        return "ChatGPT credential store is busy. Retry after the other sign-in or worker finishes."
    if isinstance(exc, PermissionError):
        return "ChatGPT credential files are not private or not owned by this user."
    if isinstance(exc, FileNotFoundError):
        return "ChatGPT credential directory or file is missing."
    if isinstance(exc, jwt.PyJWTError):
        return "ChatGPT identity token could not be validated. Start sign-in again."
    if isinstance(exc, httpx.TimeoutException):
        return "ChatGPT request timed out. Check connectivity and try again."
    if isinstance(exc, httpx.ConnectError):
        return "Could not reach ChatGPT sign-in or plan endpoints. Check connectivity."
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code if exc.response is not None else 0
        if status in (400, 401, 403):
            return "ChatGPT rejected the sign-in or token request. Start sign-in again."
        if status == 429:
            return "ChatGPT rate-limited the sign-in or token request. Retry later."
        return "ChatGPT sign-in or token endpoint returned an error. Try again later."
    if isinstance(exc, httpx.HTTPError):
        return "ChatGPT network request failed. Check connectivity and try again."
    if isinstance(exc, ValueError):
        message = str(exc)
        if message in SAFE_MESSAGES:
            return SAFE_MESSAGES[message]
        if message.startswith("Authorization failed: "):
            return "ChatGPT authorization failed. Start sign-in again."
        return "ChatGPT sign-in could not use the returned authorization result."
    if isinstance(exc, OSError):
        return "ChatGPT credential files could not be read or written. Check permissions."
    return (
        "ChatGPT operation did not complete. Check permissions, connectivity and plan eligibility."
    )


def clear(state):
    return {k: state[k] for k in ("host", "client_id", "subject", "model") if k in state}


def access(transport, model):
    """Serialize rotating refresh tokens between workers and the host CLI."""
    with locked(ROOT) as (path, state):
        if (
            state.get("paused")
            or not state.get("refresh_token")
            or state.get("model") != model
            or not REQUIRED <= set(state.get("scope", "").split())
        ):
            raise ValueError("ChatGPT sign-in required")
        if state["expires"] <= time.time() + 60:
            with httpx.Client(transport=transport, trust_env=False, timeout=8) as client:
                response = client.post(
                    TOKEN,
                    data={
                        "grant_type": "refresh_token",
                        "resource": RESOURCE,
                        "client_id": state["client_id"],
                        "refresh_token": state["refresh_token"],
                    },
                )
            data = response.json()
            if response.is_error:
                error = data.get("error", data.get("code"))
                if isinstance(error, dict):
                    error = error.get("code")
                if error in TERMINAL:
                    save(path, clear(state))
                response.raise_for_status()
            response.raise_for_status()
            try:
                state = credentials(state, data)
            except (ValueError, TypeError, KeyError, AttributeError):
                save(path, clear(state))
                raise
            save(path, state)
        return state["access_token"]


def pause(token, status, reason=None):
    with locked(ROOT) as (path, state):
        if state.get("access_token") == token:
            save(
                path,
                {
                    **state,
                    "paused": status,
                    "pause_reason": reason or pause_message(status),
                },
            )


def login(client, path, state):
    if not state:
        state = {"host": uuid.uuid4().urn}
        save(path, state)
    issued, nonce, grant = browser(state)
    data = (
        client.post(TOKEN, data={**grant, "client_id": issued, "resource": RESOURCE})
        .raise_for_status()
        .json()
    )
    subject = validate_identity(client, data["id_token"], issued, nonce, state.get("subject"))
    if not state.get("client_id"):
        save(path, {**state, "client_id": issued, "subject": subject})
    updated = credentials(
        {**clear(state), "client_id": issued, "subject": subject},
        data,
    )
    catalog = (
        client.get(
            RESOURCE + "/models", headers={"Authorization": "Bearer " + updated["access_token"]}
        )
        .raise_for_status()
        .json()
    )
    models = [
        item
        for item in catalog["models"]
        if item.get("visibility") == "list" and re.fullmatch(r"[a-zA-Z0-9._-]{1,100}", item["slug"])
    ]
    if not models:
        raise ValueError("No available models")
    print("Using ChatGPT plan. Manage usage:", USAGE)
    for i, item in enumerate(models, 1):
        print(i, ascii(item.get("display_name", item["slug"])), item["slug"])
    try:
        selected = int(input("Model number for automated reviews > "))
    except ValueError:
        raise ValueError("Invalid selection") from None
    if not 1 <= selected <= len(models):
        raise ValueError("Invalid selection")
    updated["model"] = models[selected - 1]["slug"]
    save(path, updated)
    print("Authorized model:", updated["model"])


def logout(client, path, state):
    confirmed = False
    try:
        for attempt in range(2):
            try:
                response = client.post(
                    AUTH + "/api/accounts/oauth/revoke",
                    data={
                        "token": state["refresh_token"],
                        "token_type_hint": "refresh_token",
                        "client_id": state["client_id"],
                    },
                )
                confirmed = response.status_code == 200
                if response.status_code < 500:
                    break
            except httpx.HTTPError:
                pass
            if not attempt:
                time.sleep(1)
    finally:
        save(path, clear(state))
    print(
        "Signed out."
        if confirmed
        else "Signed out locally. Confirm revocation in ChatGPT settings."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["login", "logout", "status"])
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "login":
        if not sys.stdin.isatty():
            raise ValueError("Private terminal required")
        args.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (
        locked(args.directory) as (path, state),
        httpx.Client(trust_env=False, timeout=10) as client,
    ):
        if args.command == "login":
            print(
                "Eligible automatic investigations and advisor plans use your ChatGPT plan or credits."
            )
            if input("Continue with ChatGPT? [y/N] ").strip().lower() != "y":
                sys.exit("Cancelled.")
            login(client, path, state)
        elif not state.get("refresh_token"):
            print("Signed out.")
        elif args.command == "logout":
            logout(client, path, state)
        else:
            paused = state.get("paused")
            reason = pause_message(paused) if type(paused) is int and paused in PAUSE_HTTP else None
            print(
                reason or "ChatGPT credential saved.",
                "Manage usage:",
                USAGE,
            )


def run():
    try:
        main()
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        EOFError,
        KeyboardInterrupt,
        httpx.HTTPError,
        jwt.PyJWTError,
    ) as exc:
        sys.exit(redact(operator_message(exc)))


if __name__ == "__main__":
    run()
