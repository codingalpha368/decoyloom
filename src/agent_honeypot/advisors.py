"""Fixed-origin structured decisions. Provider output never becomes a tool argument."""

import asyncio
import json

import httpx

from . import chatgpt

OPTIONS = {
    "pivot": ["session_history", "linked_sessions", "similar_workflows"],
    "objective": ["credential_access", "export_attempt", "discovery", "unclear"],
    "exercise": ["identity_review", "cloud_ownership", "release_review", "none"],
}


def schema(options):
    return {
        "type": "object",
        "additionalProperties": False,
        "required": list(options),
        "properties": {k: {"type": "string", "enum": v} for k, v in options.items()},
    }


PROVIDER_ERRORS = (
    httpx.HTTPError,
    OSError,
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    RecursionError,
)


class PlanStreamError(ValueError):
    """ChatGPT Responses stream failed. Pause only for documented plan errors."""

    def __init__(self, message, pause_status=None, reason=None):
        super().__init__(message)
        self.pause_status = pause_status
        self.reason = reason


INSTRUCTIONS = (
    "Review one synthetic workspace alert. Choose one read-only evidence pivot, a tentative "
    "objective and a defensive lab exercise for an analyst. Prefer linked_sessions when a "
    "relay exists. A shared address, role or credential match does not establish identity, "
    "intent or successful transfer. Only select export_attempt when export_requested is true. "
    "Use unclear and none when evidence is insufficient."
)


def check_options(value, options):
    if (
        not isinstance(value, dict)
        or set(value) != set(options)
        or any(value[k] not in choices for k, choices in options.items())
    ):
        raise ValueError("Invalid decision")
    return value


def validated(value, facts):
    check_options(value, OPTIONS)
    if value["objective"] == "export_attempt" and not facts["export_requested"]:
        raise ValueError("Unsupported export hypothesis")
    return value


async def decide(settings, facts, transport=None):
    result = await request_choice(settings, facts, INSTRUCTIONS, OPTIONS, transport)
    return validated(result, facts)


async def request_choice(settings, facts, instructions, options, transport=None):
    """Use only the configured API. No redirects, retries, tools or visitor-selected hosts."""
    content = json.dumps(facts, separators=(",", ":"))
    if settings.agent_provider in ("openai", "chatgpt"):
        url = "https://api.openai.com/v1/responses"
        headers = {"Authorization": "Bearer " + settings.agent_key}
        body = {
            "model": settings.agent_model,
            "store": False,
            "instructions": instructions,
            "input": content,
            "max_output_tokens": 512,
            "text": {
                "format": {
                    "type": "json_schema",
                    "name": "review",
                    "schema": schema(options),
                    "strict": True,
                }
            },
        }
        if settings.agent_provider == "chatgpt":
            token = await asyncio.to_thread(chatgpt.access, transport, settings.agent_model)
            headers = {"Authorization": "Bearer " + token, "Accept": "text/event-stream"}
            del body["max_output_tokens"]
            body.update(stream=True, input=[{"role": "user", "content": content}])
    elif settings.agent_provider == "claude":
        url = "https://api.anthropic.com/v1/messages"
        headers = {"x-api-key": settings.agent_key, "anthropic-version": "2023-06-01"}
        body = {
            "model": settings.agent_model,
            "system": instructions,
            "max_tokens": 512,
            "messages": [{"role": "user", "content": content}],
            "output_config": {"format": {"type": "json_schema", "schema": schema(options)}},
        }
    else:
        raise ValueError("Unknown provider")
    async with (
        asyncio.timeout(15),
        httpx.AsyncClient(
            transport=transport, trust_env=False, follow_redirects=False, timeout=10
        ) as client,
        client.stream("POST", url, headers=headers, json=body) as response,
    ):
        if settings.agent_provider == "chatgpt" and response.status_code >= 400:
            raw_error = await response.aread()
            if len(raw_error) > 65536:
                raw_error = raw_error[:65536]
            pause_status, pause_reason = chatgpt.inference_pause(response.status_code, raw_error)
            if pause_status:
                await asyncio.to_thread(chatgpt.pause, token, pause_status, pause_reason)
            response.raise_for_status()
        raw = bytearray()
        async for part in response.aiter_bytes():
            if len(raw) + len(part) > 65536:
                raise ValueError("Oversized decision")
            raw.extend(part)
    if settings.agent_provider == "chatgpt":
        try:
            result = completed_stream(raw)
        except PlanStreamError as exc:
            if exc.pause_status:
                await asyncio.to_thread(chatgpt.pause, token, exc.pause_status, exc.reason)
            raise
    else:
        result = json.loads(raw)
    if settings.agent_provider in ("openai", "chatgpt"):
        if result.get("status") != "completed":
            raise ValueError("Incomplete decision")
        parts = [
            p for item in result["output"] if item.get("type") == "message" for p in item["content"]
        ]
        expected = "output_text"
    else:
        if result.get("stop_reason") != "end_turn":
            raise ValueError("Incomplete decision")
        parts = result["content"]
        expected = "text"
    if len(parts) != 1 or parts[0].get("type") != expected:
        raise ValueError("No decision")
    return check_options(json.loads(parts[0]["text"]), options)


def completed_stream(raw):
    """Use only the terminal Responses object, never partial text deltas."""
    result = None
    for block in raw.decode("utf-8").replace("\r\n", "\n").split("\n\n"):
        payload = "\n".join(
            line[5:].lstrip(" ") for line in block.split("\n") if line.startswith("data:")
        )
        if not payload or payload == "[DONE]":
            continue
        event = json.loads(payload)
        if result is not None or event.get("type") in (
            "error",
            "response.failed",
            "response.incomplete",
        ):
            pause_status, reason = chatgpt.stream_pause(event)
            raise PlanStreamError("Invalid response stream", pause_status, reason)
        if event.get("type") == "response.completed":
            result = event["response"]
    if result is None:
        raise ValueError("Missing completion")
    return result
