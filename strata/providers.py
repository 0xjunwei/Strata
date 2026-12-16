"""Stateless model adapters. Only callers decide which records to disclose."""
import http.client
import json
import re
import ssl
from contextlib import closing


LOCAL_URL = "http://127.0.0.1:11434/v1"
_LOCAL = re.compile(r"http://(?:127\.0\.0\.1|localhost):([0-9]{1,5})/v1/?")
_CLOUD = {"openai": "api.openai.com", "anthropic": "api.anthropic.com"}
_TIMEOUT = 90
_MAX_RESPONSE = 2 * 1024 * 1024
_MAX_TOKENS = 4096


def _model_id(value):
    return (isinstance(value, str) and 0 < len(value) <= 256
            and value.isprintable() and value.strip() == value)


def _settings(config, *, require_model):
    if not isinstance(config, dict) or config.get("provider") not in ("openai", "anthropic", "local"):
        raise ValueError("Choose a supported model provider.")
    provider = config["provider"]
    if require_model and not _model_id(config.get("model")):
        raise ValueError("Choose a model or enter its exact ID.")
    key = config.get("key", "")
    if not isinstance(key, str) or not re.fullmatch(r"[!-~]{0,4096}", key):
        raise ValueError("Check the API key for spaces or invalid characters.")
    if provider == "local":
        url = config.get("base_url", LOCAL_URL)
        match = _LOCAL.fullmatch(url) if isinstance(url, str) else None
        if not match or not 1 <= int(match[1]) <= 65535:
            raise ValueError("Use http://127.0.0.1:port/v1 or http://localhost:port/v1.")
        return provider, key, int(match[1])
    if not key:
        raise ValueError("This provider requires an API key.")
    if config.get("base_url"):
        raise ValueError("Only local models accept a custom endpoint.")
    return provider, key, None


def validate(config):
    """Validate a completion configuration without opening a connection."""
    _settings(config, require_model=True)


def _status_error(status):
    if status in (401, 403):
        return "Access denied. Check the API key and model permissions."
    if status == 429:
        return "Provider rate or usage limit reached. Check quota or retry later."
    if status in (400, 404, 413, 422):
        return "The provider rejected the request. Check the model ID, endpoint and context size."
    if 300 <= status < 400:
        return "The provider requested a redirect. STRATA does not follow redirects."
    return "The provider could not process this request. Check service availability."


def _request(settings, path, payload=None):
    provider, key, port = settings
    headers = {"Accept": "application/json"}
    if provider == "anthropic":
        headers.update({"x-api-key": key, "anthropic-version": "2026-10-21"})
    elif key:
        headers["Authorization"] = "Bearer " + key
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("ascii")

    # Direct connections keep URL rewrites, proxy settings and ambient credentials
    # out of the evidence path. Resolve localhost to the literal IPv4 loopback.
    try:
        if provider == "local":
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=_TIMEOUT)
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_default_certs()
            connection = http.client.HTTPSConnection(_CLOUD[provider], timeout=_TIMEOUT, context=context)
        with closing(connection):
            connection.set_debuglevel(0)
            connection.request("GET" if body is None else "POST", "/v1/" + path, body, headers)
            with connection.getresponse() as response:
                if response.status != 200:
                    raise ValueError(_status_error(response.status))
                raw = response.read(_MAX_RESPONSE + 1)
    except ssl.SSLError:
        raise ValueError("Secure connection failed. Check the system clock and trusted CA certificates.") from None
    except TimeoutError:
        raise ValueError("The model server timed out. Check model availability and try a smaller request.") from None
    except (OSError, http.client.HTTPException):
        raise ValueError("Could not reach the model server. Check the connection and endpoint.") from None
    if len(raw) > _MAX_RESPONSE:
        raise ValueError("The model server response exceeded the size limit.")
    try:
        result = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ValueError("The model server returned invalid JSON. Check the endpoint.") from None
    if not isinstance(result, dict) or result.get("error"):
        raise ValueError("The provider did not return a successful result.")
    return result


def models(config):
    """Request model IDs only. The selected model can also be entered manually."""
    data = _request(_settings(config, require_model=False), "models").get("data")
    if not isinstance(data, list):
        raise ValueError("This server did not return a model list. Enter a model ID manually.")
    return sorted({item["id"] for item in data if isinstance(item, dict) and _model_id(item.get("id"))})


def _blocks(items, kind):
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict) and item.get("type") == kind:
                yield item


def complete(config, system, user):
    """Return only finished assistant text. Never evaluate commands or tool calls."""
    settings = _settings(config, require_model=True)
    provider, _, _ = settings
    model = config["model"]
    if not isinstance(system, str) or not isinstance(user, str):
        raise ValueError("Use plain text for the model request.")
    if provider == "openai":
        result = _request(settings, "responses", {
            "model": model, "instructions": system, "input": user,
            "max_output_tokens": _MAX_TOKENS, "store": False,
        })
        finished = result.get("status") == "completed"
        parts = [block.get("text") for message in _blocks(result.get("output"), "message")
                 if message.get("role") == "assistant"
                 for block in _blocks(message.get("content"), "output_text")]
    elif provider == "anthropic":
        result = _request(settings, "messages", {
            "model": model, "system": system, "max_tokens": _MAX_TOKENS,
            "messages": [{"role": "user", "content": user}],
        })
        finished = result.get("stop_reason") == "end_turn"
        parts = [block.get("text") for block in _blocks(result.get("content"), "text")]
    else:
        result = _request(settings, "chat/completions", {
            "model": model, "stream": False, "max_tokens": _MAX_TOKENS,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        })
        choices = result.get("choices")
        choice = choices[0] if isinstance(choices, list) and choices else None
        if not isinstance(choice, dict) or not isinstance(choice.get("message"), dict):
            raise ValueError("Expected an OpenAI-compatible chat response from the local model.")
        finished = choice.get("finish_reason") == "stop"
        parts = [choice["message"].get("content")]
    if not finished:
        raise ValueError("The model did not finish its answer. Try fewer records or a different model.")
    text = "\n".join(part for part in parts if isinstance(part, str)).strip()
    if not text:
        raise ValueError("No answer text was returned. Choose a model that supports text generation.")
    return text
