"""OpenAI-compatible adapter: self-hosted models (vLLM, Ollama, LM Studio) or any
endpoint that speaks the Chat Completions API with JSON-Schema response formats.
This is the fallback path for partners who cannot use a Claude platform.

Standard library HTTP only; the transport is injectable for tests."""
from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request

from ..port import AgentTurn, BasePort, ModelDescriptor, RawCompletion, ToolCall, ToolSpec

# Named shortcuts for endpoints that speak the Chat Completions protocol: the base URL and the environment variable
# that holds the key. `--base-url` and `--api-key-env` override either. Any other endpoint, hosted or local, works
# through `--provider openai-compat`.
PROVIDER_PRESETS: dict[str, dict] = {
    # hosted
    "openai": {"base_url": "https://api.openai.com/v1", "api_key_env": "OPENAI_API_KEY"},
    "gemini": {"base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
               "api_key_env": "GEMINI_API_KEY"},
    "openrouter": {"base_url": "https://openrouter.ai/api/v1", "api_key_env": "OPENROUTER_API_KEY"},
    "groq": {"base_url": "https://api.groq.com/openai/v1", "api_key_env": "GROQ_API_KEY"},
    "mistral": {"base_url": "https://api.mistral.ai/v1", "api_key_env": "MISTRAL_API_KEY"},
    "deepseek": {"base_url": "https://api.deepseek.com/v1", "api_key_env": "DEEPSEEK_API_KEY"},
    "xai": {"base_url": "https://api.x.ai/v1", "api_key_env": "XAI_API_KEY"},
    "together": {"base_url": "https://api.together.xyz/v1", "api_key_env": "TOGETHER_API_KEY"},
    # local (default ports; prompts stay on this machine)
    "ollama": {"base_url": "http://localhost:11434/v1", "api_key_env": "OLLAMA_API_KEY"},
    "lmstudio": {"base_url": "http://localhost:1234/v1", "api_key_env": "LMSTUDIO_API_KEY"},
    "vllm": {"base_url": "http://localhost:8000/v1", "api_key_env": "VLLM_API_KEY"},
    "llamacpp": {"base_url": "http://localhost:8080/v1", "api_key_env": "LLAMACPP_API_KEY"},
}


def _urllib_transport(url: str, headers: dict, body: dict, timeout: float) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:  # URL comes from operator config
        return json.loads(r.read())


def _endpoint_ok(base_url: str) -> bool:
    """https to a named host, or plain http to loopback itself. Parsed, not prefix-matched: the key goes to the
    parsed hostname, so `http://localhost.evil.com` and `http://localhost@evil.com` (hostname evil.com) are refused.
    Userinfo is allowed (an existing test pins `https://user:pass@host`; safe_host drops it from records). A
    backslash anywhere in the authority is refused: urlsplit reads `http://evil.com\\@localhost` as hostname
    localhost, while other URL parsers treat `\\` as a path separator and connect to evil.com."""
    try:
        u = urllib.parse.urlsplit(base_url)
        u.port  # raises ValueError on a malformed port
    except ValueError:
        return False
    if not u.hostname or "\\" in u.netloc:
        return False
    scheme = u.scheme.lower()
    return scheme == "https" or (scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1"))


class OpenAICompatPort(BasePort):
    supports_tools = True

    def __init__(self, base_url: str, model: str, api_key_env: str = "AEGIS_OPENAI_COMPAT_API_KEY",
                 transport=None, timeout: float = 600.0, max_tokens: int = 16000):
        if not _endpoint_ok(base_url):
            raise ValueError("base_url must be https, or http on localhost")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = os.environ.get(api_key_env, "")
        self.transport = transport or _urllib_transport
        self.timeout = timeout
        self.max_tokens = max_tokens

    def endpoint_host(self):
        return self.base_url

    def describe(self) -> ModelDescriptor:
        return ModelDescriptor(provider="openai-compatible", model_requested=self.model,
                               adapter_version=f"openai-compat-{self.ADAPTER_VERSION}")

    def _complete(self, op, system, user, schema_id, schema, effort) -> RawCompletion:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        body = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "response_format": {"type": "json_schema",
                                "json_schema": {"name": schema_id.replace(".", "_"), "strict": True, "schema": schema}},
        }
        r = self.transport(f"{self.base_url}/chat/completions", headers, body, self.timeout)
        choice = (r.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        usage = {k: v for k, v in (r.get("usage") or {}).items() if k in ("prompt_tokens", "completion_tokens")}
        answered = r.get("model") or self.model
        if msg.get("refusal"):
            return RawCompletion(text="", model_answered=answered, stop="refusal", usage=usage, detail="declined")
        finish = choice.get("finish_reason")
        if finish == "length":
            return RawCompletion(text="", model_answered=answered, stop="max_tokens", usage=usage)
        if finish not in ("stop", None):
            return RawCompletion(text=msg.get("content") or "", model_answered=answered, stop="other", usage=usage,
                                 detail=f"unexpected finish_reason {finish}")
        return RawCompletion(text=msg.get("content") or "", model_answered=answered, stop="complete", usage=usage)

    def converse(self, system: str, messages: list[dict], tools: list[ToolSpec] | None, effort: str) -> AgentTurn:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        body = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "system", "content": system}] + _to_openai_messages(messages),
        }
        if tools is not None:
            body["tools"] = [{"type": "function", "function": {
                "name": t.name, "description": t.description, "parameters": t.parameters}} for t in tools]
        r = self.transport(f"{self.base_url}/chat/completions", headers, body, self.timeout)
        choice = (r.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        u = r.get("usage") or {}
        usage = {out: u[src] for src, out in (("prompt_tokens", "input_tokens"),
                                              ("completion_tokens", "output_tokens"))
                 if isinstance(u.get(src), int) and not isinstance(u.get(src), bool)}
        answered = r.get("model") or self.model
        text = msg.get("content") or ""
        if msg.get("refusal"):
            return AgentTurn(text=text, tool_calls=(), stop="refusal", usage=usage, model_answered=answered,
                             detail="declined")
        finish = choice.get("finish_reason")
        if finish == "length":
            return AgentTurn(text=text, tool_calls=(), stop="max_tokens", usage=usage, model_answered=answered)
        calls = tuple(_parse_call(c) for c in (msg.get("tool_calls") or []))
        if calls or finish == "tool_calls":
            return AgentTurn(text=text, tool_calls=calls, stop="tool_use", usage=usage, model_answered=answered)
        if finish == "stop":
            return AgentTurn(text=text, tool_calls=(), stop="complete", usage=usage, model_answered=answered)
        return AgentTurn(text=text, tool_calls=(), stop="other", usage=usage, model_answered=answered,
                         detail=f"unexpected finish_reason {finish}")


def _parse_call(c: dict) -> ToolCall:
    fn = c.get("function") or {}
    raw = fn.get("arguments")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return ToolCall(id=str(c.get("id") or ""), name=str(fn.get("name") or ""), arguments={})
    try:
        args = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        args = None
    if not isinstance(args, dict):
        args = {"__invalid_json__": (raw if isinstance(raw, str) else json.dumps(raw, default=str))[:200]}
    return ToolCall(id=str(c.get("id") or ""), name=str(fn.get("name") or ""), arguments=args)


def _to_openai_messages(messages: list[dict]) -> list[dict]:
    out: list[dict] = []
    for m in messages:
        role = m["role"]
        if role == "tool":
            out.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": m["content"]})
        elif role == "assistant":
            a = {"role": "assistant", "content": m.get("content") or ""}
            calls = m.get("tool_calls") or []
            if calls:
                a["tool_calls"] = [{"id": c["id"], "type": "function",
                                    "function": {"name": c["name"], "arguments": json.dumps(c["arguments"])}}
                                   for c in calls]
            out.append(a)
        else:
            out.append({"role": "user", "content": m["content"]})
    return out
