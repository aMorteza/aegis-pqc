"""A loopback OpenAI-compatible chat endpoint backed by the local Claude Code CLI (`claude -p`).

Lets `aegis remediate --agent-loop --provider openai-compat --tool-mode json` use the Claude plan this machine is
signed in to, with no API key. Claude Code's own tools, MCP servers and settings are switched off, so the model only
returns text: Aegis stays the agent, and its tools and gates are unchanged.

Usage: python3 -I claude_cli_shim.py --port 8765 --model claude-opus-5-5 --log calls.jsonl [--transcript FILE]
       [--refuse-text-env VAR]
--log keeps hashes, timing and token counts per call; --transcript also keeps each full prompt and reply.

What the shim changes, so a reviewer knows exactly what the model saw and returned:
- The conversation is rendered into one prompt (role headers), since `claude -p` takes one message per call.
- A response_format JSON schema (single-shot calls) is appended to the system prompt as text.
- A reply that is a single fenced code block has the fence removed (logged as fence_stripped).
- Native tool calling is refused (400): use --tool-mode json.
- If --refuse-text-env names a variable, any reply containing its value is refused (502), never returned.
"""
import argparse, hashlib, json, os, re, subprocess, tempfile, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FENCE = re.compile(r"\A```[a-zA-Z0-9_-]*\n(.*)\n```\s*\Z", re.S)
NOTE = ("\n\n[Transport note: you are called through a text-only bridge. Reply with exactly the content requested. "
        "When a JSON object is requested, reply with the raw JSON object only, with no markdown fence or prose.]")


def render(messages):
    system, parts = [], []
    for m in messages:
        role, content = m.get("role"), m.get("content") or ""
        if isinstance(content, list):  # OpenAI content parts
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
        if role == "system":
            system.append(content)
        elif role == "tool":
            parts.append(f"### TOOL RESULT ({m.get('tool_call_id', '')})\n{content}")
        else:
            parts.append(f"### {role.upper()}\n{content}")
    parts.append("### ASSISTANT (your reply)")
    return "\n\n".join(system), "\n\n".join(parts)


class Handler(BaseHTTPRequestHandler):
    cfg = None

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        cfg = self.cfg
        if self.path.rstrip("/") not in ("/v1/chat/completions", "/chat/completions"):
            return self._send(404, {"error": {"message": "not found"}})
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if body.get("tools"):
            return self._send(400, {"error": {"message": "native tool calling unsupported; use --tool-mode json"}})
        system, prompt = render(body.get("messages") or [])
        rf = body.get("response_format") or {}
        if rf.get("type") == "json_schema":
            schema = (rf.get("json_schema") or {}).get("schema")
            system += ("\n\nReply with one JSON object that validates against this JSON schema:\n"
                       + json.dumps(schema, sort_keys=True))
        system += NOTE
        t0 = time.time()
        env = {k: os.environ[k] for k in ("HOME", "PATH", "USER", "TMPDIR", "LANG") if k in os.environ}
        cmd = ["claude", "-p", "--tools", "", "--system-prompt", system, "--setting-sources", "",
               "--strict-mcp-config", "--no-session-persistence", "--output-format", "json", "--model", cfg.model]
        rec = {"t": round(t0, 3), "prompt_sha3": hashlib.sha3_256((system + prompt).encode()).hexdigest(),
               "prompt_chars": len(system) + len(prompt)}
        try:
            p = subprocess.run(cmd, input=prompt, capture_output=True, text=True, cwd=cfg.cwd, env=env,
                               timeout=cfg.timeout)
            out = json.loads(p.stdout)
        except Exception as e:  # noqa: BLE001 - any CLI failure is a provider error to Aegis
            rec.update(error=type(e).__name__, seconds=round(time.time() - t0, 1))
            cfg.log(rec)
            return self._send(502, {"error": {"message": f"claude CLI failed: {type(e).__name__}"}})
        text = out.get("result") or ""
        if out.get("is_error") or out.get("subtype") not in (None, "success"):
            rec.update(error="cli_error", subtype=out.get("subtype"), seconds=round(time.time() - t0, 1))
            cfg.log(rec)
            return self._send(502, {"error": {"message": "claude CLI returned an error"}})
        m = FENCE.match(text.strip())
        if m:
            text, rec["fence_stripped"] = m.group(1), True
        if cfg.refuse and cfg.refuse in text:
            rec.update(error="refused_text", seconds=round(time.time() - t0, 1))
            cfg.log(rec)
            return self._send(502, {"error": {"message": "reply refused by shim filter"}})
        u = out.get("usage") or {}
        prompt_tokens = sum(int(u.get(k) or 0) for k in
                            ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
        answered = next(iter(out.get("modelUsage") or {}), cfg.model)
        rec.update(seconds=round(time.time() - t0, 1), model=answered, prompt_tokens=prompt_tokens,
                   completion_tokens=int(u.get("output_tokens") or 0),
                   reply_sha3=hashlib.sha3_256(text.encode()).hexdigest())
        cfg.log(rec)
        if cfg.transcript:
            with open(cfg.transcript, "a") as fh:
                fh.write(json.dumps({"prompt_sha3": rec["prompt_sha3"], "system": system, "prompt": prompt,
                                     "reply": text}) + "\n")
        self._send(200, {"id": "shim-" + rec["prompt_sha3"][:16], "object": "chat.completion", "model": answered,
                         "choices": [{"index": 0, "finish_reason": "stop",
                                      "message": {"role": "assistant", "content": text}}],
                         "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": rec["completion_tokens"]}})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--model", default="claude-opus-5-5")
    ap.add_argument("--log", required=True)
    ap.add_argument("--timeout", type=float, default=900)
    ap.add_argument("--refuse-text-env")
    ap.add_argument("--transcript")
    a = ap.parse_args()

    class Cfg:
        model, timeout, transcript = a.model, a.timeout, a.transcript
        cwd = tempfile.mkdtemp(prefix="claude-shim-")  # empty: no project files or CLAUDE.md to discover
        refuse = os.environ.get(a.refuse_text_env, "") if a.refuse_text_env else ""

        @staticmethod
        def log(rec):
            with open(a.log, "a") as fh:
                fh.write(json.dumps(rec) + "\n")

    Handler.cfg = Cfg
    print(f"shim on http://127.0.0.1:{a.port}/v1 model={a.model}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
