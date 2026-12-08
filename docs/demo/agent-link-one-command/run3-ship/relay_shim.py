"""A loopback OpenAI-compatible chat endpoint answered by the operator's Claude desktop session through files.

No API key, no login: each request is written to <relay>/NNN.req.json (full rendered prompt) and NNN.last.txt
(the newest message only), and the reply is read from NNN.reply once NNN.done exists. Aegis stays the agent; its
tools and gates are unchanged. While waiting, the HTTP response is started and a space is sent every 30 s (JSON
allows leading whitespace) so the client's socket read timeout does not fire.

Usage: python3 -I relay_shim.py --port 8765 --relay DIR --log calls.jsonl --transcript FILE [--refuse-text-env VAR]
"""
import argparse, hashlib, json, os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FENCE = re.compile(r"\A```[a-zA-Z0-9_-]*\n(.*)\n```\s*\Z", re.S)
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
    n = 0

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
        msgs = body.get("messages") or []
        system, prompt = render(msgs)
        rf = body.get("response_format") or {}
        if rf.get("type") == "json_schema":
            system += ("\n\nReply with one JSON object that validates against this JSON schema:\n"
                       + json.dumps((rf.get("json_schema") or {}).get("schema"), sort_keys=True))
        Handler.n += 1
        k = f"{Handler.n:03d}"
        last = render(msgs[-1:])[1] if msgs else ""
        t0 = time.time()
        rec = {"t": round(t0, 3), "n": k, "prompt_sha3": hashlib.sha3_256((system + prompt).encode()).hexdigest(),
               "prompt_chars": len(system) + len(prompt), "messages": len(msgs)}
        base = os.path.join(cfg.relay, k)
        with open(base + ".req.json", "w") as fh:
            json.dump({"system": system, "prompt": prompt}, fh)
        with open(base + ".last.txt", "w") as fh:
            fh.write(last)
        open(base + ".ready", "w").close()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.flush()
        while not os.path.exists(base + ".done"):
            if time.time() - t0 > cfg.timeout:
                rec.update(error="timeout", seconds=round(time.time() - t0, 1)); cfg.log(rec)
                self.wfile.write(json.dumps({"error": {"message": "relay timeout"}}).encode()); return
            time.sleep(1)
            if int(time.time() - t0) % 30 == 0:
                self.wfile.write(b" "); self.wfile.flush()
        text = open(base + ".reply").read()
        m = FENCE.match(text.strip())
        if m:
            text, rec["fence_stripped"] = m.group(1), True
        if cfg.refuse and cfg.refuse in text:
            rec.update(error="refused_text", seconds=round(time.time() - t0, 1)); cfg.log(rec)
            self.wfile.write(json.dumps({"error": {"message": "reply refused by relay filter"}}).encode()); return
        rec.update(seconds=round(time.time() - t0, 1), model=cfg.model,
                   reply_sha3=hashlib.sha3_256(text.encode()).hexdigest())
        cfg.log(rec)
        if cfg.transcript:
            with open(cfg.transcript, "a") as fh:
                fh.write(json.dumps({"n": k, "prompt_sha3": rec["prompt_sha3"], "system": system, "prompt": prompt,
                                     "reply": text}) + "\n")
        self.wfile.write(json.dumps({"id": "relay-" + k, "object": "chat.completion", "model": cfg.model,
                                     "choices": [{"index": 0, "finish_reason": "stop",
                                                  "message": {"role": "assistant", "content": text}}],
                                     "usage": {"prompt_tokens": 0, "completion_tokens": 0}}).encode())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--model", default="claude-opus-5-5 (Claude desktop session via file relay)")
    ap.add_argument("--relay", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--timeout", type=float, default=3600)
    ap.add_argument("--refuse-text-env")
    ap.add_argument("--transcript")
    a = ap.parse_args()
    os.makedirs(a.relay, exist_ok=True)

    class Cfg:
        model, timeout, transcript, relay = a.model, a.timeout, a.transcript, a.relay
        refuse = os.environ.get(a.refuse_text_env, "") if a.refuse_text_env else ""

        @staticmethod
        def log(rec):
            with open(a.log, "a") as fh:
                fh.write(json.dumps(rec) + "\n")

    Handler.cfg = Cfg
    print(f"relay on http://127.0.0.1:{a.port}/v1 dir={a.relay}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
