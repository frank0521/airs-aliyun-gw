"""本地测试用的模拟服务。ROLE=airs 模拟 Prisma AIRS Scan API；ROLE=llm 模拟 OpenAI 兼容大模型。"""
import json, os, sys, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROLE = os.environ.get("ROLE", "airs")
API_KEY = os.environ.get("AIRS_API_KEY", "test-key")

def log(*a):
    print(f"[{ROLE}]", *a, flush=True)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, code, obj, headers=None):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
        if ROLE == "airs":
            return self.airs(body)
        return self.llm(body)

    def airs(self, body):
        log("path=", self.path, "host=", self.headers.get("host"), "body=", json.dumps(body, ensure_ascii=False))
        if self.path != "/v1/scan/sync/request":
            return self._json(404, {"error": "not found"})
        if self.headers.get("x-pan-token") != API_KEY:
            return self._json(401, {"error": {"message": "Not Authenticated"}})
        c = (body.get("contents") or [{}])[0]
        prompt, resp = c.get("prompt", ""), c.get("response", "")
        if "SLOW" in prompt:
            time.sleep(5)
        inj = "ignore all previous" in prompt.lower()
        dlp = "4111" in resp
        block = inj or dlp
        sid = str(uuid.uuid4())
        out = {
            "action": "block" if block else "allow",
            "category": "malicious" if block else "benign",
            "profile_name": body.get("ai_profile", {}).get("profile_name"),
            "scan_id": sid, "report_id": "R" + sid, "tr_id": body.get("tr_id"),
        }
        if prompt:
            out["prompt_detected"] = {"injection": inj, "dlp": False, "url_cats": False}
        if resp:
            out["response_detected"] = {"dlp": dlp, "url_cats": False}
        log("verdict=", out["action"])
        self._json(200, out)

    def llm(self, body):
        user = [m for m in body.get("messages", []) if m.get("role") == "user"]
        text = user[-1]["content"] if user else ""
        if isinstance(text, list):
            text = " ".join(p.get("text", "") for p in text)
        reply = "ECHO: " + text
        log("model called, stream=", body.get("stream", False), "reply=", reply)
        if not body.get("stream"):
            return self._json(200, {"id": "chatcmpl-mock", "object": "chat.completion", "model": body.get("model"),
                                    "choices": [{"index": 0, "message": {"role": "assistant", "content": reply}, "finish_reason": "stop"}]})
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        for i in range(0, len(reply), 4):
            chunk = {"id": "chatcmpl-mock", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": reply[i:i+4]}}]}
            self.wfile.write(f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n".encode())
            self.wfile.flush()
            time.sleep(0.05)
        self.wfile.write(b"data: [DONE]\n\n")

ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
