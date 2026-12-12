#!/usr/bin/env python3
"""Local plain-HTTP mock of the login API for exercising muse-cli.
Usage: mock_auth.py PORT LOGFILE. Logs method, path, auth and body."""
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

port, logf = int(sys.argv[1]), sys.argv[2]
SESSION = {"frl_access_token": "FRL-T", "refresh_token": "REF-T"}
VMS = {"vm_list": [{"vm_id": "0123abcd-0000-4000-8000-00000000beef",
                    "vm_ws_url": "wss://0123abcd-0000-4000-8000-00000000beef.metaaivm.com/ws",
                    "vm_auth_token": "GW-T", "default": True,
                    "vm_notary_tokens": {"/v1/noise": "NOT-T"},
                    "hatchling_vm_type": "standard"}]}
state = {"refreshed": False}

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def reply(self, st, obj, chunked=False):
        b = json.dumps(obj).encode()
        self.send_response(st)
        self.send_header("Content-Type", "application/json")
        if chunked:
            self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
            for i in range(0, len(b), 7):
                c = b[i:i+7]; self.wfile.write(b"%x\r\n%s\r\n" % (len(c), c))
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def handle_any(self, m):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode() if n else ""
        with open(logf, "a") as f:
            f.write("%s %s auth=%s cookie=%s ua=%s body=%s\n" % (m, self.path,
                    self.headers.get("Authorization"), self.headers.get("Cookie"),
                    self.headers.get("User-Agent"), body))
        p = self.path
        if p == "/hatch/consent": return self.reply(200, {"needs_cookie_consent": True, "datr": "D-T"})
        if p == "/hatch/consent_record": return self.reply(200, {"success": True})
        if p == "/hatch/auth/start": return self.reply(200, {"access_token": "FLOW-T"})
        if p == "/hatch/auth/send_otp": return self.reply(200, {"auth_state": "AS", "flow": "login", "code_sent": True}, True)
        if p == "/hatch/auth/confirm_otp":
            if json.loads(body).get("otp_code") != "123456":
                return self.reply(400, {"type": "invalidCode", "detail": "bad code"})
            return self.reply(200, SESSION)
        if p == "/proton/login": return self.reply(200, {"access_token": "ABRA-T", "user_id": "1"})
        if p.startswith("/hatch/fetch_vms"):
            if self.headers.get("Authorization") == "Bearer ABRA-EXPIRED":
                return self.reply(401, {"type": "session_invalid"})
            return self.reply(200, VMS, True)
        if p == "/hatch/refresh_access_token": return self.reply(200, {"access_token": "ABRA-T2"})
        if p == "/hatch/logout": return self.reply(200, {})
        self.reply(404, {"type": "notFound"})
    def do_GET(self): self.handle_any("GET")
    def do_POST(self): self.handle_any("POST")

HTTPServer(("127.0.0.1", port), H).serve_forever()
