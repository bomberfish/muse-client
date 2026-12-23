#!/usr/bin/env python3
"""Local plain-WebSocket mock of the Voyager speech recognition service
(docs/VOICE.md 3) for exercising muse-cli.
Usage: mock_voyager.py PORT LOGFILE. Serves connections until killed. The
final transcript is "voyager N samples"; any token but ABRA-T is refused."""
import base64, hashlib, json, socket, struct, sys

port, logf = int(sys.argv[1]), sys.argv[2]

def log(s):
    with open(logf, "a") as f:
        f.write(s + "\n")

def exact(f, n):
    b = f.read(n)
    if len(b) != n:
        raise EOFError
    return b

def frame(f):
    a, b = exact(f, 2)
    assert a & 0x80 and b & 0x80, "client frames are whole and masked"
    n = b & 127
    if n == 126: n = struct.unpack(">H", exact(f, 2))[0]
    elif n == 127: n = struct.unpack(">Q", exact(f, 8))[0]
    m, d = exact(f, 4), exact(f, n)
    return a & 15, bytes(x ^ m[i & 3] for i, x in enumerate(d))

def serve(c):
    f = c.makefile("rb")
    head = []
    while (l := f.readline().strip()):
        head.append(l.decode())
    log(head[0])
    key = next(h.split(": ")[1] for h in head if h.startswith("Sec-WebSocket-Key"))
    acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
    c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
              b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + acc + b"\r\n\r\n")
    def send(o):
        d = json.dumps(o).encode()
        assert len(d) < 126
        c.sendall(bytes([0x81, len(d)]) + d)
    op, d = frame(f)
    hello = json.loads(d)
    if hello["authorization"]["accessToken"] != "ABRA-T":
        return send({"error": {"message": "bad token", "errorCode": "unauthorized"}})
    hello["authorization"] = "ok"
    log(json.dumps(hello, sort_keys=True))
    send({"sessionId": head[0].split("sessionId=")[1].split()[0]})
    n = 0
    while True:
        op, d = frame(f)
        if op == 2:
            if n == 0: send({"transcript": {"transcript": "voy", "final": False}})
            n += len(d)
        elif op == 1 and json.loads(d) == {"endStream": {}}:
            send({"transcript": {"transcript": "voyager %d samples" % (n // 2), "final": True}})
        elif op == 8:
            return log("closed %d" % struct.unpack(">H", d[:2]))

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(4)
while True:
    c, _ = s.accept()
    try:
        serve(c)
    except EOFError:
        log("eof")
    c.close()
