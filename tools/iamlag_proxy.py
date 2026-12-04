#!/usr/bin/env python3
"""iamlag: proxy mô phỏng độ trễ lan truyền IAM (eventual consistency).

Cách hoạt động
- Mọi request đi qua proxy rồi được chuyển tới Floci (IAMLAG_UPSTREAM).
- Mutation IAM trong IAMLAG_ASYNC_ACTIONS được xử lý theo hành vi ở mức client của AWS: trả 200 ngay,
  còn thay đổi thực chỉ được áp vào Floci sau một độ trễ ngẫu nhiên đều trong [IAMLAG_MIN_S, IAMLAG_MAX_S].
- Giữ thứ tự FIFO: độ trễ hiệu dụng của một mutation không nhỏ hơn độ trễ của mutation đứng trước.

Giới hạn cần biết khi đọc kết quả
- Lỗi đồng bộ của mutation bất đồng bộ (ví dụ NoSuchEntity) bị che ở phía client. Lỗi khi áp vào Floci
  chỉ được ghi vào log và đếm trong /__iamlag/stats.
- Phân phối độ trễ là giả định của dự án, không phải số đo từ AWS. Chưa có AWS sandbox để hiệu chỉnh.
- Chỉ làm trễ các mutation IAM trong danh sách. Mọi request khác (S3, SQS, IAM đồng bộ như CreateUser,
  CreateAccessKey, STS, ...) đi thẳng tới Floci.

Endpoint điều khiển (không chuyển tới Floci)
- GET /__iamlag/config            cấu hình hiệu lực
- GET /__iamlag/stats             bộ đếm: queued, applied, failed, pending, sync
- GET /__iamlag/drain?timeout=S   chờ hàng đợi rỗng (tối đa S giây, tối đa 300)

Không ghi header, AccessKeyId, body hay query string ra log."""
import http.client
import http.server
import json
import os
import queue
import random
import re
import sys
import threading
import time
import urllib.parse
import uuid
from datetime import datetime

DEFAULT_ASYNC = [
    "PutUserPolicy", "DeleteUserPolicy", "AttachUserPolicy", "DetachUserPolicy",
    "PutRolePolicy", "DeleteRolePolicy", "AttachRolePolicy", "DetachRolePolicy",
    "PutUserPermissionsBoundary", "DeleteUserPermissionsBoundary",
    "PutRolePermissionsBoundary", "DeleteRolePermissionsBoundary",
    "UpdateAccessKey", "DeleteAccessKey", "UpdateAssumeRolePolicy",
]

UPSTREAM = os.environ.get("IAMLAG_UPSTREAM", "http://floci:4566")
PORT = int(os.environ.get("IAMLAG_PORT", "4566"))
MIN_S = float(os.environ.get("IAMLAG_MIN_S", "1"))
MAX_S = float(os.environ.get("IAMLAG_MAX_S", "4"))
SEED = int(os.environ.get("IAMLAG_SEED", "42"))
ASYNC_ACTIONS = frozenset(
    a.strip()
    for a in os.environ.get("IAMLAG_ASYNC_ACTIONS", ",".join(DEFAULT_ASYNC)).split(",")
    if a.strip()
)

HOP_REQ = {"connection", "keep-alive", "proxy-connection", "proxy-authorization", "te", "trailer",
           "transfer-encoding", "upgrade", "content-length", "expect"}
HOP_RESP = HOP_REQ | {"server", "date"}
CRED_RE = re.compile(r"Credential=[^/,\s]+/\d{8}/[^/,\s]+/([^/,\s]+)/aws4_request")

_lock = threading.Lock()
_rng = random.Random(SEED)
_last_due = 0.0
_stats = {"queued": 0, "applied": 0, "failed": 0, "pending": 0, "sync": 0}
jobs = queue.Queue()


def log(msg):
    print(f"[iamlag {datetime.now().strftime('%H:%M:%S.%f')[:-3]}] {msg}", flush=True)


def scope_service(auth):
    """Lấy tên service từ credential scope của SigV4 (không đọc AccessKeyId)."""
    m = CRED_RE.search(auth or "")
    return m.group(1) if m else ""


def forward(method, path, headers, body):
    """Chuyển request tới Floci, giữ nguyên Host để chữ ký SigV4 vẫn khớp."""
    u = urllib.parse.urlsplit(UPSTREAM)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=180)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in headers:
            conn.putheader(k, v)
        conn.putheader("Content-Length", str(len(body)))
        conn.endheaders()
        if body:
            conn.send(body)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, resp.getheaders(), data
    finally:
        conn.close()


def enqueue(method, path, headers, body, action):
    """Xếp mutation vào hàng đợi với due = max(now + lag, due trước đó) để giữ thứ tự."""
    global _last_due
    with _lock:
        lag = _rng.uniform(MIN_S, MAX_S)
        due = max(time.monotonic() + lag, _last_due)
        _last_due = due
        _stats["queued"] += 1
        _stats["pending"] += 1
        jobs.put((due, method, path, headers, body, action))
    return lag


def worker():
    while True:
        due, method, path, headers, body, action = jobs.get()
        wait = due - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        try:
            status, _, _ = forward(method, path, headers, body)
            ok = 200 <= status < 300
            detail = f"status={status}"
        except Exception as exc:
            ok, detail = False, f"error={type(exc).__name__}"
        with _lock:
            _stats["pending"] -= 1
            _stats["applied" if ok else "failed"] += 1
        log(f"applied action={action} ok={ok} {detail}")
        jobs.task_done()


def drain(timeout):
    t0 = time.monotonic()
    while True:
        with _lock:
            pending = _stats["pending"]
        if pending == 0 or time.monotonic() - t0 >= timeout:
            return pending
        time.sleep(0.05)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 300

    def log_message(self, *args):  # Không ghi request line vì có thể chứa tham số truy vấn nhạy cảm.
        return

    def _read_body(self):
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            out = []
            while True:
                size = int(self.rfile.readline().split(b";", 1)[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    break
                out.append(self.rfile.read(size))
                self.rfile.readline()
            return b"".join(out)
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def _iam_action(self, body):
        """Trả tên Action nếu đây là request query-protocol của IAM, ngược lại trả chuỗi rỗng."""
        if self.command != "POST" or len(body) > 65536:
            return ""
        if "x-www-form-urlencoded" not in self.headers.get("Content-Type", ""):
            return ""
        if scope_service(self.headers.get("Authorization", "")) != "iam":
            return ""
        params = urllib.parse.parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        return (params.get("Action") or [""])[0]

    def _send(self, status, ctype, data):
        self.send_response_only(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _control(self):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query)
        if url.path == "/__iamlag/config":
            data = {"upstream": UPSTREAM, "min_s": MIN_S, "max_s": MAX_S, "seed": SEED,
                    "async_actions": sorted(ASYNC_ACTIONS)}
        elif url.path == "/__iamlag/stats":
            with _lock:
                data = dict(_stats)
        elif url.path == "/__iamlag/drain":
            timeout = min(float(q.get("timeout", ["60"])[0]), 300.0)
            pending = drain(timeout)
            with _lock:
                data = {"pending": pending, "queued": _stats["queued"],
                        "applied": _stats["applied"], "failed": _stats["failed"]}
        else:
            return self._send(404, "application/json", b'{"error":"unknown control path"}')
        self._send(200, "application/json", json.dumps(data).encode())

    def _handle(self):
        if self.path.startswith("/__iamlag/"):
            return self._control()
        body = self._read_body()
        headers = [(k, v) for k, v in self.headers.items() if k.lower() not in HOP_REQ]
        action = self._iam_action(body)
        if action and action in ASYNC_ACTIONS:
            lag = enqueue(self.command, self.path, headers, body, action)
            xml = (f'<?xml version="1.0" encoding="UTF-8"?>\n'
                   f'<{action}Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/">'
                   f'<ResponseMetadata><RequestId>{uuid.uuid4()}</RequestId></ResponseMetadata>'
                   f'</{action}Response>').encode()
            self._send(200, "text/xml", xml)
            log(f"queued action={action} lag={lag:.2f}s")
            return
        with _lock:
            _stats["sync"] += 1
        try:
            status, rheaders, data = forward(self.command, self.path, headers, body)
        except Exception as exc:
            return self._send(502, "text/plain", f"upstream error {type(exc).__name__}".encode())
        self.send_response_only(status)
        for k, v in rheaders:
            if k.lower() not in HOP_RESP:
                self.send_header(k, v)
        if self.command != "HEAD":
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)


for _method in ("GET", "PUT", "POST", "DELETE", "HEAD", "PATCH", "OPTIONS"):
    setattr(Handler, f"do_{_method}", Handler._handle)


def main():
    if not (0 <= MIN_S <= MAX_S):
        sys.exit("IAMLAG: cần 0 <= IAMLAG_MIN_S <= IAMLAG_MAX_S")
    threading.Thread(target=worker, daemon=True).start()
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    log(f"lắng nghe :{PORT} -> {UPSTREAM}; trễ IAM ~U[{MIN_S}, {MAX_S}]s; seed={SEED}; "
        f"{len(ASYNC_ACTIONS)} action async")
    server.serve_forever()


if __name__ == "__main__":
    main()
