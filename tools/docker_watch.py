#!/usr/bin/env python3
"""Giám sát phát hiện cho quyền Docker. Chỉ ghi cảnh báo, không chặn thao tác.

Đọc luồng sự kiện container của Docker Engine (GET /events) và ghi cảnh báo khi:
  R1  Container mount docker.sock và không phải container của lab.
  R2  Container chạy ở chế độ privileged và không phải container của lab.
  R3  Exec vào container không do Floci tạo (không có tên floci-aws-*). Nội dung lệnh exec không được ghi
      vì có thể chứa thông tin nhạy cảm.
  R4  Container được tạo từ image không có trong danh sách cho phép.
  R5  Lệnh exec chứa từ khóa dạng mật khẩu. Chỉ ghi cảnh báo, không ghi nội dung lệnh.

Giới hạn cần biết khi đọc cảnh báo:
  - Chỉ thấy hoạt động qua API. Ai đã có socket đều có thể dùng API khác để né, hoặc đổi tên container.
  - Tên floci-aws-* có thể bị giả mạo. Đây là allowlist theo tên, không phải cơ chế xác thực.
  - Container sống rất ngắn có thể biến mất trước khi được kiểm tra. Khi đó R1 và R2 không chạy được và được ghi là "không kiểm tra".

An toàn log: mọi chuỗi đi qua redact() trước khi ghi. Không ghi action text của exec, biến môi trường, command hay label.
Cảnh báo được ghi ra stdout (docker logs) và, nếu có thư mục /audit, được nối vào /audit/alerts.jsonl."""
import http.client
import json
import os
import re
import socket
import sys
import time
import urllib.parse
from datetime import datetime

SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")
AUDIT_DIR = os.environ.get("AUDIT_DIR", "/audit")

LAB_NAMES = {"floci-labs-floci-1", "floci-labs-iamlag-1", "floci-labs-autoheal-1", "floci-labs-dockerwatch-1"}
LAB_RUN_RE = re.compile(r"^floci-labs-tools-run-[0-9a-f]+$")
FLOCI_AWS_PREFIX = "floci-aws-"
ALLOW_IMAGES = {
    "floci/floci:2.6.0",
    "floci-labs/tools:local",
    "postgres:16-alpine",
    "postgres:15-alpine",
    "public.ecr.aws/lambda/python:3.12",
}


def redact(text):
    """Che mọi thứ giống mật khẩu/khóa trước khi ghi log."""
    text = re.sub(r"(?i)WITH PASSWORD\s+'[^']*'", "WITH PASSWORD '***'", text)
    text = re.sub(r"(?i)(password|passwd|secret|token)(\s*[=:]\s*)('[^']*'|\"[^\"]*\"|\S+)", r"\1\2***", text)
    text = re.sub(r"AKIA[0-9A-Z]{16}", "AKIA***", text)
    return text


def is_lab(name):
    return name in LAB_NAMES or bool(LAB_RUN_RE.match(name or ""))


def is_floci_aws(name):
    return (name or "").startswith(FLOCI_AWS_PREFIX)


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout=60):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


def api_get(url):
    c = UnixHTTP(SOCK, timeout=30)
    try:
        c.request("GET", url)
        r = c.getresponse()
        body = r.read()
    finally:
        c.close()
    if r.status == 404:
        return None
    if r.status >= 300:
        raise RuntimeError(f"GET {url.split('?')[0]} -> HTTP {r.status}")
    return json.loads(body)


def emit(rule, severity, container, image, detail):
    rec = {"ts": datetime.now().isoformat(timespec="seconds"), "rule": rule, "severity": severity,
           "container": container, "image": image, "detail": redact(detail)}
    line = json.dumps(rec, ensure_ascii=False)
    print(line, flush=True)
    if os.path.isdir(AUDIT_DIR):
        try:
            with open(os.path.join(AUDIT_DIR, "alerts.jsonl"), "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError as exc:
            print(json.dumps({"rule": "WATCH", "severity": "error", "detail": f"không ghi được audit: {type(exc).__name__}"}), flush=True)


def inspect_checks(cid, name, image):
    """R1, R2 qua inspect. Trả về số cảnh báo đã ghi."""
    info = api_get(f"/containers/{cid}/json")
    if info is None:
        emit("WATCH", "info", name, image, "container đã biến mất trước khi kiểm tra R1/R2 (không kiểm tra được)")
        return 0
    hc = info.get("HostConfig", {}) or {}
    mounts = info.get("Mounts", []) or []
    sock_mounted = any(m.get("Destination") == "/var/run/docker.sock" or str(m.get("Source", "")).endswith("docker.sock")
                       for m in mounts) or any("docker.sock" in b for b in (hc.get("Binds") or []))
    n = 0
    if sock_mounted and not is_lab(name):
        emit("R1", "alert", name, image, "container không thuộc lab có docker.sock được mount vào")
        n += 1
    if hc.get("Privileged") and not is_lab(name):
        emit("R2", "alert", name, image, "container privileged không thuộc lab")
        n += 1
    return n


_hc_cache = {}


def healthcheck_commands(cid):
    """Lệnh healthcheck đã cấu hình của container (chỉ dùng trong bộ nhớ để so khớp, KHÔNG ghi ra log)."""
    if cid in _hc_cache:
        return _hc_cache[cid]
    cmds = set()
    try:
        info = api_get(f"/containers/{cid}/json") or {}
        test = ((info.get("Config") or {}).get("Healthcheck") or {}).get("Test") or []
        if len(test) > 1 and test[0] == "CMD-SHELL":
            cmds.add("/bin/sh -c " + test[1])
        elif len(test) > 1 and test[0] == "CMD":
            cmds.add(" ".join(test[1:]))
    except Exception:
        pass
    _hc_cache[cid] = cmds
    return cmds


def handle(ev):
    action_full = ev.get("Action", "")
    action = action_full.split(":", 1)[0].strip()  # Chỉ giữ tên hành động; phần sau dấu hai chấm là nội dung lệnh.
    attrs = (ev.get("Actor") or {}).get("Attributes") or {}
    name, image, cid = attrs.get("name", ""), attrs.get("image", ""), (ev.get("Actor") or {}).get("ID", "")

    if action == "exec_create":
        remainder = action_full.split(":", 1)[1].strip() if ":" in action_full else ""
        if remainder and remainder in healthcheck_commands(cid):
            return  # Healthcheck định kỳ của chính container là hành vi bình thường: không cảnh báo, không ghi lệnh.
        if "password" in remainder.lower():
            # R5: lệnh exec chứa từ khóa dạng mật khẩu. Chỉ ghi cảnh báo.
            emit("R5", "info" if is_floci_aws(name) else "alert", name, image,
                 "lệnh exec có từ khóa mật khẩu (nội dung lệnh không ghi)")
        if is_lab(name):
            emit("R3", "alert", name, image, "exec vào container của lab (nội dung lệnh không ghi)")
        elif is_floci_aws(name):
            emit("R3", "info", name, image, "exec do Floci tạo trong container floci-aws (nội dung lệnh không ghi)")
        else:
            emit("R3", "alert", name, image, "exec vào container không thuộc lab (nội dung lệnh không ghi)")
    elif action == "create":
        if not is_lab(name) and not is_floci_aws(name) and image not in ALLOW_IMAGES:
            emit("R4", "alert", name, image, "container tạo từ image không nằm trong danh sách cho phép")
        inspect_checks(cid, name, image)


def watch_forever():
    filt = json.dumps({"type": ["container"]})
    while True:
        c = UnixHTTP(SOCK, timeout=None)
        try:
            c.request("GET", "/events?filters=" + urllib.parse.quote(filt))
            r = c.getresponse()
            if r.status != 200:
                raise RuntimeError(f"GET /events -> HTTP {r.status}")
            emit("WATCH", "info", "", "", "bắt đầu theo dõi sự kiện container")
            while True:
                line = r.readline()
                if not line:
                    break
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                try:
                    handle(ev)
                except Exception as exc:
                    emit("WATCH", "error", "", "", f"xử lý sự kiện lỗi: {type(exc).__name__}")
        except Exception as exc:
            emit("WATCH", "error", "", "", f"mất kết nối tới Docker: {type(exc).__name__}, thử lại sau 3s")
        finally:
            c.close()
        time.sleep(3)


def selftest():
    samples = {
        "ALTER ROLE \"x\" WITH PASSWORD 'abc123XYZ'": "WITH PASSWORD '***'",
        "password=supersecret": "password=***",
        "key AKIAABCDEFGHIJKLMNOP end": "key AKIA*** end",
    }
    ok = True
    for raw, want in samples.items():
        got = redact(raw)
        if want not in got or "abc123XYZ" in got or "supersecret" in got or "ABCDEFGHIJKLMNOP" in got:
            ok = False
            print(f"SELFTEST FAIL: {raw!r} -> {got!r}")
    print("SELFTEST OK" if ok else "SELFTEST FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    watch_forever()
