#!/usr/bin/env python3
"""Tự khởi động lại container unhealthy. Thay thế image bên thứ ba willfarrell/autoheal, image này chạy bằng root,
giữ Docker socket và có nguồn gốc không rõ ràng.

Chức năng:
  - Liệt kê các container đang chạy có label <AUTOHEAL_CONTAINER_LABEL>=true.
  - Khởi động lại container có Health.Status là unhealthy, sau khi đã qua AUTOHEAL_START_PERIOD kể từ lúc start.

Chỉ dùng Docker Engine API qua unix socket: GET /containers/json, GET /containers/{id}/json và
POST /containers/{id}/restart. Không exec, không tạo, không xóa, không đọc biến môi trường hay mount.
Log không chứa biến môi trường hoặc credential."""
import http.client
import json
import os
import socket
import sys
import time
import urllib.parse
from datetime import datetime, timezone

SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")
LABEL = os.environ.get("AUTOHEAL_CONTAINER_LABEL", "autoheal")
INTERVAL = float(os.environ.get("AUTOHEAL_INTERVAL", "5"))
STOP_TIMEOUT = int(os.environ.get("AUTOHEAL_STOP_TIMEOUT", "10"))
START_PERIOD = float(os.environ.get("AUTOHEAL_START_PERIOD", "0"))


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout=30):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


def api(method, url):
    c = UnixHTTP(SOCK)
    try:
        c.request(method, url)
        r = c.getresponse()
        body = r.read()
    finally:
        c.close()
    if r.status >= 300:
        raise RuntimeError(f"{method} {url.split('?')[0]} -> HTTP {r.status}")
    return json.loads(body) if body else None


def log(msg):
    print(f"[autoheal {datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def parse_ts(s):
    # Docker trả về nanosecond, cắt còn microsecond để parse datetime.
    head = s.rstrip("Z").split(".")[0]
    return datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def heal_once():
    filt = json.dumps({"label": [f"{LABEL}=true"], "status": ["running"]})
    for c in api("GET", "/containers/json?filters=" + urllib.parse.quote(filt)) or []:
        name = (c.get("Names") or ["?"])[0].lstrip("/")
        info = api("GET", f"/containers/{c['Id']}/json")
        state = info.get("State", {})
        if (state.get("Health") or {}).get("Status") != "unhealthy":
            continue
        if START_PERIOD and (datetime.now(timezone.utc) - parse_ts(state["StartedAt"])).total_seconds() < START_PERIOD:
            continue
        log(f"unhealthy -> restart name={name}")
        api("POST", f"/containers/{c['Id']}/restart?t={STOP_TIMEOUT}")
        log(f"restarted name={name}")


def main():
    log(f"bắt đầu: label={LABEL}=true interval={INTERVAL}s stop_timeout={STOP_TIMEOUT}s start_period={START_PERIOD}s")
    while True:
        try:
            heal_once()
        except Exception as exc:
            log(f"lỗi: {type(exc).__name__}: {exc}")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    sys.exit(main())
