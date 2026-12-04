#!/usr/bin/env python3
"""Kiểm thử eventual consistency: kiểm tra proxy iamlag (độ trễ lan truyền IAM) và mẫu retry ở tầng ứng dụng.

Mỗi trường hợp chạy tuần tự:
  G1  Grant: PutUserPolicy được ack ngay. GetObject gửi ngay sau đó phải nhận AccessDenied (chưa có hiệu lực).
  G2  Độ trễ grant (từ lúc ack đến lúc được phép) nằm trong [MIN_S - 0.3, MAX_S + 1.0].
  G3  Mẫu retry ở tầng ứng dụng (call_with_retry) thành công và cần ít nhất hai lần thử.
  R1  Revoke: DeleteUserPolicy được ack ngay. GetObject gửi ngay sau đó vẫn được phép (cửa sổ thu hồi).
  R2  Độ trễ revoke (từ lúc ack đến lúc bị từ chối) nằm trong [MIN_S - 0.3, MAX_S + 1.0].
Kết thúc khi /__iamlag/stats có applied == queued và failed == 0.

Phạm vi: kiểm tra này xác nhận cấu hình proxy và hành vi của client. Phân phối độ trễ là giả định của dự án
([MIN_S, MAX_S], phân phối đều), không phải số đo từ AWS. Chưa có AWS sandbox để hiệu chỉnh."""
import argparse
import json
import os
import statistics
import sys
import time
import urllib.request
from pathlib import Path

import boto3
from botocore.config import Config

sys.path.insert(0, str(Path(__file__).resolve().parent))
from iam_conformance import Ctx, allow, attempt, pol  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MARGIN_LOW, MARGIN_HIGH = 0.3, 1.0


def get_json(url):
    with urllib.request.urlopen(url, timeout=130) as r:
        return json.loads(r.read().decode())


def app_client(c, svc, cred):
    """Client kiểu ứng dụng, tắt retry của SDK (max_attempts=0), để thấy lỗi IAM nguyên bản."""
    kw = dict(endpoint_url=c.endpoint, region_name=c.region,
              config=Config(retries={"max_attempts": 0}, s3={"addressing_style": "path"}))
    kw.update(cred)
    return boto3.client(svc, **kw)


def poll_until(fn, want, timeout, step=0.05):
    """Hỏi lặp đến khi kết quả bằng want. Trả về (kết quả cuối, số giây đã trôi qua) để đo độ trễ."""
    t0 = time.monotonic()
    while True:
        r = attempt(fn)
        if r == want or time.monotonic() - t0 > timeout:
            return r, time.monotonic() - t0
        time.sleep(step)


def call_with_retry(fn, timeout=15.0, base=0.1, cap=1.0):
    """Mẫu retry cho ứng dụng khi gặp AccessDenied ngay sau khi vừa được cấp quyền.
    Chỉ thử lại khi nhận DENY, vì quyền có thể chưa lan truyền. Lỗi khác thì dừng ngay.
    Trả về (kết quả, số lần thử, giây đã trôi qua)."""
    t0, delay, attempts = time.monotonic(), base, 0
    while True:
        attempts += 1
        r = attempt(fn)
        if r != "DENY":
            return r, attempts, time.monotonic() - t0
        if time.monotonic() - t0 + delay > timeout:
            return r, attempts, time.monotonic() - t0
        time.sleep(delay)
        delay = min(delay * 2, cap)


def run(c, samples, cfg):
    iam = c.client("iam")
    lo, hi = cfg["min_s"] - MARGIN_LOW, cfg["max_s"] + MARGIN_HIGH
    b = c.bucket("lag")
    c.client("s3").put_object(Bucket=b, Key="k", Body=b"1")
    rows = []
    for i in range(samples):
        n, cred, _ = c.user(f"lag{i}")
        s3u = app_client(c, "s3", cred)
        get = lambda: s3u.get_object(Bucket=b, Key="k")  # noqa: E731

        # Grant
        t0 = time.monotonic()
        iam.put_user_policy(UserName=n, PolicyName="p",
                            PolicyDocument=json.dumps(pol(allow("s3:GetObject", f"arn:aws:s3:::{b}/*"))))
        ack_s = round(time.monotonic() - t0, 3)
        immediate_grant = attempt(get)  # G1: kỳ vọng DENY
        # G2, G3: mẫu retry của ứng dụng, dừng ngay khi thấy ALLOW. Sai số tối đa 0,25 s.
        app_r, app_attempts, _ = call_with_retry(get, base=0.05, cap=0.25)
        grant_s = round(time.monotonic() - t0, 3)
        app_s = grant_s

        # Revoke
        t1 = time.monotonic()
        iam.delete_user_policy(UserName=n, PolicyName="p")
        revoke_ack_s = round(time.monotonic() - t1, 3)
        immediate_revoke = attempt(get)  # R1: kỳ vọng ALLOW (cửa sổ thu hồi)
        _, rv = poll_until(get, "DENY", timeout=cfg["max_s"] + 15)
        revoke_s = round(time.monotonic() - t1, 3)

        rows.append({"sample": i, "grant_ack_s": ack_s, "grant_immediate": immediate_grant,
                     "grant_lag_s": grant_s, "app_retry_result": app_r, "app_retry_attempts": app_attempts,
                     "app_retry_s": round(app_s, 3), "revoke_ack_s": revoke_ack_s,
                     "revoke_immediate": immediate_revoke, "revoke_lag_s": revoke_s})
        print(f"sample {i}: grant ngay={immediate_grant} lag={grant_s}s (retry app: {app_attempts} lần) | "
              f"revoke ngay={immediate_revoke} lag={revoke_s}s", flush=True)
        c.drain()
    return rows, lo, hi


def summarize(rows, lo, hi, cfg, stats):
    g = [r["grant_lag_s"] for r in rows]
    v = [r["revoke_lag_s"] for r in rows]

    def s(xs):
        return {"min": round(min(xs), 3), "max": round(max(xs), 3),
                "mean": round(statistics.mean(xs), 3), "n": len(xs)}

    checks = [
        ("G1 grant: GetObject ngay sau ack bị AccessDenied (chưa có hiệu lực)",
         all(r["grant_immediate"] == "DENY" for r in rows),
         f"{sum(r['grant_immediate'] == 'DENY' for r in rows)}/{len(rows)} mẫu"),
        ("G2 độ trễ grant trong khoảng cấu hình",
         all(lo <= r["grant_lag_s"] <= hi for r in rows),
         f"lag {s(g)} ; khoảng chấp nhận [{round(lo, 2)}, {round(hi, 2)}]s"),
        ("G3 mẫu retry ứng dụng thành công và cần >= 2 lần thử",
         all(r["app_retry_result"] == "ALLOW" and r["app_retry_attempts"] >= 2 for r in rows),
         f"số lần thử = {sorted(r['app_retry_attempts'] for r in rows)}"),
        ("R1 revoke: GetObject ngay sau ack vẫn được phép (cửa sổ thu hồi)",
         all(r["revoke_immediate"] == "ALLOW" for r in rows),
         f"{sum(r['revoke_immediate'] == 'ALLOW' for r in rows)}/{len(rows)} mẫu"),
        ("R2 độ trễ revoke trong khoảng cấu hình",
         all(lo <= r["revoke_lag_s"] <= hi for r in rows),
         f"lag {s(v)} ; khoảng chấp nhận [{round(lo, 2)}, {round(hi, 2)}]s"),
        ("Proxy: mọi mutation đã áp vào Floci, không lỗi",
         stats["applied"] == stats["queued"] and stats["failed"] == 0 and stats["pending"] == 0,
         f"queued={stats['queued']} applied={stats['applied']} failed={stats['failed']} pending={stats['pending']}"),
    ]
    return checks, s(g), s(v)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", default=os.environ.get("AWS_ENDPOINT_URL", "http://iamlag:4566"))
    ap.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
    ap.add_argument("--samples", type=int, default=5)
    ap.add_argument("--report-dir", default=str(ROOT / "reports"))
    a = ap.parse_args()
    try:
        cfg = get_json(f"{a.endpoint}/__iamlag/config")
    except Exception as exc:
        sys.exit(f"Không đọc được /__iamlag/config tại {a.endpoint} ({type(exc).__name__}). "
                 "Endpoint này có phải proxy iamlag không?")
    print(f"iamlag: trễ U[{cfg['min_s']}, {cfg['max_s']}]s, seed={cfg['seed']}, upstream={cfg['upstream']}")
    ctx = Ctx("floci", a.endpoint, a.region, os.environ.get("FLOCI_OPERATOR_ACCESS_KEY_ID", "test"),
              os.environ.get("FLOCI_OPERATOR_SECRET_ACCESS_KEY", "test"))
    try:
        rows, lo, hi = run(ctx, a.samples, cfg)
        ctx.drain()
        stats = get_json(f"{a.endpoint}/__iamlag/stats")
        checks, gsum, rsum = summarize(rows, lo, hi, cfg, stats)
    finally:
        ctx.drain()
        ctx.cleanup()
    report = {"config": cfg, "samples": rows, "grant_lag_s": gsum, "revoke_lag_s": rsum,
              "proxy_stats": stats, "checks": [{"check": n_, "ok": bool(ok), "detail": d} for n_, ok, d in checks],
              "limits": [
                  "Phân phối độ trễ là giả định của dự án (đều trên [MIN_S, MAX_S]), không phải số đo từ AWS.",
                  "Không có AWS sandbox: không hiệu chỉnh được độ trễ theo AWS thật.",
                  "Lỗi đồng bộ của mutation async (vd NoSuchEntity) bị che; lỗi khi áp vào Floci chỉ có trong log.",
                  "Chỉ trễ các mutation IAM trong danh sách async; S3/SQS/IAM đồng bộ đi thẳng."]}
    for n_, ok, d in checks:
        print(f"{'PASS' if ok else 'FAIL':5} {n_}: {d}")
    rp = Path(a.report_dir) / f"eventual-floci-{time.strftime('%Y%m%d-%H%M%S')}.json"
    rp.parent.mkdir(parents=True, exist_ok=True)
    rp.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    failed = [x for x in checks if not x[1]]
    print(f"\nBáo cáo: {rp}\nTổng: {len(checks)} kiểm tra, {len(failed)} FAIL")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
