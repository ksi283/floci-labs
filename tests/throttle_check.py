#!/usr/bin/env python3
"""Kiểm thử throttling: FIS aws:fis:inject-api-throttle-error và hành vi retry của SDK.

Theo tài liệu AWS FIS, action này nhắm vào target là IAM role (aws:iam:role) và tiêm lỗi throttling vào các request
do role đó gửi. Tham số: service, operations, percentage (1 đến 100), duration (ISO 8601, tối thiểu PT1M).
Tài liệu chỉ liệt kê hai service là ec2 và kinesis. Kiểm thử này dùng ec2 DescribeInstances.

Lưu ý về botocore: retries={"max_attempts": N} là số lần retry sau lần gửi đầu tiên, nên số HTTP request tối đa
là 1 + N. Với N = 3 và mọi lần gửi đều lỗi, kỳ vọng là 4 request.

Các kiểm tra:
  C1  Tiêm 100%: mọi request của role đều lỗi (không retry)
  C2  Mã lỗi throttling của EC2 là RequestLimitExceeded (theo hành vi kỳ vọng của AWS, chưa đối chiếu với AWS thật)
  C3  SDK retry mode=standard, max_attempts=3: mỗi call gửi đúng 4 request (đếm bằng hook before-send)
  C4  SDK retry mode=adaptive, max_attempts=3: cũng đúng 4 request
  C5  StopExperiment: sau khi experiment ở trạng thái stopped, request thành công trở lại trong 30 giây
  C6  Tiêm 50%: sau khi lỗi bắt đầu xuất hiện, 500 request không retry có tỷ lệ lỗi nằm trong [0,3; 0,7]

Ngoài các kiểm tra đạt hoặc không đạt, bộ test còn đo độ trễ kích hoạt: thời gian từ StartExperiment đến lỗi đầu tiên.

Phạm vi không được kiểm chứng ở đây: token bucket và quota theo API, burst, hành vi adaptive retry dưới tải thật,
xác suất lỗi thật của AWS, và mọi so sánh với AWS thật (chưa có sandbox). Xác suất cố định không tái hiện được token bucket."""
import argparse
import json
import os
import sys
import time
import uuid
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parent))
from iam_conformance import Ctx, allow, eventually, pol  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
EXPECT_CODE = "RequestLimitExceeded"
DURATION = "PT15M"  # Đủ dài để retry backoff không làm experiment hết hạn giữa chừng.
MAX_ATTEMPTS = 3


def assume_session(c, ccred, role_arn):
    sts, out = c.client("sts", ccred), {}

    def go():
        out["c"] = sts.assume_role(RoleArn=role_arn, RoleSessionName="thr")["Credentials"]

    r, _ = eventually(c, go, "ALLOW")
    if r != "ALLOW":
        raise RuntimeError(f"AssumeRole vào role thử nghiệm thất bại: {r}")
    k = out["c"]
    return dict(aws_access_key_id=k["AccessKeyId"], aws_secret_access_key=k["SecretAccessKey"],
                aws_session_token=k["SessionToken"])


def make_template(fis, fis_arn, role_arn, percentage, desc):
    r = fis.create_experiment_template(
        clientToken=str(uuid.uuid4()),
        description=desc,
        roleArn=fis_arn,
        targets={"roleTarget": {"resourceType": "aws:iam:role", "resourceArns": [role_arn],
                                "selectionMode": "ALL"}},
        actions={"throttle": {
            "actionId": "aws:fis:inject-api-throttle-error",
            "description": desc,
            "parameters": {"service": "ec2", "operations": "DescribeInstances",
                           "percentage": str(percentage), "duration": DURATION},
            "targets": {"Roles": "roleTarget"},
        }},
        stopConditions=[{"source": "none"}],
    )
    return r["experimentTemplate"]["id"]


def wait_status(fis, eid, want, timeout=60):
    t0, st = time.time(), ""
    while time.time() - t0 < timeout:
        st = fis.get_experiment(id=eid)["experiment"]["state"]["status"]
        if st in want or st in ("stopped", "completed", "failed"):
            return st
        time.sleep(0.5)
    return st


def start(fis, tid):
    eid = fis.start_experiment(clientToken=str(uuid.uuid4()), experimentTemplateId=tid)["experiment"]["id"]
    return eid, wait_status(fis, eid, ("running",))


def stop(fis, eid):
    fis.stop_experiment(id=eid)
    return wait_status(fis, eid, ("stopped", "completed", "failed"))


def count_calls(client, n):
    ok, codes = 0, []
    for _ in range(n):
        try:
            client.describe_instances()
            ok += 1
        except ClientError as e:
            codes.append(e.response["Error"]["Code"])
    return ok, codes


def first_error_latency(client, timeout=60):
    """Đo thời gian (giây) từ lúc gọi hàm này đến lỗi injection đầu tiên; None nếu không thấy lỗi."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            client.describe_instances()
        except ClientError:
            return round(time.time() - t0, 2)
        time.sleep(0.1)
    return None


def retry_probe(c, sess, mode, n, max_attempts=MAX_ATTEMPTS):
    """Đếm số HTTP request thực sự gửi cho mỗi call, theo cấu hình retry của SDK."""
    client = boto3.client("ec2", endpoint_url=c.endpoint, region_name=c.region, **sess,
                          config=Config(retries={"mode": mode, "max_attempts": max_attempts}))
    sent = {"n": 0}

    def before_send(**_kw):
        sent["n"] += 1

    client.meta.events.register("before-send", before_send)
    attempts, ok = [], 0
    for _ in range(n):
        before = sent["n"]
        try:
            client.describe_instances()
            ok += 1
        except ClientError:
            pass
        attempts.append(sent["n"] - before)
    return attempts, ok


def run(c):
    iam, fis = c.client("iam"), c.client("fis")
    acct = c.account
    caller, ccred, _ = c.user("thr-caller", pol(allow("sts:AssumeRole", "*")))
    rn, fisr = c.name("thr-target"), c.name("thr-fis")
    trust = pol({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{acct}:user/{caller}"},
                 "Action": "sts:AssumeRole"})
    iam.create_role(RoleName=rn, AssumeRolePolicyDocument=json.dumps(trust))
    c.cleanups.append(lambda: c.rm_role(rn))
    iam.put_role_policy(RoleName=rn, PolicyName="p",
                        PolicyDocument=json.dumps(pol(allow("ec2:DescribeInstances", "*"))))
    iam.create_role(RoleName=fisr, AssumeRolePolicyDocument=json.dumps(pol(
        {"Effect": "Allow", "Principal": {"Service": "fis.amazonaws.com"}, "Action": "sts:AssumeRole"})))
    c.cleanups.append(lambda: c.rm_role(fisr))
    role_arn, fis_arn = f"arn:aws:iam::{acct}:role/{rn}", f"arn:aws:iam::{acct}:role/{fisr}"
    c.drain()
    sess = assume_session(c, ccred, role_arn)
    # Không retry: max_attempts=0. Lưu ý: Ctx.client() đặt max_attempts=1, tức một lần retry (hai request).
    nr = boto3.client("ec2", endpoint_url=c.endpoint, region_name=c.region, **sess,
                      config=Config(retries={"max_attempts": 0}))

    report = {"target": c.target, "account": acct, "expect_error_code": EXPECT_CODE,
              "duration": DURATION, "max_attempts": MAX_ATTEMPTS, "checks": [], "observations": {},
              "limits": [
                  "Chỉ ec2 DescribeInstances; AWS thật chỉ hỗ trợ action này cho ec2 và kinesis.",
                  "Xác suất cố định: không tái hiện token bucket, burst, hay phản ứng adaptive dưới tải thật.",
                  "Không có AWS sandbox: không đối chiếu được mã lỗi, độ trễ kích hoạt và số lần retry với AWS thật."]}

    def check(name, ok, detail):
        report["checks"].append({"check": name, "ok": bool(ok), "detail": detail})
        print(f"{'PASS' if ok else 'FAIL':5} {name}: {detail}")

    tid_full = make_template(fis, fis_arn, role_arn, 100, "thr-full")
    tid_half = make_template(fis, fis_arn, role_arn, 50, "thr-half")
    c.cleanups.append(lambda: fis.delete_experiment_template(id=tid_full))
    c.cleanups.append(lambda: fis.delete_experiment_template(id=tid_half))
    running = []
    try:
        # Tiêm 100%: C1, C2
        eid, st = start(fis, tid_full)
        running.append(eid)
        lat100 = first_error_latency(nr)
        report["observations"]["activation_latency_100_s"] = lat100
        ok, codes = count_calls(nr, 20)
        report["observations"]["calls_100_no_retry"] = {"ok": ok, "errors": len(codes), "n": 20}
        check("C1 tiêm 100%: không request nào thành công", ok == 0 and st == "running",
              f"trạng thái sau start={st}, thành công {ok}/20")
        observed = set(codes)
        check("C2 mã lỗi throttling là RequestLimitExceeded", observed == {EXPECT_CODE},
              f"mã quan sát được={sorted(observed) or 'none'}")

        # Kiểm tra client không retry: mỗi call chỉ gửi đúng một request.
        attempts0, _ = retry_probe(c, sess, "standard", 5, 0)
        report["observations"]["no_retry_attempts"] = attempts0

        # Retry khi vẫn tiêm 100%: C3, C4
        for mode, name in (("standard", "C3"), ("adaptive", "C4")):
            attempts, ok_r = retry_probe(c, sess, mode, 10)
            report["observations"][f"retry_{mode}_attempts"] = attempts
            expect = 1 + MAX_ATTEMPTS
            check(f"{name} retry {mode}, max_attempts={MAX_ATTEMPTS}: mỗi call gửi đúng {expect} request",
                  all(a == expect for a in attempts),
                  f"số request mỗi call={sorted(set(attempts))}, thành công {ok_r}/10")

        # Dừng experiment: C5
        st_stop = stop(fis, eid)
        t0, recovered = time.time(), False
        while time.time() - t0 < 30:
            try:
                nr.describe_instances()
                recovered = True
                break
            except ClientError:
                time.sleep(0.5)
        rec_s = round(time.time() - t0, 2)
        report["observations"]["recovery_after_stop_s"] = rec_s
        check("C5 sau StopExperiment, request thành công trở lại trong 30s",
              recovered and st_stop == "stopped", f"trạng thái sau stop={st_stop}, thành công sau {rec_s}s")

        # Tiêm 50%: C6
        eid2, st2 = start(fis, tid_half)
        running.append(eid2)
        lat50 = first_error_latency(nr)
        report["observations"]["activation_latency_50_s"] = lat50
        # 500 request, đo theo khối 50 để kiểm tra tỷ lệ lỗi có ổn định theo thời gian không.
        blocks, total_err, total_ok = [], 0, 0
        for _ in range(10):
            okb, codesb = count_calls(nr, 50)
            blocks.append(round(len(codesb) / 50, 2))
            total_err += len(codesb)
            total_ok += okb
        frac = total_err / 500
        report["observations"]["calls_50_no_retry"] = {"ok": total_ok, "errors": total_err, "n": 500,
                                                        "error_fraction": round(frac, 3),
                                                        "error_fraction_by_block_of_50": blocks}
        stop(fis, eid2)
        check("C6 tiêm 50%: tỷ lệ lỗi sau khi kích hoạt trong [0.3, 0.7]", 0.3 <= frac <= 0.7,
              f"trạng thái={st2}, lỗi {total_err}/500 = {frac:.2f}, theo khối={blocks}, kích hoạt sau {lat50}s")
    finally:
        for e in running:
            try:
                stop(fis, e)
            except Exception:
                pass
    return report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", default=os.environ.get("AWS_ENDPOINT_URL", "http://iamlag:4566"))
    ap.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
    ap.add_argument("--report-dir", default=str(ROOT / "reports"))
    a = ap.parse_args()
    ctx = Ctx("floci", a.endpoint, a.region, os.environ.get("FLOCI_OPERATOR_ACCESS_KEY_ID", "test"),
              os.environ.get("FLOCI_OPERATOR_SECRET_ACCESS_KEY", "test"))
    try:
        report = run(ctx)
    finally:
        ctx.drain()
        ctx.cleanup()
    rp = Path(a.report_dir) / f"throttle-floci-{time.strftime('%Y%m%d-%H%M%S')}.json"
    rp.parent.mkdir(parents=True, exist_ok=True)
    rp.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    failed = [x for x in report["checks"] if not x["ok"]]
    print(f"\nBáo cáo: {rp}\nTổng: {len(report['checks'])} kiểm tra, {len(failed)} FAIL")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
