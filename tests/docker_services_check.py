#!/usr/bin/env python3
"""Kiểm thử container thật cho Lambda và RDS qua Floci. Cần docker.sock.

Lambda (runtime python3.12, image public.ecr.aws/lambda/python:3.12 đã được pull trước trên host):
  L1  CreateFunction đạt trạng thái Active
  L2  Invoke đồng bộ: StatusCode 200, không có FunctionError, payload đúng
  L3  Invoke lần hai (container đã khởi động): ghi lại thời gian
  L4  DeleteFunction thành công

RDS (engine postgres 16, image postgres:16-alpine đã được pull trước trên host):
  R1  CreateDBInstance đạt trạng thái available (container PostgreSQL thật được khởi động)
  R2  Kết nối TCP tới endpoint từ container tools thành công
  R3  Đăng nhập đúng mật khẩu và chạy SELECT 1 (driver pg8000, xác thực SCRAM)
  R4  Mật khẩu sai bị từ chối (xác thực thật, không chỉ kiểm tra cổng mở)
  R5  DeleteDBInstance xong thì DBInstanceNotFound

Bảo mật: mật khẩu master được sinh ngẫu nhiên trong bộ nhớ. Không in, không ghi ra file, không đưa vào báo cáo.
Chỉ chạy trên tài khoản giả lập, không có dữ liệu thật."""
import argparse
import io
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parent))
from iam_conformance import Ctx, pol  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
HANDLER_SRC = b'''import json


def handler(event, context):
    return {"ok": True, "echo": event, "runtime": "python"}
'''


def zip_bytes(name, data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    return buf.getvalue()


def lambda_check(c, report, check):
    lam = boto3.client("lambda", endpoint_url=c.endpoint, region_name=c.region,
                       aws_access_key_id=c.op["aws_access_key_id"], aws_secret_access_key=c.op["aws_secret_access_key"],
                       config=Config(read_timeout=900, retries={"max_attempts": 0}))
    iam = c.client("iam")
    role = c.name("lambda-role")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(pol(
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"})))
    c.cleanups.append(lambda: c.rm_role(role))
    role_arn = f"arn:aws:iam::{c.account}:role/{role}"
    fn = c.name("fn")
    t0 = time.monotonic()
    lam.create_function(FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="handler.handler",
                        Code={"ZipFile": zip_bytes("handler.py", HANDLER_SRC)}, Timeout=30, MemorySize=128)
    c.cleanups.append(lambda: lam.delete_function(FunctionName=fn))
    state, t_state = "", None
    while time.monotonic() - t0 < 180:
        state = lam.get_function_configuration(FunctionName=fn).get("State", "")
        if state == "Active":
            t_state = round(time.monotonic() - t0, 2)
            break
        time.sleep(1)
    check("L1 CreateFunction -> Active", state == "Active", f"trạng thái={state}, sau {t_state}s")
    report["observations"]["lambda_create_active_s"] = t_state

    def invoke(payload):
        t = time.monotonic()
        r = lam.invoke(FunctionName=fn, InvocationType="RequestResponse", Payload=json.dumps(payload).encode())
        body = json.loads(r["Payload"].read() or b"null")
        return r, body, round(time.monotonic() - t, 2)

    r1, b1, s1 = invoke({"ping": 1})
    ok2 = (r1.get("StatusCode") == 200 and "FunctionError" not in r1 and isinstance(b1, dict)
           and b1.get("ok") is True and b1.get("echo") == {"ping": 1})
    check("L2 Invoke đồng bộ: 200, không FunctionError, payload đúng",
          ok2, f"StatusCode={r1.get('StatusCode')}, FunctionError={r1.get('FunctionError', 'none')}, "
               f"payload.ok={b1.get('ok') if isinstance(b1, dict) else None}, {s1}s (lần đầu, có khởi động container)")
    report["observations"]["lambda_first_invoke_s"] = s1

    r2, b2, s2 = invoke({"ping": 2})
    ok3 = r2.get("StatusCode") == 200 and isinstance(b2, dict) and b2.get("echo") == {"ping": 2}
    check("L3 Invoke lần 2 (container ấm): 200 và payload đúng", ok3, f"{s2}s")
    report["observations"]["lambda_second_invoke_s"] = s2

    lam.delete_function(FunctionName=fn)
    gone = False
    try:
        lam.get_function_configuration(FunctionName=fn)
    except ClientError as e:
        gone = e.response["Error"]["Code"] in ("ResourceNotFoundException",)
    check("L4 DeleteFunction: hàm không còn tồn tại", gone, "ResourceNotFoundException" if gone else "vẫn tồn tại")


def ensure_pg8000():
    try:
        import pg8000  # noqa: F401
        return True
    except ImportError:
        pass
    target = "/tmp/pgdeps"
    r = subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--target", target, "pg8000"],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        return False
    sys.path.insert(0, target)
    return True


def rds_check(c, report, check):
    rds = boto3.client("rds", endpoint_url=c.endpoint, region_name=c.region,
                       aws_access_key_id=c.op["aws_access_key_id"], aws_secret_access_key=c.op["aws_secret_access_key"],
                       config=Config(read_timeout=900, retries={"max_attempts": 0}))
    db = c.name("db")
    pwd = secrets.token_urlsafe(18)  # Chỉ tồn tại trong bộ nhớ.
    user, dbname = "labadmin", "labdb"
    t0 = time.monotonic()
    rds.create_db_instance(DBInstanceIdentifier=db, DBInstanceClass="db.t3.micro", Engine="postgres",
                           EngineVersion="16", MasterUsername=user, MasterUserPassword=pwd,
                           AllocatedStorage=20, DBName=dbname, PubliclyAccessible=False)
    c.cleanups.append(lambda: rds.delete_db_instance(DBInstanceIdentifier=db, SkipFinalSnapshot=True))
    statuses, status, addr, port = [], "", None, None
    while time.monotonic() - t0 < 900:
        try:
            inst = rds.describe_db_instances(DBInstanceIdentifier=db)["DBInstances"][0]
        except ClientError:
            time.sleep(2)
            continue
        status = inst.get("DBInstanceStatus", "")
        if not statuses or statuses[-1][0] != status:
            statuses.append((status, round(time.monotonic() - t0, 1)))
        if status == "available" and inst.get("Endpoint"):
            addr, port = inst["Endpoint"]["Address"], inst["Endpoint"]["Port"]
            break
        if status in ("failed", "incompatible-parameters", "storage-full"):
            break
        time.sleep(2)
    report["observations"]["rds_status_timeline"] = statuses
    check("R1 CreateDBInstance -> available (container PostgreSQL khởi động)", status == "available",
          f"trạng thái={status}, chuyển trạng thái={statuses}")
    if status != "available":
        return
    report["observations"]["rds_endpoint"] = {"address": addr, "port": port}

    tcp_ok, tcp_err = False, ""
    try:
        with socket.create_connection((addr, port), timeout=5):
            tcp_ok = True
    except OSError as e:
        tcp_err = type(e).__name__
    check("R2 TCP tới endpoint từ container tools mở được", tcp_ok, f"{addr}:{port}" if tcp_ok else f"lỗi {tcp_err}")
    if not tcp_ok:
        return

    if not ensure_pg8000():
        check("R3 đăng nhập và SELECT 1", False, "không cài được driver pg8000 (pip) trong container tools")
        return
    import pg8000.dbapi as pg

    try:
        conn = pg.connect(user=user, password=pwd, host=addr, port=port, database=dbname, timeout=30)
        cur = conn.cursor()
        cur.execute("SELECT 1")
        one = cur.fetchone()[0]
        cur.execute("SELECT version()")
        version = str(cur.fetchone()[0]).split(",")[0]
        conn.close()
        check("R3 đăng nhập đúng mật khẩu và SELECT 1", one == 1, f"kết quả={one}; {version}")
        report["observations"]["rds_server_version"] = version
    except Exception as e:
        check("R3 đăng nhập đúng mật khẩu và SELECT 1", False, f"{type(e).__name__}")

    rejected = False
    try:
        pg.connect(user=user, password=pwd + "x-sai", host=addr, port=port, database=dbname, timeout=15).close()
    except Exception as e:
        msg = str(e).lower()
        rejected = "password" in msg or "authentication" in msg
        detail = "password/authentication failed" if rejected else type(e).__name__
    else:
        detail = "KHÔNG bị từ chối"
    check("R4 mật khẩu sai bị từ chối", rejected, detail)

    rds.delete_db_instance(DBInstanceIdentifier=db, SkipFinalSnapshot=True)
    t1, gone, last = time.monotonic(), False, ""
    while time.monotonic() - t1 < 300:
        try:
            last = rds.describe_db_instances(DBInstanceIdentifier=db)["DBInstances"][0]["DBInstanceStatus"]
        except ClientError as e:
            gone = e.response["Error"]["Code"] == "DBInstanceNotFound"
            break
        time.sleep(2)
    report["observations"]["rds_delete_s"] = round(time.monotonic() - t1, 1)
    check("R5 DeleteDBInstance -> không còn tồn tại", gone, "DBInstanceNotFound" if gone else f"còn trạng thái {last}")


def ecs_check(c, report, check):
    """ECS Fargate: RunTask chạy container thật từ image floci-labs/tools:local, lệnh in ra và thoát 0."""
    ecs = boto3.client("ecs", endpoint_url=c.endpoint, region_name=c.region,
                       aws_access_key_id=c.op["aws_access_key_id"], aws_secret_access_key=c.op["aws_secret_access_key"],
                       config=Config(read_timeout=900, retries={"max_attempts": 0}))
    subnet = c.client("ec2").describe_subnets()["Subnets"][0]["SubnetId"]
    cluster, fam = c.name("ecs-cluster"), c.name("ecs-task")
    ecs.create_cluster(clusterName=cluster)
    c.cleanups.append(lambda: ecs.delete_cluster(cluster=cluster))
    td = ecs.register_task_definition(
        family=fam, networkMode="awsvpc", requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
        containerDefinitions=[{"name": "job", "image": "floci-labs/tools:local", "essential": True,
                               "command": ["python", "-c", "print('ecs-ok')"]}])["taskDefinition"]["taskDefinitionArn"]
    c.cleanups.append(lambda: ecs.deregister_task_definition(taskDefinition=td))
    t0 = time.monotonic()
    run = ecs.run_task(cluster=cluster, taskDefinition=td, launchType="FARGATE", count=1,
                       networkConfiguration={"awsvpcConfiguration": {"subnets": [subnet], "assignPublicIp": "DISABLED"}})
    tasks, failures = run.get("tasks", []), run.get("failures", [])
    check("E1 RunTask được chấp nhận", bool(tasks) and not failures,
          f"tasks={len(tasks)}, failures={len(failures)}")
    if not tasks:
        return
    arn, status, task = tasks[0]["taskArn"], "", {}
    while time.monotonic() - t0 < 600:
        task = ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"][0]
        status = task.get("lastStatus", "")
        if status == "STOPPED":
            break
        time.sleep(2)
    cont = (task.get("containers") or [{}])[0]
    exit_code = cont.get("exitCode")
    check("E2 task chạy container thật và thoát 0", status == "STOPPED" and exit_code == 0,
          f"lastStatus={status}, exitCode={exit_code}, sau {round(time.monotonic() - t0, 1)}s, "
          f"stoppedReason={(task.get('stoppedReason') or '')[:80]}")
    report["observations"]["ecs_runtime_id"] = (cont.get("runtimeId") or "")[:12]


def ec2_check(c, report, check):
    """EC2: RunInstances với AMI ami-alpine (container alpine thật), chờ running rồi terminate."""
    ec2 = c.client("ec2")
    subnet = ec2.describe_subnets()["Subnets"][0]["SubnetId"]
    t0 = time.monotonic()
    r = ec2.run_instances(ImageId="ami-alpine", InstanceType="t2.micro", MinCount=1, MaxCount=1, SubnetId=subnet,
                          TagSpecifications=[{"ResourceType": "instance",
                                              "Tags": [{"Key": "lab", "Value": c.run}]}])
    iid = r["Instances"][0]["InstanceId"]
    report["observations"]["ec2_instance_id"] = iid
    c.cleanups.append(lambda: ec2.terminate_instances(InstanceIds=[iid]))

    def state_of():
        return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["State"]["Name"]

    state = ""
    while time.monotonic() - t0 < 300:
        state = state_of()
        if state in ("running", "terminated", "stopped"):
            break
        time.sleep(2)
    check("C1 RunInstances (ami-alpine) -> running", state == "running",
          f"trạng thái={state} sau {round(time.monotonic() - t0, 1)}s")
    ec2.terminate_instances(InstanceIds=[iid])
    t1, state2 = time.monotonic(), ""
    while time.monotonic() - t1 < 300:
        state2 = state_of()
        if state2 == "terminated":
            break
        time.sleep(2)
    check("C2 TerminateInstances -> terminated", state2 == "terminated", f"trạng thái={state2}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", choices=["lambda", "rds", "ecs", "ec2", "all"], default="all")
    ap.add_argument("--endpoint", default=os.environ.get("AWS_ENDPOINT_URL", "http://iamlag:4566"))
    ap.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
    ap.add_argument("--report-dir", default=str(ROOT / "reports"))
    a = ap.parse_args()
    ctx = Ctx("floci", a.endpoint, a.region, os.environ.get("FLOCI_OPERATOR_ACCESS_KEY_ID", "test"),
              os.environ.get("FLOCI_OPERATOR_SECRET_ACCESS_KEY", "test"))
    report = {"target": "floci", "account": ctx.account, "checks": [], "observations": {},
              "limits": ["Container chạy trên Docker host thật (docker.sock). Image: public.ecr.aws/lambda/python:3.12, postgres:16-alpine.",
                         "Không có AWS sandbox: không đối chiếu được với hành vi AWS thật về thời gian khởi động và mã lỗi."]}

    def check(name, ok, detail):
        report["checks"].append({"check": name, "ok": bool(ok), "detail": detail})
        print(f"{'PASS' if ok else 'FAIL':5} {name}: {detail}", flush=True)

    try:
        if a.only in ("lambda", "all"):
            lambda_check(ctx, report, check)
        if a.only in ("rds", "all"):
            rds_check(ctx, report, check)
        if a.only in ("ecs", "all"):
            ecs_check(ctx, report, check)
        if a.only in ("ec2", "all"):
            ec2_check(ctx, report, check)
    finally:
        ctx.drain()
        ctx.cleanup()
    rp = Path(a.report_dir) / f"docker-services-floci-{time.strftime('%Y%m%d-%H%M%S')}.json"
    rp.parent.mkdir(parents=True, exist_ok=True)
    rp.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    failed = [x for x in report["checks"] if not x["ok"]]
    print(f"\nBáo cáo: {rp}\nTổng: {len(report['checks'])} kiểm tra, {len(failed)} FAIL")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
