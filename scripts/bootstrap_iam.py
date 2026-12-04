#!/usr/bin/env python3
"""Tạo các danh tính IAM dùng cho lab. Có thể chạy lại an toàn (idempotent).

Khi bật IAM enforcement, key test/test là root stand-in và bỏ qua mọi policy, còn key không rõ nguồn gốc bị từ chối.
Vì vậy:
  - test/test chỉ dùng trong script này (vai trò operator), không cấp cho dev hoặc ứng dụng.
  - Dev dùng user platform-admin. Ứng dụng dùng user app-runner, user này AssumeRole vào app-role.

Cách dùng:
  python scripts/bootstrap_iam.py            tạo hoặc kiểm tra các identity
  python scripts/bootstrap_iam.py --rotate   cấp key mới cho cả hai user"""
import argparse, json, os, sys, time, urllib.error, urllib.request
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parent.parent
ENDPOINT = os.environ.get("AWS_ENDPOINT_URL", "http://localhost:4566")
REGION = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
OP_KEY = os.environ.get("FLOCI_OPERATOR_ACCESS_KEY_ID", "test")
OP_SECRET = os.environ.get("FLOCI_OPERATOR_SECRET_ACCESS_KEY", "test")

ADMIN_USER, APP_USER, APP_ROLE = "platform-admin", "app-runner", "app-role"
ADMIN_DIR, APP_DIR = ROOT / "secrets" / "platform-admin", ROOT / "secrets" / "app"

ADMIN_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def client(svc):
    return boto3.client(svc, endpoint_url=ENDPOINT, region_name=REGION,
                        aws_access_key_id=OP_KEY, aws_secret_access_key=OP_SECRET,
                        config=Config(retries={"max_attempts": 2}))


def wait_ready(timeout=90):
    """Chờ Floci nhận request. Lệnh docker compose up -d trả về trước khi emulator sẵn sàng."""
    t0 = time.time()
    while True:
        try:
            urllib.request.urlopen(ENDPOINT, timeout=3)
            return
        except urllib.error.HTTPError:
            return  # Bất kỳ phản hồi HTTP nào đều nghĩa là endpoint đã sẵn sàng.
        except Exception:
            if time.time() - t0 > timeout:
                sys.exit(f"Floci chưa sẵn sàng sau {timeout}s tại {ENDPOINT} (xem: ./lab.sh logs)")
            time.sleep(1)


def ensure_user(iam, name):
    try:
        iam.create_user(UserName=name)
        print(f"  + user {name}")
    except ClientError as e:
        if e.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
        print(f"  = user {name} đã có")


def write_secret(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    os.chmod(path, 0o600)


def ensure_key(iam, user, cred_file: Path, profile: str, rotate: bool):
    """Secret chỉ hiển thị một lần khi tạo. Nếu mất file, phải cấp key mới."""
    keys = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
    if keys and cred_file.exists() and not rotate:
        print(f"  = key của {user} đã có ({cred_file.relative_to(ROOT)})")
        return False
    for k in keys:
        iam.delete_access_key(UserName=user, AccessKeyId=k["AccessKeyId"])
    k = iam.create_access_key(UserName=user)["AccessKey"]
    write_secret(cred_file, f"[{profile}]\naws_access_key_id = {k['AccessKeyId']}\n"
                            f"aws_secret_access_key = {k['SecretAccessKey']}\n")
    print(f"  + key mới cho {user} -> {cred_file.relative_to(ROOT)} (0600)")
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rotate", action="store_true")
    args = ap.parse_args()

    wait_ready()
    iam, sts = client("iam"), client("sts")
    try:
        who = sts.get_caller_identity()
    except Exception as e:
        sys.exit(f"Không kết nối được Floci tại {ENDPOINT}: {e}")
    account = who["Account"]
    if not who["Arn"].endswith(":root"):
        sys.exit(f"Credential operator phải là root stand-in (`test`), đang là {who['Arn']}")
    print(f"Account {account} @ {ENDPOINT}")

    print("[1] platform-admin")
    ensure_user(iam, ADMIN_USER)
    iam.put_user_policy(UserName=ADMIN_USER, PolicyName="platform-admin",
                        PolicyDocument=json.dumps(ADMIN_POLICY))
    ensure_key(iam, ADMIN_USER, ADMIN_DIR / "credentials", "floci-admin", args.rotate)

    print("[2] app-runner")
    role_arn = f"arn:aws:iam::{account}:role/{APP_ROLE}"
    user_arn = f"arn:aws:iam::{account}:user/{APP_USER}"
    ensure_user(iam, APP_USER)
    iam.put_user_policy(UserName=APP_USER, PolicyName="assume-app-role", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": role_arn}]}))
    ensure_key(iam, APP_USER, APP_DIR / "credentials", "app-runner", args.rotate)

    print("[3] app-role")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": user_arn}, "Action": "sts:AssumeRole"}]}
    try:
        iam.create_role(RoleName=APP_ROLE, AssumeRolePolicyDocument=json.dumps(trust),
                        MaxSessionDuration=3600)
        print(f"  + role {APP_ROLE}")
    except ClientError as e:
        if e.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
        iam.update_assume_role_policy(RoleName=APP_ROLE, PolicyDocument=json.dumps(trust))
        print(f"  = role {APP_ROLE} đã có (trust policy được cập nhật)")
    tpl = (ROOT / "policies" / "app-role-policy.json").read_text().replace("${ACCOUNT_ID}", account)
    iam.put_role_policy(RoleName=APP_ROLE, PolicyName="app-least-privilege", PolicyDocument=tpl)

    write_secret(APP_DIR / "config",
                 f"[profile app]\nregion = {REGION}\nrole_arn = {role_arn}\n"
                 f"source_profile = app-runner\nrole_session_name = app\n\n"
                 f"[profile app-runner]\nregion = {REGION}\n")
    write_secret(ADMIN_DIR / "config", f"[profile floci-admin]\nregion = {REGION}\noutput = json\n")

    print("[4] kiểm tra luồng AssumeRole")
    lines = (APP_DIR / "credentials").read_text().splitlines()
    ak, sk = (lines[1].split("=", 1)[1].strip(), lines[2].split("=", 1)[1].strip())
    s = boto3.client("sts", endpoint_url=ENDPOINT, region_name=REGION,
                     aws_access_key_id=ak, aws_secret_access_key=sk)
    # Thay đổi IAM lan truyền có trễ qua iamlag, nên AssumeRole có thể bị từ chối vài giây sau khi cấp quyền.
    # Đoạn này cũng là mẫu retry cho ứng dụng: thử lại trong giới hạn thời gian, không coi lỗi đầu tiên là thất bại.
    deadline = time.time() + 60
    while True:
        try:
            c = s.assume_role(RoleArn=role_arn, RoleSessionName="bootstrap-check")["Credentials"]
            break
        except ClientError as e:
            if time.time() > deadline:
                raise
            print(f"  ... chưa có hiệu lực ({e.response['Error']['Code']}), thử lại sau 2s")
            time.sleep(2)
    s2 = boto3.client("sts", endpoint_url=ENDPOINT, region_name=REGION,
                      aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                      aws_session_token=c["SessionToken"])
    print("  OK:", s2.get_caller_identity()["Arn"])
    print("\nXong. Dev dùng:  source ./env.sh   (profile floci-admin)")


if __name__ == "__main__":
    main()
