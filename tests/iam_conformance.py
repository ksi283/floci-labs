#!/usr/bin/env python3
"""Kiểm thử đối chiếu allow và deny của IAM, chạy trên Floci hoặc AWS.

Cùng một bộ test chạy trên cả hai target. Mọi chỗ khác biệt là khoảng trống của emulator.
Kỳ vọng được viết theo ngữ nghĩa AWS thật, nên FAIL trên Floci nghĩa là Floci khác AWS.

  python tests/iam_conformance.py --target floci
  python tests/iam_conformance.py --target aws --expect-account 123456789012   # chỉ dùng trên sandbox

Mỗi test tự tạo user và policy với tiền tố ngẫu nhiên, rồi tự dọn dẹp. Ngoài kết quả pass hoặc fail, bộ test
còn ghi `propagation_s`: thời gian từ lúc thay đổi IAM đến lúc có hiệu lực. Giá trị này là đầu vào của kiểm thử
eventual consistency. Floci thường gần 0 giây. AWS thật thường vài giây."""
import argparse, json, os, sys, time, urllib.error, urllib.request, uuid
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError",
                "AuthFailure", "InvalidClientTokenId", "InvalidAccessKeyId", "UnrecognizedClientException",
                "SignatureDoesNotMatch", "NotAuthorized"}


class Ctx:
    def __init__(self, target, endpoint, region, op_key, op_secret):
        self.target, self.endpoint, self.region = target, endpoint, region
        self.op = dict(aws_access_key_id=op_key, aws_secret_access_key=op_secret) if op_key else {}
        self.run = "t" + uuid.uuid4().hex[:8]
        self.timeout = 15 if target == "floci" else 120
        self.cleanups = []
        self.account = self.client("sts").get_caller_identity()["Account"]

    def client(self, svc, creds=None):
        kw = dict(region_name=self.region, config=Config(retries={"max_attempts": 1},
                  s3={"addressing_style": "path"} if self.target == "floci" else {}))
        if self.endpoint:
            kw["endpoint_url"] = self.endpoint
        kw.update(creds or self.op)
        return boto3.client(svc, **kw)

    def name(self, s):
        return f"{self.run}-{s}"

    def bucket(self, s):
        b = f"{self.run}-{self.account}-{s}"[:63].lower()
        self.client("s3").create_bucket(Bucket=b)
        self.cleanups.append(lambda: self._rm_bucket(b))
        return b

    def _rm_bucket(self, b):
        s3 = self.client("s3")
        for o in s3.list_objects_v2(Bucket=b).get("Contents", []):
            s3.delete_object(Bucket=b, Key=o["Key"])
        s3.delete_bucket(Bucket=b)

    def user(self, s, policy=None, boundary=None):
        iam, n = self.client("iam"), self.name(s)
        iam.create_user(UserName=n)
        self.cleanups.append(lambda: self._rm_user(n))
        if boundary:
            arn = iam.create_policy(PolicyName=n + "-bnd", PolicyDocument=json.dumps(boundary))["Policy"]["Arn"]
            self.cleanups.append(lambda: iam.delete_policy(PolicyArn=arn))
            iam.put_user_permissions_boundary(UserName=n, PermissionsBoundary=arn)
        if policy:
            iam.put_user_policy(UserName=n, PolicyName="p", PolicyDocument=json.dumps(policy))
        k = iam.create_access_key(UserName=n)["AccessKey"]
        return n, dict(aws_access_key_id=k["AccessKeyId"], aws_secret_access_key=k["SecretAccessKey"]), k["AccessKeyId"]

    def _rm_user(self, n):
        iam = self.client("iam")
        self.drain()  # Áp dụng các mutation đang chờ trước khi liệt kê.
        for k in iam.list_access_keys(UserName=n)["AccessKeyMetadata"]:
            iam.delete_access_key(UserName=n, AccessKeyId=k["AccessKeyId"])
        for p in iam.list_user_policies(UserName=n)["PolicyNames"]:
            iam.delete_user_policy(UserName=n, PolicyName=p)
        try:
            iam.delete_user_permissions_boundary(UserName=n)
        except ClientError:
            pass
        self.drain()  # Chờ lệnh xóa áp xong, nếu không DeleteUser sẽ lỗi DeleteConflict.
        iam.delete_user(UserName=n)

    def drain(self):
        """Chờ hàng đợi trễ IAM của iamlag áp xong. Không làm gì nếu endpoint không phải proxy."""
        if self.target != "floci" or not self.endpoint:
            return
        try:
            urllib.request.urlopen(f"{self.endpoint}/__iamlag/drain?timeout=120", timeout=130).read()
        except Exception:
            pass

    def rm_role(self, rn):
        iam = self.client("iam")
        self.drain()  # Áp dụng các mutation đang chờ trước khi liệt kê.
        for p in iam.list_role_policies(RoleName=rn)["PolicyNames"]:
            iam.delete_role_policy(RoleName=rn, PolicyName=p)
        self.drain()  # Chờ lệnh xóa áp xong, nếu không DeleteRole sẽ lỗi DeleteConflict.
        iam.delete_role(RoleName=rn)

    def cleanup(self):
        for fn in reversed(self.cleanups):
            try:
                fn()
            except Exception:
                pass


def pol(*stmts):
    return {"Version": "2012-10-17", "Statement": list(stmts)}


def allow(action, resource, **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action, resource, **extra):
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


def attempt(fn):
    """Trả về 'ALLOW', 'DENY' hoặc 'ERR:<code>'."""
    try:
        fn()
        return "ALLOW"
    except ClientError as e:
        code = e.response["Error"]["Code"]
        status = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return "DENY" if (code in DENIED_CODES or status == 403) else f"ERR:{code}"


def eventually(ctx, fn, want):
    """Poll đến khi kết quả bằng want. Trả về (observed, seconds) để đo độ trễ lan truyền."""
    t0 = time.time()
    while True:
        r = attempt(fn)
        if r == want or time.time() - t0 > ctx.timeout:
            return r, round(time.time() - t0, 2)
        time.sleep(0.5)


# Các test case
# Mỗi test trả về dict(checks=[(mô tả, kỳ vọng, thực tế)], propagation_s=tùy chọn).

def t01_implicit_deny(c):
    b = c.bucket("b")
    c.client("s3").put_object(Bucket=b, Key="a/x", Body=b"1")
    _, cred, _ = c.user("noperm")
    # User mới tạo có thể cần vài giây mới có hiệu lực trên AWS thật, nên thử lại đến khi ổn định.
    r, _ = eventually(c, lambda: c.client("s3", cred).get_object(Bucket=b, Key="a/x"), "DENY")
    return [("user không policy -> GetObject bị từ chối", "DENY", r)]


def t02_resource_scoped_allow(c):
    b = c.bucket("b")
    s3 = c.client("s3")
    s3.put_object(Bucket=b, Key="a/x", Body=b"1"); s3.put_object(Bucket=b, Key="b/z", Body=b"1")
    _, cred, _ = c.user("scoped", pol(allow("s3:GetObject", f"arn:aws:s3:::{b}/a/*")))
    u = c.client("s3", cred)
    r1, p = eventually(c, lambda: u.get_object(Bucket=b, Key="a/x"), "ALLOW")
    return dict(checks=[
        ("GetObject a/x (được cấp)", "ALLOW", r1),
        ("GetObject b/z (ngoài prefix)", "DENY", attempt(lambda: u.get_object(Bucket=b, Key="b/z"))),
        ("PutObject a/y (không được cấp)", "DENY", attempt(lambda: u.put_object(Bucket=b, Key="a/y", Body=b"1"))),
    ], propagation_s=p)


def t03_explicit_deny_wins(c):
    b = c.bucket("b")
    s3 = c.client("s3"); s3.put_object(Bucket=b, Key="k", Body=b"1")
    _, cred, _ = c.user("xdeny", pol(allow("s3:*", [f"arn:aws:s3:::{b}", f"arn:aws:s3:::{b}/*"]),
                                    deny("s3:DeleteObject", f"arn:aws:s3:::{b}/*")))
    u = c.client("s3", cred)
    r1, _ = eventually(c, lambda: u.get_object(Bucket=b, Key="k"), "ALLOW")
    return [("GetObject (Allow s3:*)", "ALLOW", r1),
            ("DeleteObject (Deny tường minh thắng Allow)", "DENY", attempt(lambda: u.delete_object(Bucket=b, Key="k")))]


def t04_permission_boundary(c):
    b = c.bucket("b")
    s3 = c.client("s3"); s3.put_object(Bucket=b, Key="k", Body=b"1")
    res = [f"arn:aws:s3:::{b}", f"arn:aws:s3:::{b}/*"]
    _, cred, _ = c.user("bnd", pol(allow("s3:*", res)), boundary=pol(allow("s3:GetObject", res)))
    u = c.client("s3", cred)
    r1, _ = eventually(c, lambda: u.get_object(Bucket=b, Key="k"), "ALLOW")
    return [("GetObject (trong boundary)", "ALLOW", r1),
            ("PutObject (policy cho phép nhưng boundary chặn)", "DENY",
             attempt(lambda: u.put_object(Bucket=b, Key="n", Body=b"1")))]


def t05_condition_key_list_prefix(c):
    b = c.bucket("b")
    _, cred, _ = c.user("cond", pol(allow("s3:ListBucket", f"arn:aws:s3:::{b}",
                                         Condition={"StringLike": {"s3:prefix": ["a/*"]}})))
    u = c.client("s3", cred)
    r1, _ = eventually(c, lambda: u.list_objects_v2(Bucket=b, Prefix="a/"), "ALLOW")
    return [("ListBucket Prefix=a/ (khớp Condition)", "ALLOW", r1),
            ("ListBucket Prefix=b/ (không khớp Condition)", "DENY",
             attempt(lambda: u.list_objects_v2(Bucket=b, Prefix="b/")))]


def t06_trust_policy_and_session(c):
    iam, acct = c.client("iam"), c.account
    b = c.bucket("b")
    s3 = c.client("s3"); s3.put_object(Bucket=b, Key="k", Body=b"1")
    ua, ca, _ = c.user("trusted", pol(allow("sts:AssumeRole", "*")))
    ub, cb, _ = c.user("stranger", pol(allow("sts:AssumeRole", "*")))
    rn = c.name("role")
    trust = pol({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{acct}:user/{ua}"}, "Action": "sts:AssumeRole"})
    iam.create_role(RoleName=rn, AssumeRolePolicyDocument=json.dumps(trust))
    c.cleanups.append(lambda: c.rm_role(rn))
    iam.put_role_policy(RoleName=rn, PolicyName="rp",
                        PolicyDocument=json.dumps(pol(allow("s3:GetObject", f"arn:aws:s3:::{b}/*"))))
    arn = f"arn:aws:iam::{acct}:role/{rn}"
    sa, sb = c.client("sts", ca), c.client("sts", cb)
    out = {}

    def assume():
        out["c"] = sa.assume_role(RoleArn=arn, RoleSessionName="sess")["Credentials"]
    r1, p = eventually(c, assume, "ALLOW")
    checks = [("AssumeRole bởi principal được trust", "ALLOW", r1),
              ("AssumeRole bởi principal KHÔNG được trust", "DENY",
               attempt(lambda: sb.assume_role(RoleArn=arn, RoleSessionName="sess")))]
    if "c" in out:
        k = out["c"]
        sess = dict(aws_access_key_id=k["AccessKeyId"], aws_secret_access_key=k["SecretAccessKey"],
                    aws_session_token=k["SessionToken"])
        us = c.client("s3", sess)
        checks += [("Session role: GetObject (role policy cho phép)", "ALLOW", eventually(c, lambda: us.get_object(Bucket=b, Key="k"), "ALLOW")[0]),
                   ("Session role: PutObject (role policy không cho)", "DENY",
                    attempt(lambda: us.put_object(Bucket=b, Key="n", Body=b"1")))]
        # Session policy thu hẹp quyền.
        k2 = sa.assume_role(RoleArn=arn, RoleSessionName="narrow",
                            Policy=json.dumps(pol(allow("s3:ListBucket", "*"))))["Credentials"]
        us2 = c.client("s3", dict(aws_access_key_id=k2["AccessKeyId"], aws_secret_access_key=k2["SecretAccessKey"],
                                  aws_session_token=k2["SessionToken"]))
        checks.append(("Session policy thu hẹp: GetObject bị chặn (giao của role & session policy)", "DENY",
                       attempt(lambda: us2.get_object(Bucket=b, Key="k"))))
    return dict(checks=checks, propagation_s=p)


def t07_presigned_url(c):
    b = c.bucket("b")
    c.client("s3").put_object(Bucket=b, Key="k", Body=b"secret")
    _, cred, _ = c.user("presign")  # Không có quyền nào.
    url = c.client("s3", cred).generate_presigned_url("get_object", Params={"Bucket": b, "Key": "k"}, ExpiresIn=300)

    def fetch():
        try:
            urllib.request.urlopen(url, timeout=10).read()
            return "ALLOW"
        except urllib.error.HTTPError as e:
            return "DENY" if e.code in (400, 401, 403) else f"ERR:{e.code}"
    t0, r = time.time(), fetch()
    while r != "DENY" and time.time() - t0 < c.timeout:
        time.sleep(0.5); r = fetch()
    return [("Presigned GET ký bởi user KHÔNG có quyền -> bị từ chối", "DENY", r)]


def t08_batch_delete(c):
    b = c.bucket("b")
    s3 = c.client("s3")
    for k in ("a/1", "b/1"):
        s3.put_object(Bucket=b, Key=k, Body=b"1")
    _, cred, _ = c.user("batch", pol(allow("s3:DeleteObject", f"arn:aws:s3:::{b}/a/*")))
    u = c.client("s3", cred)
    eventually(c, lambda: u.delete_object(Bucket=b, Key="a/zzz"), "ALLOW")
    try:
        resp = u.delete_objects(Bucket=b, Delete={"Objects": [{"Key": "a/1"}, {"Key": "b/1"}]})
        errs = {e["Key"]: e["Code"] for e in resp.get("Errors", [])}
        deleted = {d["Key"] for d in resp.get("Deleted", [])}
    except ClientError:
        errs, deleted = {"a/1": "x", "b/1": "x"}, set()
    still = {o["Key"] for o in s3.list_objects_v2(Bucket=b).get("Contents", [])}
    return [("DeleteObjects: key ngoài quyền (b/1) KHÔNG được xóa", "DENY", "DENY" if "b/1" in still else "ALLOW"),
            ("DeleteObjects: b/1 báo AccessDenied theo từng key", "AccessDenied", errs.get("b/1", "none"))]


def t09_unknown_and_inactive_key(c):
    fake = dict(aws_access_key_id="AKIA" + "X" * 16, aws_secret_access_key="y" * 40)
    checks = [("Access key không tồn tại bị từ chối", "DENY", attempt(lambda: c.client("s3", fake).list_buckets()))]
    n, cred, kid = c.user("inactive", pol(allow("s3:ListAllMyBuckets", "*")))
    u = c.client("s3", cred)
    r1, _ = eventually(c, lambda: u.list_buckets(), "ALLOW")
    checks.append(("Key active dùng được", "ALLOW", r1))
    c.client("iam").update_access_key(UserName=n, AccessKeyId=kid, Status="Inactive")
    r2, p = eventually(c, lambda: u.list_buckets(), "DENY")
    checks.append(("Key Inactive bị từ chối", "DENY", r2))
    return dict(checks=checks, propagation_s=p)


def t10_revocation_propagation(c):
    """Đo độ trễ thu hồi quyền: sau khi gỡ policy, bao lâu thì không còn truy cập được? (AWS thật: thường vài giây)."""
    b = c.bucket("b")
    c.client("s3").put_object(Bucket=b, Key="k", Body=b"1")
    n, cred, _ = c.user("revoke", pol(allow("s3:GetObject", f"arn:aws:s3:::{b}/*")))
    u = c.client("s3", cred)
    r1, _ = eventually(c, lambda: u.get_object(Bucket=b, Key="k"), "ALLOW")
    c.client("iam").delete_user_policy(UserName=n, PolicyName="p")
    t0 = time.time()
    r2, p = eventually(c, lambda: u.get_object(Bucket=b, Key="k"), "DENY")
    return dict(checks=[("Có quyền trước khi thu hồi", "ALLOW", r1), ("Hết quyền sau khi gỡ policy", "DENY", r2)],
                propagation_s=p, note="propagation_s = độ trễ thu hồi (eventual consistency)")


def t11_sqs_queue_policy(c):
    sqs = c.client("sqs")
    q = sqs.create_queue(QueueName=c.name("q"))["QueueUrl"]
    c.cleanups.append(lambda: sqs.delete_queue(QueueUrl=q))
    n, cred, _ = c.user("sqsu")  # Không có identity policy.
    arn = sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    uarn = f"arn:aws:iam::{c.account}:user/{n}"
    sqs.set_queue_attributes(QueueUrl=q, Attributes={"Policy": json.dumps(pol(
        {"Effect": "Allow", "Principal": {"AWS": uarn}, "Action": "sqs:SendMessage", "Resource": arn}))})
    u = c.client("sqs", cred)
    r1, p = eventually(c, lambda: u.send_message(QueueUrl=q, MessageBody="x"), "ALLOW")
    return dict(checks=[("Same-account: queue policy một mình đủ cho SendMessage", "ALLOW", r1),
                        ("ReceiveMessage không được cấp -> từ chối", "DENY", attempt(lambda: u.receive_message(QueueUrl=q)))],
                propagation_s=p)


# Các test case cho template app-role
TEMPLATE = Path(__file__).resolve().parent.parent / "policies" / "app-role-policy.json"


def app_role_session(c):
    """Tạo role mang đúng template policies/app-role-policy.json (thế ${ACCOUNT_ID} như bootstrap_iam.py),
    AssumeRole vào role đó và trả về credential của session."""
    iam = c.client("iam")
    tag = uuid.uuid4().hex[:6]  # Tên riêng cho mỗi lần gọi, vì context c.run được dùng chung trong cả lần chạy.
    caller, ccred, _ = c.user(f"caller-{tag}", pol(allow("sts:AssumeRole", "*")))
    rn = c.name(f"approle-{tag}")
    trust = pol({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{c.account}:user/{caller}"},
                 "Action": "sts:AssumeRole"})
    iam.create_role(RoleName=rn, AssumeRolePolicyDocument=json.dumps(trust))
    c.cleanups.append(lambda: c.rm_role(rn))
    iam.put_role_policy(RoleName=rn, PolicyName="tpl",
                        PolicyDocument=TEMPLATE.read_text().replace("${ACCOUNT_ID}", c.account))
    arn = f"arn:aws:iam::{c.account}:role/{rn}"
    sts, out = c.client("sts", ccred), {}

    def assume():
        out["c"] = sts.assume_role(RoleArn=arn, RoleSessionName="app")["Credentials"]
    r, _ = eventually(c, assume, "ALLOW")
    if r != "ALLOW":
        raise RuntimeError(f"AssumeRole vào role theo template thất bại: {r}")
    k = out["c"]
    return dict(aws_access_key_id=k["AccessKeyId"], aws_secret_access_key=k["SecretAccessKey"],
                aws_session_token=k["SessionToken"])


def t12_app_role_template_dynamodb(c):
    """Template app-role: DynamoDB chỉ GetItem/PutItem/UpdateItem trên bảng app-*."""
    ddb = c.client("dynamodb")
    good, other = f"app-{c.run}", f"other-{c.run}"
    for t in (good, other):
        ddb.create_table(TableName=t, AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                         KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}], BillingMode="PAY_PER_REQUEST")
        c.cleanups.append(lambda t=t: ddb.delete_table(TableName=t))
    u = c.client("dynamodb", app_role_session(c))
    key = {"pk": {"S": "k"}}
    r1, p = eventually(c, lambda: u.get_item(TableName=good, Key=key), "ALLOW")
    return dict(checks=[
        ("GetItem bảng app-* (được cấp)", "ALLOW", r1),
        ("PutItem bảng app-* (được cấp)", "ALLOW",
         attempt(lambda: u.put_item(TableName=good, Item={**key, "v": {"S": "1"}}))),
        ("GetItem bảng ngoài app-* (không được cấp)", "DENY", attempt(lambda: u.get_item(TableName=other, Key=key))),
        ("DeleteItem bảng app-* (action không có trong template)", "DENY",
         attempt(lambda: u.delete_item(TableName=good, Key=key))),
    ], propagation_s=p)


def t13_app_role_template_secrets(c):
    """Template app-role: đọc secret app/* (GetSecretValue), không đọc secret ngoài prefix, không xóa."""
    sm = c.client("secretsmanager")
    good, other = f"app/{c.run}", f"platform/{c.run}"
    for n in (good, other):
        sm.create_secret(Name=n, SecretString="v")
        c.cleanups.append(lambda n=n: sm.delete_secret(SecretId=n, ForceDeleteWithoutRecovery=True))
    u = c.client("secretsmanager", app_role_session(c))
    r1, p = eventually(c, lambda: u.get_secret_value(SecretId=good), "ALLOW")
    return dict(checks=[
        ("GetSecretValue secret app/* (được cấp)", "ALLOW", r1),
        ("GetSecretValue secret ngoài app/* (không được cấp)", "DENY",
         attempt(lambda: u.get_secret_value(SecretId=other))),
        ("DeleteSecret secret app/* (action không có trong template)", "DENY",
         attempt(lambda: u.delete_secret(SecretId=good, ForceDeleteWithoutRecovery=True))),
    ], propagation_s=p)


TESTS = [t01_implicit_deny, t02_resource_scoped_allow, t03_explicit_deny_wins, t04_permission_boundary,
         t05_condition_key_list_prefix, t06_trust_policy_and_session, t07_presigned_url, t08_batch_delete,
         t09_unknown_and_inactive_key, t10_revocation_propagation, t11_sqs_queue_policy,
         t12_app_role_template_dynamodb, t13_app_role_template_secrets]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=["floci", "aws"], required=True)
    ap.add_argument("--endpoint", default=os.environ.get("AWS_ENDPOINT_URL", "http://localhost:4566"))
    ap.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
    ap.add_argument("--expect-account", help="BẮT BUỘC với --target aws: chặn chạy nhầm tài khoản")
    ap.add_argument("--known-gaps", help="JSON {case_id: ghi chú}: lỗi đã biết, không làm fail gate")
    ap.add_argument("--only", help="chạy các case có chứa chuỗi này")
    ap.add_argument("--report-dir", default=str(Path(__file__).resolve().parent.parent / "reports"))
    a = ap.parse_args()

    if a.target == "floci":
        op_key = os.environ.get("FLOCI_OPERATOR_ACCESS_KEY_ID", "test")
        op_secret = os.environ.get("FLOCI_OPERATOR_SECRET_ACCESS_KEY", "test")
        endpoint = a.endpoint
    else:
        if not a.expect_account:
            sys.exit("--target aws cần --expect-account <12 chữ số> (tài khoản SANDBOX)")
        op_key = op_secret = endpoint = None  # Dùng chuỗi credential mặc định của SDK.
    if a.target == "floci":
        t0 = time.time()
        while True:
            try:
                urllib.request.urlopen(endpoint, timeout=3)
                break
            except urllib.error.HTTPError:
                break
            except Exception:
                if time.time() - t0 > 90:
                    sys.exit(f"Floci chưa sẵn sàng tại {endpoint}")
                time.sleep(1)
    ctx = Ctx(a.target, endpoint, a.region, op_key, op_secret)
    if a.target == "aws" and ctx.account != a.expect_account:
        sys.exit(f"Từ chối: tài khoản hiện tại {ctx.account} != {a.expect_account}")

    gaps = json.loads(Path(a.known_gaps).read_text()) if a.known_gaps else {}
    results, fail = [], 0
    for t in TESTS:
        cid = t.__name__
        if a.only and a.only not in cid:
            continue
        t0 = time.time()
        try:
            out = t(ctx)
            out = out if isinstance(out, dict) else {"checks": out}
            checks = [dict(desc=d, expected=e, observed=o, ok=(e == o)) for d, e, o in out["checks"]]
            ok = all(x["ok"] for x in checks)
            status = "PASS" if ok else ("KNOWN_GAP" if cid in gaps else "FAIL")
            if ok and cid in gaps:
                status = "NOW_PASSING"
            rec = dict(case=cid, status=status, checks=checks, propagation_s=out.get("propagation_s"),
                       note=out.get("note") or gaps.get(cid), seconds=round(time.time() - t0, 2))
        except Exception as e:
            status = "ERROR"
            rec = dict(case=cid, status=status, error=f"{type(e).__name__}: {e}", seconds=round(time.time() - t0, 2))
        fail += status in ("FAIL", "ERROR")
        results.append(rec)
        print(f"{status:12} {cid}" + (f"  (propagation {rec['propagation_s']}s)" if rec.get("propagation_s") is not None else ""))
        for x in rec.get("checks", []):
            if not x["ok"]:
                print(f"             x {x['desc']}: kỳ vọng {x['expected']}, thực tế {x['observed']}")
        if status == "ERROR":
            print("             !", rec["error"][:200])
    ctx.drain()  # Áp dụng các mutation IAM đang chờ trong iamlag trước khi dọn dẹp.
    ctx.cleanup()

    Path(a.report_dir).mkdir(parents=True, exist_ok=True)
    rp = Path(a.report_dir) / f"iam-conformance-{a.target}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    rp.write_text(json.dumps(dict(target=a.target, account=ctx.account, results=results), indent=2, ensure_ascii=False))
    print(f"\nBáo cáo: {rp}\nTổng: {len(results)} case, {fail} FAIL/ERROR")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
