#!/usr/bin/env python3
"""Phần API của kiểm thử ECR round trip, được tests/ecr_roundtrip.sh gọi. Kết quả in ra stdout dạng JSON.
Không bao giờ in token xác thực.

  python tests/ecr_api.py create <repo>   -> {"uri": "..."}
  python tests/ecr_api.py tags <repo>     -> {"tags": [...]}
  python tests/ecr_api.py list            -> {"repositories": [...]}
  python tests/ecr_api.py delete <repo>   -> {"deleted": true|false}"""
import json
import os
import sys

import boto3
from botocore.config import Config

ENDPOINT = os.environ.get("AWS_ENDPOINT_URL", "http://floci:4566")
REGION = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
ecr = boto3.client("ecr", endpoint_url=ENDPOINT, region_name=REGION,
                   aws_access_key_id=os.environ.get("FLOCI_OPERATOR_ACCESS_KEY_ID", "test"),
                   aws_secret_access_key=os.environ.get("FLOCI_OPERATOR_SECRET_ACCESS_KEY", "test"),
                   config=Config(retries={"max_attempts": 0}))


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "create":
        r = ecr.create_repository(repositoryName=argv[2])["repository"]
        out = {"uri": r["repositoryUri"]}
    elif cmd == "tags":
        tags = []
        for d in ecr.describe_images(repositoryName=argv[2]).get("imageDetails", []):
            tags.extend(d.get("imageTags", []))
        out = {"tags": sorted(tags)}
    elif cmd == "list":
        out = {"repositories": [r["repositoryName"] for r in ecr.describe_repositories()["repositories"]]}
    elif cmd == "delete":
        try:
            ecr.delete_repository(repositoryName=argv[2], force=True)
            out = {"deleted": True}
        except ecr.exceptions.RepositoryNotFoundException:
            out = {"deleted": False}
    else:
        print(__doc__)
        return 2
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
