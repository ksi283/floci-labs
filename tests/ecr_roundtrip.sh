#!/usr/bin/env bash
# Kiểm thử ECR round trip với registry container thật (floci-aws-ecr-registry).
# Các bước: tạo repository qua API, push vào registry, xác nhận tag qua API ECR, kéo lại và so sánh rootfs layer,
# rồi xóa repository.
# Chạy trên host (cần docker CLI). Không in token. Báo cáo JSON: reports/ecr-roundtrip-<timestamp>.json
#
# Docker chỉ cho phép HTTP không TLS tới 127.0.0.0/8, nên push qua cổng loopback 5100 của registry.
# Đường dẫn repository theo quy ước của Floci: <account>/<region>/<tên repository>.
set -uo pipefail
cd "$(dirname "$0")/.."
ACCT=000000001111
REG=127.0.0.1:5100
REPO="labecr$(date +%s)"
REF="$REG/$ACCT/us-east-1/$REPO:v1"
TS=$(date +%Y%m%d-%H%M%S)
REPORT="reports/ecr-roundtrip-$TS.json"
RESULTS=()

ok()  { RESULTS+=("$1|true|$2"); echo "PASS $1: $2"; }
bad() { RESULTS+=("$1|false|$2"); echo "FAIL $1: $2"; }
api() { docker compose run --rm -T tools python tests/ecr_api.py "$@" 2>/dev/null | grep '^{'; }

# So sánh nội dung bằng danh sách layer rootfs, không so image ID: Docker lưu bản single-platform sau khi push
# nên image ID đổi, nhưng layer phải giống hệt bản gốc.
ORIG_LAYERS=$(docker image inspect alpine:latest --format '{{json .RootFS.Layers}}' 2>/dev/null)
if [ -z "$ORIG_LAYERS" ]; then docker pull alpine:latest >/dev/null 2>&1; ORIG_LAYERS=$(docker image inspect alpine:latest --format '{{json .RootFS.Layers}}'); fi

OUT=$(api create "$REPO")
if echo "$OUT" | grep -q "\"uri\": \"$ACCT.dkr.ecr.us-east-1"; then ok E1 "repository tạo qua API: $REPO"; else bad E1 "create lỗi: $OUT"; fi

if docker tag alpine:latest "$REF" && docker push "$REF" >/dev/null 2>&1; then
  ok E2 "docker push tới registry container thật ($REG)"
else
  bad E2 "push lỗi"
fi

TAGS=$(api tags "$REPO")
if echo "$TAGS" | grep -q '"v1"'; then ok E3 "API ECR liệt kê tag v1 của repository"; else bad E3 "API không thấy tag: $TAGS"; fi

docker rmi "$REF" >/dev/null 2>&1
if docker pull "$REF" >/dev/null 2>&1; then
  PULL_LAYERS=$(docker image inspect "$REF" --format '{{json .RootFS.Layers}}' 2>/dev/null)
  if [ -n "$PULL_LAYERS" ] && [ "$PULL_LAYERS" = "$ORIG_LAYERS" ]; then
    ok E4 "kéo lại từ ECR, rootfs layers khớp bản gốc (image ID đổi vì Docker lưu manifest single-platform)"
  else
    bad E4 "rootfs layers khác bản gốc"
  fi
else
  bad E4 "pull lỗi"
fi

DEL=$(api delete "$REPO")
if echo "$DEL" | grep -q '"deleted": true'; then ok E5 "xóa repository qua API"; else bad E5 "delete lỗi: $DEL"; fi

LIST=$(api list)
if echo "$LIST" | grep -q "\"$REPO\""; then bad E6 "repository vẫn còn trong danh sách"; else ok E6 "repository không còn trong danh sách"; fi

docker rmi "$REF" >/dev/null 2>&1 || true

python3 - "$REPORT" "${RESULTS[@]}" <<'PY'
import json, sys
path, rows = sys.argv[1], sys.argv[2:]
checks = []
for r in rows:
    name, ok, detail = r.split("|", 2)
    checks.append({"check": name, "ok": ok == "true", "detail": detail})
json.dump({"repository": "ecr-roundtrip", "checks": checks}, open(path, "w"), ensure_ascii=False, indent=2)
print(f"báo cáo: {path}")
PY

FAILS=$(printf '%s\n' "${RESULTS[@]}" | grep -c '|false|' || true)
echo "tổng: ${#RESULTS[@]} kiểm tra, $FAILS FAIL"
[ "$FAILS" = "0" ]
