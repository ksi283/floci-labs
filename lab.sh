#!/usr/bin/env bash
# Điều khiển lab bằng Docker. Cách dùng: ./lab.sh <up|bootstrap|rotate|test|throttle|eventual|containers|logs|down|reset>
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
export LOCAL_UID="$(id -u)" LOCAL_GID="$(id -g)"
# Nhóm của Docker socket. autoheal và dockerwatch chạy bằng user của host và chỉ được thêm nhóm này.
export DOCKER_GID="$(stat -c %g /var/run/docker.sock 2>/dev/null || echo 1001)"
mkdir -p secrets reports reports/audit

run_tools() { docker compose run --rm tools "$@"; }

case "${1:-help}" in
  # up: floci và iamlag, sau đó bootstrap IAM, cuối cùng là autoheal và dockerwatch.
  up)         docker compose up -d floci iamlag
              run_tools python scripts/bootstrap_iam.py
              docker compose up -d autoheal dockerwatch ;;
  bootstrap)  docker compose up -d floci iamlag; run_tools python scripts/bootstrap_iam.py ;;
  rotate)     run_tools python scripts/bootstrap_iam.py --rotate ;;
  test)       docker compose up -d floci iamlag
              run_tools python tests/iam_conformance.py --target floci "${@:2}" ;;
  throttle)   docker compose up -d floci iamlag
              run_tools python tests/throttle_check.py "${@:2}" ;;
  eventual)   docker compose up -d floci iamlag
              run_tools python tests/eventual_check.py "${@:2}" ;;
  containers) docker compose up -d floci iamlag
              run_tools python tests/docker_services_check.py "${@:2}"
              ./tests/ecr_roundtrip.sh ;;
  logs)       docker compose logs -f --tail=100 floci iamlag ;;
  down)       docker compose down ;;
  reset)      read -r -p "Xóa volume dữ liệu Floci và credential đã sinh? [y/N] " a
              [[ "$a" == "y" ]] || exit 1
              docker compose down -v; rm -rf secrets/app secrets/platform-admin ;;
  *)          sed -n '2p' "$0"; exit 1 ;;
esac
