# Nạp file này để dùng profile floci-admin (secrets/platform-admin) với lab: source ./env.sh
# Không dùng key test/test: đó là root stand-in, bỏ qua mọi policy.
_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
export AWS_ENDPOINT_URL="http://localhost:4566"
export AWS_DEFAULT_REGION="us-east-1"
export AWS_SHARED_CREDENTIALS_FILE="$_dir/secrets/platform-admin/credentials"
export AWS_CONFIG_FILE="$_dir/secrets/platform-admin/config"
export AWS_PROFILE="floci-admin"
unset _dir
