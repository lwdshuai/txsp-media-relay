#!/bin/sh
# Altare / 任意平台的 Go 版 media-relay 启动脚本
#   - 首次运行 go build（如果没有预编译的 bin/media-relay）
#   - 端口适配平台给的 $PORT（业务端口 = $PORT，管理端口 = $PORT+1 或 8600）
#   - 数据落在 DATA_FILE（默认 ./data.json，请确保所在目录持久化）
set -e
cd "$(dirname "$0")" || exit 1

PORT="${PORT:-8601}"
ADMIN="${ADMIN_PORT:-$((PORT + 1))}"
[ "$ADMIN" = "$PORT" ] && ADMIN=$((PORT + 1))

echo "[start] 构建..."
if [ ! -x bin/media-relay ]; then
  go build -o bin/media-relay ./cmd/relay
fi

echo "[start] BIND=0.0.0.0 ADMIN_PORT=$ADMIN RELAY_PORT=$PORT DATA_FILE=${DATA_FILE:-./data.json}"
exec env BIND="${BIND:-0.0.0.0}" ADMIND_PORT="$ADMIN" ADMIN_PORT="$ADMIN" RELAY_PORT="$PORT" DATA_FILE="${DATA_FILE:-./data.json}" ./bin/media-relay
