#!/bin/bash
# Build and deploy the licensing server image via SSH.
# The container is published on host loopback only; expose it through a
# TLS-terminating reverse proxy. Health is checked after deploy and the
# previous image is kept for rollback.
set -euo pipefail

SERVER_USER="${SERVER_USER:?set SERVER_USER}"
SERVER_HOST="${SERVER_HOST:?set SERVER_HOST}"
SERVER_PATH="${SERVER_PATH:?set SERVER_PATH}"
IMAGE_NAME="${IMAGE_NAME:-licensing-server:0.3.0}"
SSH_PORT="${SSH_PORT:-22}"
CONTAINER_NAME="${CONTAINER_NAME:-licensing-server}"
TAR_FILE="${TAR_FILE:-licensing-server.tar}"
HTTP_PORT="${LICENSE_SERVER_PORT:-6601}"

echo "Building Docker image ${IMAGE_NAME}..."
docker build -t "$IMAGE_NAME" .

echo "Saving Docker image to ${TAR_FILE}..."
docker save "$IMAGE_NAME" > "$TAR_FILE"

ssh -p "$SSH_PORT" "${SERVER_USER}@${SERVER_HOST}" "mkdir -p '${SERVER_PATH}/data' '${SERVER_PATH}/backups'"
scp -P "$SSH_PORT" "$TAR_FILE" "${SERVER_USER}@${SERVER_HOST}:${SERVER_PATH}/"

ssh -p "$SSH_PORT" "${SERVER_USER}@${SERVER_HOST}" bash -s -- \
  "$SERVER_PATH" "$TAR_FILE" "$CONTAINER_NAME" "$IMAGE_NAME" "$HTTP_PORT" <<'REMOTE'
set -euo pipefail
SERVER_PATH="$1"; TAR_FILE="$2"; CONTAINER_NAME="$3"; IMAGE_NAME="$4"; HTTP_PORT="$5"
cd "$SERVER_PATH"
docker load < "$TAR_FILE"
# Keep the previous container definition for rollback.
if docker inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
  docker stop "$CONTAINER_NAME" || true
  docker rename "$CONTAINER_NAME" "${CONTAINER_NAME}-previous" || true
fi
docker run -d \
  --name "$CONTAINER_NAME" \
  --restart unless-stopped \
  --read-only --tmpfs /tmp \
  --security-opt no-new-privileges:true --cap-drop ALL --pids-limit 256 \
  -p "127.0.0.1:${HTTP_PORT}:6601" \
  -e LICENSE_SERVER_HTTP_ADDR=":6601" \
  -e LICENSE_SERVER_STORAGE="sqlite" \
  -e LICENSE_SERVER_STORAGE_SQLITE_PATH="/data/licensing.db" \
  -e LICENSE_SERVER_AUDIT_DB_PATH="/data/audit.db" \
  -e LICENSE_SERVER_ALLOW_INSECURE_HTTP="true" \
  -e LICENSE_SERVER_ALLOW_UNSAFE_HTTP="true" \
  -v "$SERVER_PATH/data:/data" \
  -v "$SERVER_PATH/backups:/backups" \
  "$IMAGE_NAME"
echo "Waiting for health..."
for i in $(seq 1 30); do
  if docker exec "$CONTAINER_NAME" wget -qO- http://127.0.0.1:6601/health >/dev/null 2>&1; then
    echo "Healthy."
    docker rm "${CONTAINER_NAME}-previous" >/dev/null 2>&1 || true
    rm -f "$TAR_FILE"
    exit 0
  fi
  sleep 2
done
echo "Health check failed; rolling back." >&2
docker logs --tail 50 "$CONTAINER_NAME" || true
docker stop "$CONTAINER_NAME" || true
docker rm "$CONTAINER_NAME" || true
if docker inspect "${CONTAINER_NAME}-previous" >/dev/null 2>&1; then
  docker rename "${CONTAINER_NAME}-previous" "$CONTAINER_NAME"
  docker start "$CONTAINER_NAME"
fi
exit 1
REMOTE

rm -f "$TAR_FILE"
echo "Deployment complete: http://127.0.0.1:${HTTP_PORT} on ${SERVER_HOST} (loopback; put a TLS proxy in front)"
