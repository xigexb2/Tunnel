#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

if [[ $# != 2 ]]; then
  printf '%s\n' '用法 bash deploy/smoke/database-containers.sh <服务端> <客户端>' >&2
  exit 2
fi

mkdir -p .ignore
work=$(mktemp -d .ignore/database-fixture-XXXXXXXX)
postgres=${work##*/}-postgres
mysql=${work##*/}-mysql
password=$(openssl rand -hex 20)
current=

cleanup() {
  if [[ -n $current ]]; then
    docker rm -f "$current" >/dev/null || true
  fi
  rm -f -- "$work/connection"
  rmdir -- "$work"
}
trap cleanup EXIT

wait_database() {
  local attempt
  for attempt in {1..60}; do
    if docker exec "$current" "$@" >/dev/null 2>&1; then return; fi
    sleep 1
  done
  printf '%s\n' '隔离测试数据库未就绪' >&2
  return 1
}

# 宿主机仅在回环地址取得随机端口，外部数据库归验收进程独占。
docker run --rm -d --name "$postgres" -p 127.0.0.1::5432 \
  -e POSTGRES_USER=smoke -e POSTGRES_DB=tunnel_smoke -e POSTGRES_PASSWORD="$password" \
  "${TUNNEL_SMOKE_POSTGRES_IMAGE:-postgres:16}" >/dev/null
current=$postgres
wait_database pg_isready -h 127.0.0.1 -U smoke -d tunnel_smoke
address=$(docker port "$current" 5432/tcp)
printf 'postgres://smoke:%s@%s/tunnel_smoke\n' "$password" "$address" > "$work/connection"
node deploy/smoke/backup-restore.mjs "$1" "$2" postgres "$work/connection"
docker stop --time 10 "$current" >/dev/null
current=

docker run --rm -d --name "$mysql" -p 127.0.0.1::3306 \
  -e MYSQL_ROOT_PASSWORD="$password" -e MYSQL_DATABASE=tunnel_smoke \
  -e MYSQL_USER=smoke -e MYSQL_PASSWORD="$password" \
  "${TUNNEL_SMOKE_MYSQL_IMAGE:-mysql:8.4}" >/dev/null
current=$mysql
wait_database mysqladmin ping --silent --protocol=tcp -h 127.0.0.1
address=$(docker port "$current" 3306/tcp)
printf 'mysql://smoke:%s@%s/tunnel_smoke\n' "$password" "$address" > "$work/connection"
node deploy/smoke/backup-restore.mjs "$1" "$2" mysql "$work/connection"
docker stop --time 10 "$current" >/dev/null
current=
