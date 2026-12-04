#!/bin/sh
# KageFinder Compose komutları. Kullanım: kf.sh <proje-dizini> <komut>
# Linux, macOS ve WSL içinde aynı betik çalışır; Windows başlatıcısı da bunu çağırır.
set -e
dir=$1
cmd=$2
compose() { docker compose --project-name kagefinder --project-directory "$dir" --file "$dir/compose.yaml" "$@"; }

# Proje adı değişmeden önceki kurulumdan veri taşıma. Yalnızca KAGEFINDER_LEGACY
# verilmişse ve yeni volume henüz yoksa bir kez çalışır.
legacy() {
  old=${KAGEFINDER_LEGACY:-}
  [ -n "$old" ] || return 0
  docker volume inspect "${old}_inventory" >/dev/null 2>&1 || return 0
  docker volume inspect kagefinder_state >/dev/null 2>&1 && return 0
  echo "Eski kurulum bulundu ($old); veriler tasiniyor."
  docker compose --project-name "$old" down >/dev/null 2>&1 || true
  docker volume create kagefinder_state >/dev/null
  docker run --rm --user 0 --entrypoint sh -v "${old}_inventory:/from:ro" -v kagefinder_state:/to kagefinder:latest \
    -c 'cp -a /from/. /to/ && chown -R 65532:65532 /to'
}

case "$cmd" in
  start)
    if [ -z "${KAGEFINDER_COMMIT:-}" ] && command -v git >/dev/null 2>&1; then
      KAGEFINDER_COMMIT=$(git -C "$dir" rev-parse HEAD 2>/dev/null || true)
    fi
    export KAGEFINDER_COMMIT
    compose build
    legacy
    compose up -d
    ;;
  stop) compose stop ;;
  restart) compose restart ;;
  status) compose ps -a ;;
  logs) compose logs --tail 100 ;;
  port) compose port kagefinder 8080 ;;
  *) echo "kullanim: kf.sh <dizin> start|stop|restart|status|logs|port" >&2; exit 2 ;;
esac
