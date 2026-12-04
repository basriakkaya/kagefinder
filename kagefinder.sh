#!/bin/sh
# KageFinder başlatıcısı (Linux ve macOS). Kullanım: ./kagefinder.sh start
set -e
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "${1:-}" in
  "" | help)
    echo "kagefinder start    Derler, baslatir ve adresi yazar / build, start, print the address"
    echo "kagefinder stop     Verileri koruyarak durdurur  / stop, keep data"
    echo "kagefinder restart  Yeniden baslatir             / restart"
    echo "kagefinder status   Servis durumunu gosterir     / show service state"
    echo "kagefinder logs     Son 100 log satiri           / last 100 log lines"
    echo "kagefinder open     Panel adresini yazar         / print the panel address"
    echo "kagefinder update   Depodan gunceller ve baslatir / pull and restart"
    ;;
  update)
    git -C "$here" pull --ff-only
    sh "$here/scripts/kf.sh" "$here" start
    echo "http://$(sh "$here/scripts/kf.sh" "$here" port)"
    ;;
  start)
    sh "$here/scripts/kf.sh" "$here" start
    echo "http://$(sh "$here/scripts/kf.sh" "$here" port)"
    ;;
  open) echo "http://$(sh "$here/scripts/kf.sh" "$here" port)" ;;
  *) sh "$here/scripts/kf.sh" "$here" "$1" ;;
esac
