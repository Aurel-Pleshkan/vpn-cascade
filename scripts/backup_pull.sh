#!/usr/bin/env bash
# Забирает с серверов на ПК всё, без чего каскад не восстановить, в backups/<дата>/<сервер>.tar.gz.
# Хранит последние 8 наборов. Запуск (Git Bash): bash scripts/backup_pull.sh
# Еженедельно запускается планировщиком Windows (задача «VPN-cascade backup», см. README).
#
# ⚠️ В архивах ВСЕ ключи (БД 3x-ui, конфиг Xray Германии, секрет подписок, ключ OpenFlux,
#    токен Telegram). Папку backups/ не пересылать, не класть в облако/гит.
set -uo pipefail
cd "$(dirname "$0")/.."
DST="backups/$(date +%Y%m%d-%H%M)"
mkdir -p "$DST"
SSH="ssh -o BatchMode=yes -o ConnectTimeout=15"
fail=0

# БД x-ui в режиме WAL: простой cp неполный, поэтому копия через SQLite backup API во временный файл.
XUI='D=$(mktemp -d); trap "rm -rf $D" EXIT
python3 -c "import sqlite3;s=sqlite3.connect(\"/etc/x-ui/x-ui.db\");d=sqlite3.connect(\"$D/x-ui.db\");s.backup(d);d.close()"
cp -p /usr/local/x-ui/bin/config.json $D/xray-live-config.json'

pull() {  # pull <имя> <host> <remote-скрипт, кладёт файлы в $D и печатает tar в stdout>
  if $SSH "root@$2" "bash -s" > "$DST/$1.tar.gz" 2> "$DST/$1.err" <<<"$3"; then
    rm -f "$DST/$1.err"; echo "  $1: $(du -h "$DST/$1.tar.gz" | cut -f1)"
  else
    echo "  $1: ОШИБКА, см. $DST/$1.err"; fail=1
  fi
}

echo "== $DST"
pull moscow ENTRY_IP "$XUI
tar --ignore-failed-read -czf - -C \$D . -C / etc/family-sub.env etc/family-sub opt/family-sub/family_sub.py \
  etc/systemd/system/family-sub.service etc/systemd/system/family-sub.service.d \
  etc/vpn-monitor.env opt/vpn-monitor etc/systemd/system/vpn-monitor.service etc/systemd/system/vpn-monitor.timer \
  etc/ufw/user.rules etc/ufw/user6.rules \
  etc/ssh/sshd_config.d etc/fail2ban/jail.d etc/sysctl.d/90-bbr.conf 2>/dev/null"
# openflux-* раскрывает shell на сервере, поэтому сначала cd /
pull germany OLD_EXIT_IP "cd / && tar --ignore-failed-read -czf - -C / usr/local/etc/xray etc/systemd/system/xray.service \
  etc/nginx/sites-available/cdn.example.org etc/nginx/family-sub.crt etc/letsencrypt/renewal \
  etc/openflux-* etc/systemd/system/openflux-*.service etc/ufw/user.rules etc/ufw/user6.rules \
  etc/ssh/sshd_config.d 2>/dev/null"
pull sweden RESERVE_IP "$XUI
tar --ignore-failed-read -czf - -C \$D . -C / root/.sweden-cf.json etc/letsencrypt/renewal \
  etc/ufw/user.rules etc/ufw/user6.rules 2>/dev/null"

# проверка, что архивы не пустые и читаются
for f in "$DST"/*.tar.gz; do tar -tzf "$f" >/dev/null 2>&1 || { echo "  битый архив: $f"; fail=1; }; done
ls -1d backups/2* 2>/dev/null | sort | head -n -8 | xargs -r rm -rf
echo "наборов в backups/: $(ls -1d backups/2* | wc -l)"
exit $fail
