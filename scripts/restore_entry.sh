#!/usr/bin/env bash
# Восстановление входа (Москва) на чистой Ubuntu 24.04/26.04 из бэкапа backups/<дата>/moscow.tar.gz.
# Запуск (с ПК, Git Bash), когда root-вход по ключу уже работает:
#   bash scripts/restore_entry.sh backups/20261125-2125/moscow.tar.gz [IP]
# Скрипт заливает бэкап и этот же сценарий на сервер и запускает его там через systemd-run,
# чтобы восстановление доработало, даже если SSH оборвётся. Журнал: /root/restore.log на сервере.
# Ссылки родственников не меняются: IP, ключи входов, пути и subId — из той же БД 3x-ui.
set -euo pipefail

if [ "${1:-}" != "--remote" ]; then
  TAR=${1:?usage: restore_entry.sh <moscow.tar.gz> [ip]}; IP=${2:-ENTRY_IP}
  # SSH_EXTRA="-J root@OLD_EXIT_IP" — если напрямую Москва не пускает
  SSH="ssh -o BatchMode=yes -o ConnectTimeout=25 ${SSH_EXTRA:-} root@$IP"
  $SSH 'umask 077; mkdir -p /root/restore; cat > /root/restore/moscow.tar.gz' < "$TAR"
  $SSH 'cat > /root/restore/restore.sh; chmod 700 /root/restore/restore.sh' < "$0"
  $SSH 'systemctl reset-failed restore 2>/dev/null; systemd-run --unit=restore --property=TimeoutStartSec=30min /root/restore/restore.sh --remote >/dev/null && echo "запущено: journalctl -u restore / tail -f /root/restore.log"'
  exit 0
fi

# ---------- на сервере ----------
exec >>/root/restore.log 2>&1
echo "===== restore $(date -u '+%F %T UTC') ====="
B=/root/restore/b; rm -rf $B; mkdir -p $B; tar -xzf /root/restore/moscow.tar.gz -C $B

echo "--- ssh / bbr / journald"
install -m 644 $B/etc/ssh/sshd_config.d/00-hardening.conf /etc/ssh/sshd_config.d/00-hardening.conf
for f in /etc/ssh/sshd_config.d/*.conf; do grep -q "^Match User root" "$f" && mv "$f" "/root/$(basename $f).disabled" && echo "disabled $f"; done
sshd -t && systemctl reload ssh || systemctl reload sshd || true
install -m 644 $B/etc/sysctl.d/90-bbr.conf /etc/sysctl.d/90-bbr.conf; sysctl --system >/dev/null
mkdir -p /etc/systemd/journald.conf.d; printf "[Journal]\nSystemMaxUse=200M\n" > /etc/systemd/journald.conf.d/size.conf; systemctl restart systemd-journald

echo "--- packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null; apt-get install -y -q fail2ban sqlite3 curl unzip ufw >/dev/null
install -m 644 $B/etc/fail2ban/jail.d/sshd.local /etc/fail2ban/jail.d/sshd.local; systemctl enable --now fail2ban >/dev/null 2>&1; systemctl restart fail2ban

echo "--- ufw (входы 80/8080/8880, подписка 2098 только для Германии)"
ufw default deny incoming >/dev/null; ufw default allow outgoing >/dev/null
for p in 22 80 8080 8880; do ufw allow $p/tcp >/dev/null; done
ufw allow from OLD_EXIT_IP to any port 2098 proto tcp >/dev/null
ufw --force enable

echo "--- 3x-ui v3.11.0"
curl -fsSL --retry 3 -m 60 -o /root/restore/3xui-install.sh https://raw.githubusercontent.com/MHSanaei/3x-ui/v3.11.0/install.sh
XUI_NONINTERACTIVE=1 XUI_SSL_MODE=none XUI_ENABLE_FAIL2BAN=false XUI_PANEL_PORT=PANEL_PORT XUI_WEB_BASE_PATH=PANEL_PATH \
  bash /root/restore/3xui-install.sh v3.11.0 </dev/null >/root/restore/3xui-install.log 2>&1 || { echo "3x-ui install FAILED"; tail -20 /root/restore/3xui-install.log; exit 1; }
systemctl stop x-ui
mv /etc/x-ui/x-ui.db /root/restore/x-ui.db.fresh 2>/dev/null || true; rm -f /etc/x-ui/x-ui.db-wal /etc/x-ui/x-ui.db-shm
install -m 600 $B/x-ui.db /etc/x-ui/x-ui.db
systemctl start x-ui; sleep 6
echo "x-ui: $(systemctl is-active x-ui)"
/usr/local/x-ui/bin/xray-linux-amd64 run -test -c /usr/local/x-ui/bin/config.json 2>&1 | tail -1

echo "--- family-sub"
install -d -m 755 /opt/family-sub; install -m 644 $B/opt/family-sub/family_sub.py /opt/family-sub/family_sub.py
install -m 600 $B/etc/family-sub.env /etc/family-sub.env
install -d -m 700 /etc/family-sub; install -m 600 $B/etc/family-sub/tls.crt $B/etc/family-sub/tls.key /etc/family-sub/
install -m 644 $B/etc/systemd/system/family-sub.service /etc/systemd/system/family-sub.service
install -d /etc/systemd/system/family-sub.service.d; install -m 644 $B/etc/systemd/system/family-sub.service.d/tls.conf /etc/systemd/system/family-sub.service.d/tls.conf

echo "--- vpn-monitor"
install -d -m 755 /opt/vpn-monitor; install -m 644 $B/opt/vpn-monitor/vpn_monitor.py /opt/vpn-monitor/vpn_monitor.py
install -m 600 $B/etc/vpn-monitor.env /etc/vpn-monitor.env
install -m 644 $B/etc/systemd/system/vpn-monitor.service $B/etc/systemd/system/vpn-monitor.timer /etc/systemd/system/

systemctl daemon-reload
systemctl enable --now family-sub >/dev/null 2>&1
systemctl enable --now vpn-monitor.timer >/dev/null 2>&1

echo "--- итог"
for s in ssh fail2ban x-ui family-sub vpn-monitor.timer; do printf '  %-18s %s\n' $s "$(systemctl is-active $s)"; done
ss -tlnH | awk '{print "  listen", $4}' | grep -E ':(80|8080|8880|2096|2098|PANEL_PORT)$'
rm -rf $B
echo "===== done $(date -u '+%F %T UTC') ====="
