#!/usr/bin/env bash
# Ставит zapret2 (только blockcheck2, без службы обхода и без правил фаервола) и bc_watch на сервер.
# Запуск с ПК (Git Bash), из корня VPN-cascade:
#   bash scripts/blockcheck/bc_install.sh <host> <targets.conf> [--timer]
#     --timer  ежедневный прогон в ~04:30 МСК и сообщения об изменениях в Telegram через vpn-monitor
# Нужны рядом (скачиваются с GitHub на ПК, сервер из РФ может туда не достать):
#   $BC_DIST/zapret2-v1.0.8.tar.gz   https://github.com/bol-van/zapret2/releases
#   $BC_DIST/curl                    статический curl с HTTP3: https://github.com/stunnel/static-curl/releases
# blockcheck2 на время каждого теста ставит свою таблицу nftables только на IP проверяемой цели и убирает её
# после. Боевой трафик (телефоны, Hysteria2 к выходу) это не трогает, пока выход не в списке целей.
set -euo pipefail
HOST=$1 TARGETS=$(realpath "$2") TIMER=${3:-}
cd "$(dirname "$0")"
BC_DIST=${BC_DIST:?укажите BC_DIST — папку с zapret2-v1.0.8.tar.gz и curl}
ZVER=zapret2-v1.0.8
SSH="ssh -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 root@$HOST"

$SSH 'mkdir -p /root/bc-dist /etc/bc-watch /opt/bc-watch /var/lib/bc-watch'
$SSH "cat > /root/bc-dist/$ZVER.tar.gz" < "$BC_DIST/$ZVER.tar.gz"
$SSH 'cat > /root/bc-dist/curl' < "$BC_DIST/curl"
tar cf - vpnwatch | $SSH 'rm -rf /root/bc-dist/vpnwatch && tar xf - -C /root/bc-dist'
$SSH 'cat > /opt/bc-watch/bc_watch.sh && chmod 755 /opt/bc-watch/bc_watch.sh' < bc_watch.sh
$SSH 'cat > /etc/bc-watch/targets.conf' < "$TARGETS"

$SSH "ZVER=$ZVER TIMER='$TIMER' bash -s" <<'EOF'
set -e
cd /root/bc-dist
rm -rf /opt/zapret2.new && mkdir /opt/zapret2.new
tar xzf $ZVER.tar.gz -C /opt/zapret2.new --strip-components=1
rm -rf /opt/zapret2 && mv /opt/zapret2.new /opt/zapret2
/opt/zapret2/install_bin.sh > /root/bc-dist/install_bin.log 2>&1 || { cat /root/bc-dist/install_bin.log; exit 1; }
install -m 755 curl /opt/zapret2/curl
cp -r vpnwatch /opt/zapret2/blockcheck2.d/vpnwatch
/opt/zapret2/nfq2/nfqws2 --version 2>&1 | head -1
/opt/zapret2/curl -V | head -1
/opt/zapret2/curl -V | grep -q HTTP3 && echo "curl: HTTP3 есть" || echo "curl: HTTP3 НЕТ"
command -v nc >/dev/null || command -v ncat >/dev/null || echo "ВНИМАНИЕ: нет nc/ncat, проверки портов не будет"

if [ ! -f /etc/bc-watch/bc-watch.env ]; then
	cat > /etc/bc-watch/bc-watch.env <<E
# НЕ добавлять в targets.conf боевой выход и сам вход
EXCLUDE_IPS="EXIT_IP ENTRY_IP"
HOST_LABEL="$(hostname)"
NOTIFY=0
E
fi
if [ "$TIMER" = --timer ]; then
	sed -i 's/^NOTIFY=.*/NOTIFY=1/' /etc/bc-watch/bc-watch.env
	install -d -m 700 /var/lib/vpn-monitor/outbox
	cat > /etc/systemd/system/bc-watch.service <<U
[Unit]
Description=TSPU recon with blockcheck2 (changes go to Telegram via vpn-monitor outbox)
After=network-online.target
[Service]
Type=oneshot
ExecStart=/opt/bc-watch/bc_watch.sh
TimeoutStartSec=3h
Nice=15
IOSchedulingClass=idle
U
	cat > /etc/systemd/system/bc-watch.timer <<U
[Unit]
Description=TSPU recon with blockcheck2, daily
[Timer]
OnCalendar=*-*-* 04:20 Europe/Moscow
RandomizedDelaySec=20min
Persistent=true
[Install]
WantedBy=timers.target
U
	systemctl daemon-reload
	systemctl enable --now bc-watch.timer >/dev/null
	systemctl list-timers bc-watch.timer --no-pager | head -2
fi
cat /etc/bc-watch/bc-watch.env
EOF
