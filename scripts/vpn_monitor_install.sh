#!/usr/bin/env bash
# Ставит/обновляет мониторинг (vpn_monitor.py) на Москве: systemd-сервис + таймер раз в 5 минут.
# Запуск с ПК (Git Bash):  bash scripts/vpn_monitor_install.sh
# Telegram: на сервере в /etc/vpn-monitor.env прописать
#   TG_TOKEN=<токен бота от @BotFather>
#   TG_CHAT=<ваш chat id>
# Посмотреть: journalctl -u vpn-monitor -n 20 --no-pager ; ручной прогон: python3 -I /opt/vpn-monitor/vpn_monitor.py --print
set -euo pipefail
cd "$(dirname "$0")"
MSK=root@ENTRY_IP
SSH="ssh -o BatchMode=yes -o ConnectTimeout=10"
$SSH $MSK 'install -d -m 755 /opt/vpn-monitor && cat > /opt/vpn-monitor/vpn_monitor.py' < vpn_monitor.py
$SSH $MSK 'bash -s' <<'EOF'
set -e
python3 -I -m py_compile /opt/vpn-monitor/vpn_monitor.py
[ -f /etc/vpn-monitor.env ] || { printf 'TG_TOKEN=\nTG_CHAT=\n' > /etc/vpn-monitor.env; chmod 600 /etc/vpn-monitor.env; }
cat > /etc/systemd/system/vpn-monitor.service <<U
[Unit]
Description=VPN cascade health check (alerts to Telegram)
After=network-online.target x-ui.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/vpn-monitor/vpn_monitor.py
TimeoutStartSec=4min
Nice=10
U
cat > /etc/systemd/system/vpn-monitor.timer <<U
[Unit]
Description=VPN cascade health check every 5 minutes
[Timer]
OnCalendar=*:0/5
RandomizedDelaySec=20
[Install]
WantedBy=timers.target
U
systemctl daemon-reload && systemctl enable --now vpn-monitor.timer >/dev/null
python3 -I /opt/vpn-monitor/vpn_monitor.py --print
systemctl list-timers vpn-monitor.timer --no-pager | head -2
EOF
