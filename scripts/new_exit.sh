#!/usr/bin/env bash
# Второй выход каскада на новом VDS (другой хостер, чтобы не зависеть только от Германии).
# Повторяет history/germany_exit.sh, но с параметрами, и сразу подключает выход к Москве.
#
#   bash scripts/new_exit.sh <IP нового сервера> [порт=8880] [tag=ex2]
#
# Требования к серверу: Ubuntu 22.04/24.04, root по ключу ~/.ssh/id_ed25519
# (у хостера при заказе — «добавить SSH-ключ», публичная часть есть в ACCESS.md).
#
# Что делает:
#  1. Xray (тот же бинарник, что в Германии) + вход VLESS + XHTTP + VLESS Encryption без TLS на <порт>,
#     ключи генерируются на самом сервере; BBR; SSH только по ключу; ufw (22 + <порт>).
#  2. Москва: outbound <tag> через `xui.py add-outbound` (бэкап, проверка, откат при ошибке).
#     В балансировщики он НЕ попадает (tag не начинается на gd/germany): это холодный резерв.
#     vpn-monitor начнёт его проверять сам (проверяет все vless-outbounds).
#  3. Как переключиться на него, если Германия умерла: в config/routing.json у балансировщиков
#     exit и calls поставить "fallbackTag": "<tag>" (или в selector), затем `python scripts/routing.py apply`.
#     Важно: весь трафик (TCP и UDP-звонки) должен выходить с ОДНОГО IP, иначе рвутся звонки WhatsApp.
#
# ⚠️ Написан 2026-11-24 по образцу проверенного germany_exit.sh, но целиком ещё не прогонялся
#    (нового сервера пока нет). Первый запуск — смотреть вывод.
set -euo pipefail
cd "$(dirname "$0")"
IP=${1:?usage: new_exit.sh <ip> [port] [tag]}; PORT=${2:-8880}; TAG=${3:-ex2}
NEW=root@$IP; GER=root@OLD_EXIT_IP; MSK=root@ENTRY_IP
SSH="ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new"

echo "===== 1. Xray на $IP"
$SSH $GER 'cat /usr/local/bin/xray' | $SSH $NEW 'mkdir -p /usr/local/etc/xray && cat > /usr/local/bin/xray && chmod 755 /usr/local/bin/xray && /usr/local/bin/xray version | head -1'
CLIENT=$($SSH $NEW "PORT=$PORT bash -s" <<'EOF'
set -e
CFG=/usr/local/etc/xray/config.json; MC=/usr/local/etc/xray/moscow-client.json
if [ ! -f $CFG ]; then
  UUID=$(/usr/local/bin/xray uuid)
  PATHX="/$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  KEYS=$(/usr/local/bin/xray vlessenc)
  DEC=$(echo "$KEYS" | grep -m1 '"decryption"' | sed -E 's/.*"decryption": *"([^"]+)".*/\1/')
  ENC=$(echo "$KEYS" | grep -m1 '"encryption"' | sed -E 's/.*"encryption": *"([^"]+)".*/\1/')
  [ -n "$DEC" ] && [ -n "$ENC" ] || { echo "vlessenc parse failed" >&2; exit 1; }
  cat > $CFG <<J
{
  "log": {"loglevel": "warning", "access": "none"},
  "inbounds": [{
    "tag": "cascade-in", "listen": "0.0.0.0", "port": $PORT, "protocol": "vless",
    "settings": {"clients": [{"id": "$UUID", "email": "moscow"}], "decryption": "$DEC"},
    "streamSettings": {"network": "xhttp", "security": "none",
      "xhttpSettings": {"path": "$PATHX", "mode": "auto"},
      "sockopt": {"tcpKeepAliveIdle": 60, "tcpKeepAliveInterval": 30}}
  }],
  "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
  "routing": {"rules": [{"ip": ["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16"], "outboundTag": "block"}]}
}
J
  printf '{"id":"%s","enc":"%s","path":"%s"}\n' "$UUID" "$ENC" "$PATHX" > $MC
  chmod 600 $CFG $MC
fi
cat > /etc/systemd/system/xray.service <<U
[Unit]
Description=Xray (cascade exit)
After=network-online.target
[Service]
ExecStart=/usr/local/bin/xray run -c /usr/local/etc/xray/config.json
Restart=on-failure
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
U
/usr/local/bin/xray run -test -c $CFG >&2
systemctl daemon-reload && systemctl enable --now xray >&2 && sleep 2
printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' > /etc/sysctl.d/90-bbr.conf; sysctl -q --system
# SSH только по ключу (00- раньше 50-cloud-init, в sshd побеждает первое совпадение)
printf 'PasswordAuthentication no\nPermitRootLogin prohibit-password\nMaxAuthTries 3\n' > /etc/ssh/sshd_config.d/00-hardening.conf
systemctl reload ssh 2>/dev/null || systemctl reload sshd
command -v ufw >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw >&2
ufw allow 22/tcp >/dev/null; ufw allow $PORT/tcp >/dev/null; ufw --force enable >/dev/null
echo "xray: $(systemctl is-active xray), cc: $(sysctl -n net.ipv4.tcp_congestion_control)" >&2
cat $MC
EOF
)

echo "===== 2. Москва: outbound $TAG -> $IP:$PORT"
OB=$(CLIENT="$CLIENT" IP=$IP PORT=$PORT TAG=$TAG python -c "
import json, os, base64
c = json.loads(os.environ['CLIENT'])
ob = {'tag': os.environ['TAG'], 'protocol': 'vless',
      'settings': {'vnext': [{'address': os.environ['IP'], 'port': int(os.environ['PORT']),
                              'users': [{'id': c['id'], 'encryption': c['enc'], 'flow': ''}]}]},
      'streamSettings': {'network': 'xhttp', 'security': 'none',
                         'xhttpSettings': {'path': c['path'], 'mode': 'stream-one'},
                         'sockopt': {'tcpKeepAliveIdle': 60, 'tcpKeepAliveInterval': 30}}}
print(base64.b64encode(json.dumps(ob).encode()).decode())")
$SSH $MSK "python3 - add-outbound $OB" < xui.py

echo "===== 3. Проверка с Москвы (через новый outbound)"
$SSH $MSK 'python3 -I /opt/vpn-monitor/vpn_monitor.py --print' | grep -E "путь"
echo "Готово. В балансировщики $TAG не включён — см. шаг 3 в шапке скрипта."
