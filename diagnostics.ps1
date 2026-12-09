# Collects current state and logs from all VPN servers into state\logs\diag_<date>.txt
# Usage (PowerShell): powershell -ExecutionPolicy Bypass -File .\diagnostics.ps1
#
# PowerShell 5.1 appends CRLF when piping text to ssh, so every remote script is fed through
# `tr -d '\r' | bash -s` (without it the last line ran as "head\r" and failed), and text goes out as
# UTF-8 without BOM (the 5.1 default turned Cyrillic into '?' and put a BOM before the first command).
$OutputEncoding = New-Object System.Text.UTF8Encoding $false

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path $root ("state\logs\diag_" + (Get-Date -Format "yyyyMMdd-HHmm") + ".txt")
New-Item -ItemType Directory -Force (Split-Path $out) | Out-Null

$common = @'
echo "== $(hostname) $(date -u '+%F %T UTC') kernel $(uname -r) up $(uptime -p)"
[ -f /var/run/reboot-required ] && echo "  !! reboot required (new kernel/libc installed)"
echo "-- load/mem/disk"; cat /proc/loadavg; free -m | awk '/Mem:/{print "  mem total "$2"MB avail "$7"MB"}'; df -h / | awk 'NR==2{print "  disk / used "$5", free "$4}'
echo "-- listeners"; ss -tulpnH | awk '$5 !~ /^(127\.|\[::1\])/ {print "  "$1, $5, $7}' | sed -E 's/users:\(\("([^"]+)".*/\1/' | grep -vE ':[3-6][0-9]{4} xray| openflux$' | sort -u
echo "-- certificates"; for c in /etc/letsencrypt/live/*/cert.pem; do [ -f "$c" ] && echo "  $(basename $(dirname $c)) $(openssl x509 -in $c -noout -enddate)"; done 2>/dev/null
'@

$xui = @'
echo "-- services"; for s in x-ui family-sub vpn-monitor.timer docker fail2ban; do systemctl cat $s >/dev/null 2>&1 || continue; printf '  %-18s %s\n' $s "$(systemctl is-active $s 2>/dev/null)"; done
echo "-- xray config test"; /usr/local/x-ui/bin/xray-linux-amd64 run -test -c /usr/local/x-ui/bin/config.json 2>&1 | tail -1
echo "-- clients"; python3 - <<'EOF'
import sqlite3, time
db = sqlite3.connect("/etc/x-ui/x-ui.db")
f = lambda t: time.strftime("%m-%d %H:%M", time.gmtime(t / 1000)) if t else "-"
for e, u, d, lo in db.execute("select email,up,down,last_online from client_traffics order by email"):
    dev = [m for (m,) in db.execute("select h.device_model from client_hwids h join clients c on c.sub_id=h.sub_id where c.email=?", (e,))]
    print(f"  {e:13} {(u+d)/1e6:9.1f}MB  last={f(lo)}  devices={dev}")
for r, p, en in db.execute("select remark,port,enable from inbounds order by id"):
    print(f"  inbound :{p:<5} enable={en} {r}")
EOF
echo "-- x-ui journal (warnings, 24h)"; journalctl -u x-ui --since "-24h" --no-pager -p warning | tail -n 30
echo "-- 3xui.log (last 30)"; tail -n 30 /var/log/x-ui/3xui.log
if systemctl list-unit-files family-sub.service >/dev/null 2>&1; then
  echo "-- family-sub journal (last 20)"; journalctl -u family-sub -n 20 --no-pager -o cat
  echo "-- monitor (last 5 runs)"; journalctl -u vpn-monitor -n 30 --no-pager -o cat | grep -E '^(сервис|VPN|🔴|🟢|telegram)' | tail -n 8
fi
echo "-- connected client IPs (top)"; ss -tnH state established '( sport = :80 or sport = :8080 or sport = :8880 or sport = :443 )' | awk '{print $4}' | sed -E 's/\[::ffff:([0-9.]+)\]/\1/; s/:[0-9]+$//' | sort | uniq -c | sort -rn | head
'@

$germany = @'
echo "-- services"; for s in xray nginx mysql docker fail2ban $(systemctl list-units --plain --no-legend 'openflux-*' | awk '{print $1}'); do systemctl cat $s >/dev/null 2>&1 || continue; printf '  %-12s %s\n' $s "$(systemctl is-active $s 2>/dev/null)"; done
docker ps --format '  container {{.Names}} {{.Status}}' 2>/dev/null
echo "-- xray config test"; /usr/local/bin/xray run -test -c /usr/local/etc/xray/config.json 2>&1 | tail -1
echo "-- xray journal (24h)"; journalctl -u xray --since "-24h" --no-pager -o cat | tail -n 15
echo "-- connections from Moscow (cascade)"; for p in 8880 2087; do echo "  :$p $(ss -tnH state established "( sport = :$p )" | wc -l)"; done
echo "  via Cloudflare (127.0.0.1:10880) $(ss -tnH state established '( sport = :10880 )' | wc -l)"
echo "-- nginx errors (last 10)"; tail -n 10 /var/log/nginx/error.log
'@

$hosts = [ordered]@{
    "ENTRY_IP (Moscow, entry)" = $common + "`n" + $xui
    "OLD_EXIT_IP (Germany, exit)"  = $common + "`n" + $germany
    "RESERVE_IP (Sweden, spare)" = $common + "`n" + $xui
}
foreach ($h in $hosts.Keys) {
    "`n################ $h ################" | Out-File -FilePath $out -Append -Encoding utf8
    $ip = $h.Split(" ")[0]
    $hosts[$h] | ssh -o BatchMode=yes -o ConnectTimeout=10 "root@$ip" "tr -d '\r' | sed '1s/^\xEF\xBB\xBF//' | bash -s" 2>&1 | Out-File -FilePath $out -Append -Encoding utf8
}
Write-Host "Saved: $out"
