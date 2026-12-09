"""Маршрутизация Москвы как файл в проекте: config/routing.json <-> settings.xrayTemplateConfig.

Хранит только то, что правится руками и не содержит ключей: routing (domainStrategy, balancers,
rules) и burstObservatory. Outbounds (germany-ws/germany-cf/germany-hu/sweden — только через Cloudflare, см. scripts/moscow_hidden_exits.sh) на сервере не трогаются.

  python scripts/routing.py pull    # сервер -> config/routing.json
  python scripts/routing.py diff    # что изменится при apply
  python scripts/routing.py apply   # бэкап БД -> запись -> рестарт x-ui -> проверка; при ошибке откат

Заменяет routing_split_failover.py (тот описывал состояние 11.11 и при повторном запуске удалял
правило звонков auto-2026-11-11-udp-calls).
"""
import difflib, json, os, subprocess, sys

HOST = "root@ENTRY_IP"
HERE = os.path.dirname(os.path.abspath(__file__))
LOCAL = os.path.join(HERE, "..", "config", "routing.json")
KEYS = ("routing", "burstObservatory")

READ = r"""
import json, sqlite3
t = json.loads(sqlite3.connect("/etc/x-ui/x-ui.db").execute(
    "select value from settings where key='xrayTemplateConfig'").fetchone()[0])
print(json.dumps({k: t.get(k) for k in %r}, ensure_ascii=False))
""" % (KEYS,)

APPLY = r"""
set -e
TS=$(date -u +%Y%m%d-%H%M%S); DB=/etc/x-ui/x-ui.db; BAK=$DB.bak-$TS
python3 -c "import sqlite3;s=sqlite3.connect('$DB');d=sqlite3.connect('$BAK');s.backup(d);d.close()"
chmod 600 /etc/x-ui/x-ui.db.bak-*; echo "backup: $BAK"
systemctl stop x-ui
python3 - /root/.routing.json <<'P'
import json, sqlite3, sys
new = json.load(open(sys.argv[1]))
db = sqlite3.connect("/etc/x-ui/x-ui.db")
t = json.loads(db.execute("select value from settings where key='xrayTemplateConfig'").fetchone()[0])
tags = {o.get("tag") for o in t["outbounds"]}
for b in new["routing"].get("balancers", []):
    if b.get("fallbackTag") and b["fallbackTag"] not in tags:
        sys.exit("unknown fallbackTag %s (outbounds: %s)" % (b["fallbackTag"], sorted(tags)))
for r in new["routing"]["rules"]:
    if r.get("outboundTag") and r["outboundTag"] not in tags:
        sys.exit("unknown outboundTag %s" % r["outboundTag"])
t.update(new)
db.execute("update settings set value=? where key='xrayTemplateConfig'", (json.dumps(t, indent=2, ensure_ascii=False),))
db.commit()
P
rm -f /root/.routing.json
systemctl start x-ui
ok=0
for i in $(seq 1 15); do sleep 2; pgrep -x xray-linux-amd6 >/dev/null && ok=1 && break; done
if [ $ok = 1 ] && /usr/local/x-ui/bin/xray-linux-amd64 run -test -c /usr/local/x-ui/bin/config.json >/dev/null 2>&1; then
  echo "x-ui: $(systemctl is-active x-ui), xray running, config OK"
else
  echo "!!! Xray не поднялся — откат на $BAK"
  systemctl stop x-ui; cp "$BAK" $DB; rm -f $DB-wal $DB-shm; systemctl start x-ui; sleep 5
  echo "после отката x-ui: $(systemctl is-active x-ui)"; exit 1
fi
ls -1t /etc/x-ui/x-ui.db.bak-* | tail -n +6 | xargs -r rm
"""


def ssh(cmd, stdin=None):
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", HOST, cmd],
                       input=stdin, capture_output=True, text=True, encoding="utf-8")
    if r.returncode:
        sys.exit(f"ssh failed ({r.returncode}):\n{r.stdout}{r.stderr}")
    return r.stdout


def remote():
    return json.loads(ssh("python3 -", READ))


def dump(d):
    return json.dumps(d, indent=2, ensure_ascii=False) + "\n"


def main():
    sys.stdout.reconfigure(encoding="utf-8")  # консоль Windows (cp1252/cp866) иначе падает на кириллице
    cmd =sys.argv[1] if len(sys.argv) > 1 else "diff"
    if cmd == "pull":
        os.makedirs(os.path.dirname(LOCAL), exist_ok=True)
        open(LOCAL, "w", encoding="utf-8", newline="\n").write(dump(remote()))
        print("saved", os.path.normpath(LOCAL))
        return
    local = json.load(open(LOCAL, encoding="utf-8"))
    diff = list(difflib.unified_diff(dump(remote()).splitlines(), dump(local).splitlines(),
                                     "server", "config/routing.json", lineterm="", n=2))
    if cmd == "diff":
        print("\n".join(diff) or "нет различий")
    elif cmd == "apply":
        if not diff:
            return print("нет различий — ничего не делаю")
        print("\n".join(diff))
        ssh("umask 077; cat > /root/.routing.json", json.dumps(local, ensure_ascii=False))
        print(ssh("bash -s", APPLY))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
