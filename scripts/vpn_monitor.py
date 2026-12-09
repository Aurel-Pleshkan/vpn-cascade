"""Мониторинг каскада. Работает на входе (ENTRY_IP) по таймеру systemd (vpn-monitor.timer, раз в 5 минут).

Проверяет:
  - каждый путь к выходу из боевого конфига Xray (nl-hy2 — Hysteria2, nl-reality — запасной): отдельный
    временный Xray с socks-входом на каждый outbound, запрос generate_204 через него;
  - сервисы x-ui и family-sub;
  - цепочку https-подписок: https://cdn.example.org/<secret>/... -> Cloudflare -> nginx выхода -> TLS -> вход;
  - свободное место на диске входа.
Пишет в Telegram только при смене состояния: «сломалось» (2 проверки подряд) и «починилось».
Telegram из РФ заблокирован, поэтому сообщение уходит через первый живой путь к выходу.
Не отправилось — «сломалось/починилось» не засчитывается и повторяется при следующей проверке.
Запасные пути (reality: TCP, ТСПУ его периодически душит) — тревога только после 30 минут подряд.
Почтовый ящик /var/lib/vpn-monitor/outbox/*.txt: чужие сообщения (например, bc-watch — разведка ТСПУ
через blockcheck2) отправляются тем же путём и удаляются после отправки.

/etc/vpn-monitor.env (600):  TG_TOKEN=...  TG_CHAT=...
Без TG_TOKEN только пишет в журнал:  journalctl -u vpn-monitor
Ручной запуск:  python3 -I /opt/vpn-monitor/vpn_monitor.py --print
"""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.parse, urllib.request

XRAY = "/usr/local/x-ui/bin/xray-linux-amd64"
LIVE = "/usr/local/x-ui/bin/config.json"
STATE = "/var/lib/vpn-monitor/state.json"
OUTBOX = "/var/lib/vpn-monitor/outbox"
PROBE = "https://www.gstatic.com/generate_204"
BASE_PORT = 11100
FAILS_TO_ALERT = 2
FAILS_TO_ALERT_RESERVE = 6  # nl-reality мигает по ночам — не шуметь
DISK_MIN_FREE = 0.10


def env(name, default=""):
    try:
        for line in open("/etc/vpn-monitor.env"):
            k, _, v = line.strip().partition("=")
            if k == name:
                return v
    except FileNotFoundError:
        pass
    return os.environ.get(name, default)


def curl(url, socks=None, timeout=15):
    cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", str(timeout), url]
    if socks:
        cmd[1:1] = ["--socks5-hostname", f"127.0.0.1:{socks}"]
    return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()


def check_paths():
    live = json.load(open(LIVE))
    outs = [o for o in live["outbounds"] if o.get("protocol") in ("vless", "hysteria") and o.get("tag")]
    cfg = {"log": {"loglevel": "none"},
           "inbounds": [{"tag": "in-" + o["tag"], "listen": "127.0.0.1", "port": BASE_PORT + i, "protocol": "socks"}
                        for i, o in enumerate(outs)],
           "outbounds": outs,
           "routing": {"rules": [{"type": "field", "inboundTag": ["in-" + o["tag"]], "outboundTag": o["tag"]}
                                 for o in outs]}}
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    xp = subprocess.Popen([XRAY, "run", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    res = {}
    try:
        time.sleep(2)
        for i, o in enumerate(outs):
            ok = curl(PROBE, BASE_PORT + i) == "204" or curl(PROBE, BASE_PORT + i) == "204"
            res["путь " + o["tag"]] = (ok, BASE_PORT + i)
    finally:
        os.remove(path)
    return res, xp


def main():
    verbose = "--print" in sys.argv
    checks = {}
    for svc in ("x-ui", "family-sub"):
        st = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True).stdout.strip()
        checks["сервис " + svc] = (st == "active", st)
    paths, xp = check_paths()
    try:
        checks.update({k: (ok, "") for k, (ok, _) in paths.items()})
        secret = env("FS_SECRET") or next((l.split("=", 1)[1].strip() for l in open("/etc/family-sub.env")
                                           if l.startswith("FS_SECRET=")), "")
        code = curl(f"https://cdn.example.org/{secret}/zzzzzzzzzzzzzzzz", timeout=20)
        checks["https-подписки (CF→выход→вход)"] = (code == "404", "HTTP " + (code or "нет ответа"))
        du = shutil.disk_usage("/")
        checks["диск входа"] = (du.free / du.total >= DISK_MIN_FREE, f"свободно {du.free / du.total:.0%}")

        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        try:
            state = json.load(open(STATE, encoding="utf-8"))
        except Exception:
            state = {}
        msgs, flipped = [], []
        for name, (ok, info) in checks.items():
            s = state.get(name, {"fails": 0, "alerted": False})
            s["fails"] = 0 if ok else s["fails"] + 1
            need = FAILS_TO_ALERT_RESERVE if "reality" in name else FAILS_TO_ALERT
            if not ok and s["fails"] >= need and not s["alerted"]:
                msgs.append(f"🔴 {name}: не работает {info}".rstrip())
                s["alerted"] = True; flipped.append(name)
            elif ok and s["alerted"]:
                msgs.append(f"🟢 {name}: снова работает")
                s["alerted"] = False; flipped.append(name)
            state[name] = s
        state = {k: v for k, v in state.items() if k in checks}  # старые пути не копятся

        summary = "; ".join(f"{n}={'ok' if ok else 'FAIL'}" for n, (ok, _) in checks.items())
        print(summary)
        if verbose:
            for n, (ok, info) in checks.items():
                print(f"  {'OK  ' if ok else 'FAIL'} {n} {info}")
        if msgs:
            text = "VPN-каскад\n" + "\n".join(msgs)
            print(text)
            if not send(text, [p for (ok, p) in paths.values() if ok]):
                for name in flipped:  # не дошло — повторить в следующий раз
                    state[name]["alerted"] = not state[name]["alerted"]
        json.dump(state, open(STATE, "w", encoding="utf-8"), ensure_ascii=False)
        send_outbox([p for (ok, p) in paths.values() if ok])
    finally:
        xp.kill()


def send_outbox(socks_ports):
    try:
        names = sorted(n for n in os.listdir(OUTBOX) if n.endswith(".txt"))
    except FileNotFoundError:
        return
    for n in names:
        path = os.path.join(OUTBOX, n)
        text = open(path, encoding="utf-8").read().strip()[:3500]
        print(f"outbox {n}: " + " | ".join(text.splitlines()))
        if not send(text, socks_ports):
            return  # не дошло — попробуем при следующей проверке
        os.remove(path)


def send(text, socks_ports):
    token, chat = env("TG_TOKEN"), env("TG_CHAT")
    if not token or not chat:
        print("(TG_TOKEN/TG_CHAT не заданы — только журнал)")
        return True
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = urllib.parse.urlencode({"chat_id": chat, "text": text})
    for port in socks_ports + [None]:  # через живой путь к выходу, в последнюю очередь напрямую
        cmd = ["curl", "-s", "-m", "20", "-o", "/dev/null", "-w", "%{http_code}", "--data", data, url]
        if port:
            cmd[1:1] = ["--socks5-hostname", f"127.0.0.1:{port}"]
        if subprocess.run(cmd, capture_output=True, text=True).stdout.strip() == "200":
            print("telegram: sent" + (f" via socks {port}" if port else " direct"))
            return True
    print("telegram: НЕ отправлено")
    return False


if __name__ == "__main__":
    main()
