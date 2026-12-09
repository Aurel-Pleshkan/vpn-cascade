"""Family JSON subscription: one Xray config with automatic failover between all variants.

GET /<SECRET>/<subId>[?split=ru][&array=1] -> fetches the client's regular 3x-ui subscription
(forwarding the device headers, so 3x-ui still enforces the HWID limit) and turns its vless
links into a single Xray JSON config with burstObservatory + leastLoad balancer.

Listeners (env):
  FS_PORT      plain HTTP (old http:// links of relatives); 0 = off. Close it in ufw once
               everybody is on https://cdn.example.org/...
  FS_TLS_PORT  HTTPS for nginx in Germany (the https://cdn.example.org/... links). Cert and key come
               from systemd LoadCredential= (tls.crt / tls.key); nginx pins this cert.
Other env: FS_SECRET and FS_XUI_SUB (required), FS_PUBLIC_HOST, FS_DROP_HOSTS (comma list of hosts
whose links are left out - dead paths), FS_FALLBACK_LINK (vless link used only when every Moscow
path is dead; family profile only, never for ?split=ru).
"""
import base64, hmac, json, os, ssl, sys, threading, urllib.error, urllib.parse as u, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HTTP_PORT = int(os.environ.get("FS_PORT", "2097"))
TLS_PORT = int(os.environ.get("FS_TLS_PORT", "0"))
SECRET = os.environ["FS_SECRET"]
XUI_SUB = os.environ["FS_XUI_SUB"]  # http://127.0.0.1:2096/<subPath 3x-ui>/ — в /etc/family-sub.env
PUBLIC_HOST = os.environ.get("FS_PUBLIC_HOST", "ENTRY_IP:2096")
DROP_HOSTS = {h.strip() for h in os.environ.get("FS_DROP_HOSTS", "RESERVE_IP").split(",") if h.strip()}
FALLBACK_LINK = os.environ.get("FS_FALLBACK_LINK", "").strip()
PROFILE_TITLE = "Семейный VPN"
FORWARD_HEADERS = ("user-agent", "x-hwid", "x-device-os", "x-ver-os", "x-device-model", "accept-language")


def vless_outbound(link, tag):
    p = u.urlparse(link)
    q = dict(u.parse_qsl(p.query))
    stream = {"network": q.get("type", "tcp"), "security": q.get("security", "none")}
    if stream["network"] == "xhttp":
        stream["xhttpSettings"] = {"path": q.get("path", "/"), "mode": q.get("mode", "auto")}
        if q.get("host"):
            stream["xhttpSettings"]["host"] = q["host"]
    if stream["security"] == "reality":
        stream["realitySettings"] = {"serverName": q.get("sni", ""), "fingerprint": q.get("fp", "chrome"),
                                     "publicKey": q.get("pbk", ""), "shortId": q.get("sid", "")}
    if stream["security"] == "tls":
        stream["tlsSettings"] = {"serverName": q.get("sni") or p.hostname, "fingerprint": q.get("fp", "chrome"),
                                 "alpn": q.get("alpn", "h2,http/1.1").split(",")}
    user = {"id": p.username, "encryption": q.get("encryption", "none")}
    if q.get("flow"):
        user["flow"] = q["flow"]
    return {"tag": tag, "protocol": "vless",
            "settings": {"vnext": [{"address": p.hostname, "port": p.port or 443, "users": [user]}]},
            "streamSettings": stream}


# ?split=ru: обратный сплит для владельца за границей — через вход только RU-сервисы, всё остальное напрямую.
# YouTube убран 2026-12-07: с российского IP его замедляет ТСПУ. Геобазы — стандартные (v2fly),
# они есть в v2RayTun/Happ на устройстве.
SPLIT_RU_TITLE = "Россия (сплит)"
SPLIT_RU_DOMAINS = ["geosite:category-ru", "geosite:category-gov-ru", "geosite:yandex",
                    "geosite:vk", "geosite:mailru", "keyword:duolingo", "regexp:\\.ru$", "regexp:\\.su$", "regexp:\\.xn--p1ai$"]
SPLIT_RU_IPS = ["geoip:ru"]


# FS_SPLIT_VIA (например cdn.example.org): сплит ходит не на IP входа, а через Cloudflare-домен
# (nginx Германии → выход → вход, те же пути XHTTP). IP входа у провайдера владельца не виден.
SPLIT_VIA = os.environ.get("FS_SPLIT_VIA", "").strip()


def hide_behind(ob, host):
    ob["settings"]["vnext"][0].update({"address": host, "port": 443})
    st = ob["streamSettings"]
    st["security"] = "tls"
    st["tlsSettings"] = {"serverName": host, "fingerprint": "chrome", "alpn": ["h2"]}
    if st.get("network") == "xhttp":
        st["xhttpSettings"].update({"host": host, "mode": "packet-up"})
    return ob


def build(links, split=None):
    moscow = [l for l in links if l.startswith("vless://") and u.urlparse(l).hostname not in DROP_HOSTS]
    outbounds = [vless_outbound(l, f"v{i + 1}") for i, l in enumerate(moscow)]
    if split == "ru" and SPLIT_VIA:
        outbounds = [hide_behind(o, SPLIT_VIA) for o in outbounds]
    # Порядок задаёт fallbackTag, а не веса: leastLoad в Xray 26.10 costs почти не учитывает.
    # Все пути Москвы мертвы -> запасной путь (Германия через Cloudflare), только для семьи:
    # в сплите он бессмыслен — там нужен российский IP.
    fallback = outbounds[0]["tag"]
    if FALLBACK_LINK and split != "ru":
        outbounds.append(vless_outbound(FALLBACK_LINK, "reserve"))
        fallback = "reserve"
    private = {"type": "field", "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                       "169.254.0.0/16", "fc00::/7", "fe80::/10"], "outboundTag": "direct"}
    if split == "ru":
        rules = [private,
                 {"type": "field", "domain": SPLIT_RU_DOMAINS, "balancerTag": "auto"},
                 {"type": "field", "ip": SPLIT_RU_IPS, "balancerTag": "auto"},
                 {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}]
    else:
        rules = [private, {"type": "field", "network": "tcp,udp", "balancerTag": "auto"}]
    return {
        "remarks": SPLIT_RU_TITLE if split == "ru" else PROFILE_TITLE,
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["8.8.8.8", "1.1.1.1"]},
        "inbounds": [
            {"tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
             "settings": {"udp": True, "auth": "noauth"},
             "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}},
            {"tag": "http", "listen": "127.0.0.1", "port": 10809, "protocol": "http",
             "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": True}},
        ],
        "outbounds": outbounds + [{"tag": "direct", "protocol": "freedom"},
                                  {"tag": "block", "protocol": "blackhole"}],
        "burstObservatory": {
            # reserve тоже проверяется, иначе Xray не узнает, жив ли он
            "subjectSelector": ["v", "reserve"],
            "pingConfig": {"destination": "https://www.gstatic.com/generate_204",
                           # семья: раз в 3 мин (было 1 мин) — заметно меньше расход батареи,
                           # переключение при блокировке медленнее примерно на 2 минуты
                           "interval": "1h" if split == "ru" else "3m",
                           "sampling": 1 if split == "ru" else 2, "timeout": "10s", "connectivity": ""}},
        "routing": {
            "domainStrategy": "IPIfNonMatch" if split == "ru" else "AsIs",
            "balancers": [{"tag": "auto", "selector": ["v"], "fallbackTag": fallback,
                           "strategy": {"type": "leastLoad", "settings": {
                               "expected": 1, "maxRTT": "3s", "tolerance": 0.5, "baselines": ["1s"]}}}],
            "rules": rules},
    }


def fetch_links(sub_id, headers):
    req = urllib.request.Request(XUI_SUB + sub_id, headers=headers)
    with urllib.request.urlopen(req, timeout=10) as r:
        raw = r.read()
        info = r.headers.get("Subscription-Userinfo")
    try:
        txt = base64.b64decode(raw + b"==").decode()
    except Exception:
        txt = raw.decode(errors="ignore")
    return [l.strip() for l in txt.splitlines() if "://" in l], info


class Handler(BaseHTTPRequestHandler):
    via = "http"
    timeout = 30  # зависшее соединение не держит поток вечно

    def do_GET(self):
        parts = self.path.split("?", 1)[0].strip("/").split("/")
        if len(parts) != 2 or not hmac.compare_digest(parts[0].encode(), SECRET.encode()) or not parts[1].isalnum():
            return self._send(404, b"")
        headers = {k: v for k, v in self.headers.items() if k.lower() in FORWARD_HEADERS}
        headers["Host"] = PUBLIC_HOST  # 3x-ui builds share addresses from the Host header
        try:
            links, info = fetch_links(parts[1], headers)
        except urllib.error.HTTPError as e:
            return self._send(e.code, b"")
        except Exception:
            return self._send(502, b"")
        if not any(l.startswith("vless://") and u.urlparse(l).hostname not in DROP_HOSTS for l in links):
            return self._send(404, b"")
        query = dict(u.parse_qsl(self.path.split("?", 1)[1])) if "?" in self.path else {}
        split = query.get("split")
        cfg = build(links, split)
        body = json.dumps([cfg] if query.get("array") == "1" else cfg, ensure_ascii=False, indent=1).encode()
        extra = {"Profile-Update-Interval": "1", "Cache-Control": "no-store",
                 "Profile-Title": "base64:" + base64.b64encode(cfg["remarks"].encode()).decode()}
        if info:
            extra["Subscription-Userinfo"] = info
        self._send(200, body, "application/json; charset=utf-8", extra)

    def _send(self, code, body, ctype="text/plain", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        # path/command может отсутствовать, если запрос не разобрался (сканеры) — раньше тут падало
        path = getattr(self, "path", "") or ""
        sys.stderr.write("%s %s %s\n" % (getattr(self, "command", "-"), path.split("?")[0].split("/")[-1][:4] + "…", self.via))


class TLSHandler(Handler):
    via = "https"


def serve_tls(port):
    cred = os.environ["CREDENTIALS_DIRECTORY"]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(os.path.join(cred, "tls.crt"), os.path.join(cred, "tls.key"))
    srv = ThreadingHTTPServer(("0.0.0.0", port), TLSHandler)
    # handshake в потоке запроса, а не в accept: зависший клиент не блокирует остальных
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    return srv


if __name__ == "__main__":
    servers = []
    if HTTP_PORT:
        servers.append(ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), Handler))
    if TLS_PORT:
        servers.append(serve_tls(TLS_PORT))
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    servers[0].serve_forever()
