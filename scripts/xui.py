"""Правка БД 3x-ui 3.11 одной командой: бэкап -> stop x-ui -> правка -> start -> проверка Xray -> откат при ошибке.

Запуск с ПК (файл передаётся по ssh, на сервере ничего ставить не нужно):
  ssh root@ENTRY_IP 'python3 - backup'                                         < scripts/xui.py
  ssh root@ENTRY_IP 'python3 - attach <email> <uuid> <subId> <limit_hwid> <port>...' < scripts/xui.py
  ssh root@ENTRY_IP "python3 - add-inbound $(base64 -w0 spec.json)"           < scripts/xui.py
  ssh root@ENTRY_IP 'python3 - hwid-reset <email>'                             < scripts/xui.py
  ssh root@ENTRY_IP "python3 - add-outbound $(base64 -w0 outbound.json)"       < scripts/xui.py

attach      — создать клиента (если нет) и привязать к входам по портам (заменяет attach_client.py).
              uuid/subId для нового клиента: `xray uuid` и 16 символов [a-z0-9].
add-inbound — новый вход по спеке из mk_spec.py (заменяет add_inbound.py); спека — base64 от JSON.
hwid-reset  — отвязать устройства клиента (сменил телефон).
add-outbound — добавить/заменить outbound (по tag) в шаблоне Xray Москвы; аргумент — base64 от JSON outbound.
              Маршрутизация при этом не меняется — она в config/routing.json (routing.py).
rm          — удалить: inbound:<port> client:<email> links:all (можно несколько, одной транзакцией).
backup      — только бэкап.

Бэкап — SQLite backup API (БД в режиме WAL, простой cp неполный), права 600, хранятся 5 последних.
"""
import base64, glob, json, os, random, sqlite3, string, subprocess, sys, time

DB = "/etc/x-ui/x-ui.db"
XRAY = "/usr/local/x-ui/bin/xray-linux-amd64"
LIVE = "/usr/local/x-ui/bin/config.json"
KEEP = 5
NOW = int(time.time() * 1000)

CLIENT_COLS = ("email,sub_id,uuid,password,auth,flow,security,reverse,client_host_rule_ids,wg_private_key,"
               "wg_public_key,wg_allowed_ips,wg_pre_shared_key,wg_keep_alive,wg_keep_alive_range,wg_forwarded_ports,"
               "secret,ad_tag,limit_ip,limit_hwid,total_gb,expiry_time,enable,tg_id,group_name,comment,reset,"
               "reset_day,reset_weekday,reset_max,traffic_reset,traffic_reset_day,created_at,updated_at,sync_orphaned_at")


def rnd(n):
    return "".join(random.SystemRandom().choice(string.ascii_lowercase + string.digits) for _ in range(n))


def sh(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def backup():
    path = f"{DB}.bak-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}"
    src, dst = sqlite3.connect(DB), sqlite3.connect(path)
    src.backup(dst)
    dst.close(); src.close()
    for f in glob.glob(DB + ".bak-*"):
        os.chmod(f, 0o600)
    for old in sorted(glob.glob(DB + ".bak-*"), key=os.path.getmtime)[:-KEEP]:
        os.remove(old)
    print("backup:", path)
    return path


def xray_running():
    for _ in range(15):
        time.sleep(2)
        # x-ui запускает Xray как `bin/xray-linux-amd64 -c ...` (без run); имя процесса обрезано до 15 символов
        if sh("pgrep", "-x", "xray-linux-amd6").returncode == 0:
            return sh(XRAY, "run", "-test", "-c", LIVE).returncode == 0
    return False


def safely(change):
    """Бэкап, остановка x-ui, change(db) в одной транзакции, запуск и проверка; при сбое — откат."""
    bak = backup()
    sh("systemctl", "stop", "x-ui")
    try:
        db = sqlite3.connect(DB)
        with db:
            change(db)
        db.close()
    except BaseException as e:
        sh("systemctl", "start", "x-ui")
        sys.exit(f"ошибка, БД не изменена: {e}")
    sh("systemctl", "start", "x-ui")
    if xray_running():
        print("x-ui:", sh("systemctl", "is-active", "x-ui").stdout.strip(), "| xray running, config OK")
        return
    print("!!! Xray не поднялся — откат на", bak)
    sh("systemctl", "stop", "x-ui")
    for suffix in ("-wal", "-shm"):
        if os.path.exists(DB + suffix):
            os.remove(DB + suffix)
    sqlite3.connect(bak).backup(sqlite3.connect(DB))
    sh("systemctl", "start", "x-ui")
    sys.exit("откат выполнен, x-ui: " + sh("systemctl", "is-active", "x-ui").stdout.strip())


def ensure_client(db, email, uid, sub, limit_hwid=0, flow="", password=None):
    """Возвращает (id, uuid, sub_id, password, auth); создаёт клиента и строку статистики, если их нет."""
    row = db.execute("select id,uuid,sub_id,password,auth from clients where email=?", (email,)).fetchone()
    if row:
        cid, uid, sub, pw, auth = row
        if password and password != pw:
            db.execute("update clients set password=?,updated_at=? where id=?", (password, NOW, cid))
            pw = password
    else:
        pw, auth = password or rnd(16), rnd(16)
        vals = (email, sub, uid, pw, auth, flow, "auto", "", "[]", "", "", "", "", 0, "", "", "", "", 0, limit_hwid,
                0, 0, 1, 0, "", "", 0, 0, 0, 0, "never", 1, NOW, NOW, 0)
        cid = db.execute(f"insert into clients ({CLIENT_COLS}) values ({','.join('?' * len(vals))})", vals).lastrowid
        print("new client", email)
    if not db.execute("select 1 from client_traffics where email=?", (email,)).fetchone():
        db.execute("insert into client_traffics (inbound_id,enable,email,up,down,expiry_time,total,reset,reset_day,"
                   "reset_weekday,reset_max,reset_count,last_online,last_sub_fetch) "
                   "values (0,1,?,0,0,0,0,0,0,0,0,0,0,0)", (email,))
    return cid, uid, sub, pw, auth


def settings_entry(email, uid, sub, pw, auth, flow=""):
    return {"id": uid, "flow": flow, "email": email, "enable": True, "limitIp": 0, "totalGB": 0, "expiryTime": 0,
            "tgId": 0, "subId": sub, "comment": "", "reset": 0, "security": "auto", "password": pw, "auth": auth,
            "method": "", "created_at": NOW, "updated_at": NOW}


def cmd_attach(email, uid, sub, limit_hwid, *ports):
    def change(db):
        cid, u, s, pw, auth = ensure_client(db, email, uid, sub, int(limit_hwid))
        for port in map(int, ports):
            row = db.execute("select id,settings from inbounds where port=?", (port,)).fetchone()
            if not row:
                raise ValueError(f"нет входа на порту {port}")
            ib, st = row
            st = json.loads(st)
            if any(c.get("email") == email for c in st["clients"]):
                print(f"{email} уже на :{port}")
                continue
            st["clients"].append(settings_entry(email, u, s, pw, auth))
            db.execute("update inbounds set settings=? where id=?", (json.dumps(st), ib))
            db.execute("insert into client_inbounds (client_id,inbound_id,flow_override,created_at) values (?,?,'',?)",
                       (cid, ib, NOW))
            print(f"attached {email} -> inbound {ib} (:{port})")
    safely(change)


def cmd_add_inbound(spec_b64):
    spec = json.loads(base64.b64decode(spec_b64))

    def change(db):
        if db.execute("select 1 from inbounds where port=?", (spec["port"],)).fetchone():
            raise ValueError(f"на порту {spec['port']} уже есть вход")
        ids, entries = [], []
        for c in spec["clients"]:
            cid, u, s, pw, auth = ensure_client(db, c["email"], c["uuid"], c["sub_id"], flow=c.get("flow", ""),
                                                password=c.get("password"))
            ids.append((cid, c.get("flow", "")))
            entries.append(settings_entry(c["email"], u, s, pw, auth, c.get("flow", "")))
        settings = {"clients": entries, **spec.get("settings_extra", {"decryption": "none", "encryption": "none"})}
        ib = db.execute(
            "insert into inbounds (user_id,up,down,total,remark,sub_sort_index,exclude_from_sub,enable,expiry_time,"
            "traffic_reset,traffic_reset_day,last_traffic_reset_time,listen,port,protocol,settings,stream_settings,tag,"
            "sniffing,node_id,share_addr_strategy,share_addr,disable_flow,origin_node_guid) "
            "values (1,0,0,0,?,1,0,1,0,'never',1,0,'',?,?,?,?,?,?,NULL,'listen','',0,'')",
            (spec["remark"], spec["port"], spec["protocol"], json.dumps(settings), json.dumps(spec["stream"]),
             f"in-{spec['port']}-tcp", json.dumps(spec["sniffing"]))).lastrowid
        for cid, flow in ids:
            db.execute("insert into client_inbounds (client_id,inbound_id,flow_override,created_at) values (?,?,?,?)",
                       (cid, ib, flow, NOW))
        print("added inbound", ib, spec["remark"], spec["port"], "— не забудьте: ufw allow", f"{spec['port']}/tcp")
    safely(change)


def cmd_hwid_reset(email):
    def change(db):
        row = db.execute("select sub_id from clients where email=?", (email,)).fetchone()
        if not row:
            raise ValueError(f"нет клиента {email}")
        n = db.execute("delete from client_hwids where sub_id=?", (row[0],)).rowcount
        print(f"{email}: отвязано устройств: {n}")
    safely(change)


def cmd_rm(*targets):
    """rm inbound:<port> client:<email> links:all — одной транзакцией, один рестарт."""
    def change(db):
        for t in targets:
            kind, _, val = t.partition(":")
            if kind == "inbound":
                row = db.execute("select id, remark from inbounds where port=?", (int(val),)).fetchone()
                if not row:
                    raise ValueError(f"нет входа на порту {val}")
                db.execute("delete from client_inbounds where inbound_id=?", (row[0],))
                db.execute("delete from inbounds where id=?", (row[0],))
                print(f"удалён вход :{val} ({row[1]})")
            elif kind == "client":
                row = db.execute("select id, sub_id from clients where email=?", (val,)).fetchone()
                if not row:
                    raise ValueError(f"нет клиента {val}")
                cid, sub = row
                for ib, st in db.execute("select id, settings from inbounds").fetchall():
                    s = json.loads(st)
                    keep = [c for c in s.get("clients", []) if c.get("email") != val]
                    if len(keep) != len(s.get("clients", [])):
                        s["clients"] = keep
                        db.execute("update inbounds set settings=? where id=?", (json.dumps(s), ib))
                for q, a in (("delete from client_inbounds where client_id=?", cid),
                             ("delete from client_external_links where client_id=?", cid),
                             ("delete from client_hwids where sub_id=?", sub),
                             ("delete from client_traffics where email=?", val),
                             ("delete from inbound_client_ips where client_email=?", val),
                             ("delete from clients where id=?", cid)):
                    db.execute(q, (a,))
                print(f"удалён клиент {val}")
            elif t == "links:all":
                n = db.execute("delete from client_external_links").rowcount
                print(f"удалено внешних ссылок: {n}")
            else:
                raise ValueError(f"не понимаю {t!r} (inbound:<port> | client:<email> | links:all)")
    safely(change)


def cmd_add_outbound(ob_b64):
    ob = json.loads(base64.b64decode(ob_b64))

    def change(db):
        t = json.loads(db.execute("select value from settings where key='xrayTemplateConfig'").fetchone()[0])
        old = [o for o in t["outbounds"] if o.get("tag") == ob["tag"]]
        t["outbounds"] = [o for o in t["outbounds"] if o.get("tag") != ob["tag"]]
        t["outbounds"].insert(len([o for o in t["outbounds"] if o.get("protocol") == "vless"]), ob)
        db.execute("update settings set value=? where key='xrayTemplateConfig'",
                   (json.dumps(t, indent=2, ensure_ascii=False),))
        print(("заменён" if old else "добавлен"), "outbound", ob["tag"])
    safely(change)


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        sys.exit(__doc__)
    cmd, rest = args[0], args[1:]
    if cmd == "backup":
        backup()
    elif cmd == "attach" and len(rest) >= 5:
        cmd_attach(*rest)
    elif cmd == "add-inbound" and len(rest) == 1:
        cmd_add_inbound(rest[0])
    elif cmd == "rm" and rest:
        cmd_rm(*rest)
    elif cmd == "add-outbound" and len(rest) == 1:
        cmd_add_outbound(rest[0])
    elif cmd == "hwid-reset" and len(rest) == 1:
        cmd_hwid_reset(rest[0])
    else:
        sys.exit(__doc__)
