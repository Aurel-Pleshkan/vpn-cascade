# vpn-cascade

A self-hosted, censorship-resistant VPN that I built and run for my family. It has been in production since 2022 and one person (me) maintains it.

The hard part is not the VPN itself but the network it runs in. The users' ISPs use state-level DPI that:
- cuts TLS handshakes to known hosting IPs;
- blocks protocols one by one;
- freezes long-lived TCP tunnels;
- at times switches mobile internet to whitelist-only mode.

This repo documents how the system is built, what failed, and the tooling that keeps it running.

> All addresses, domains, keys, user names and secrets are removed. Servers are named by role only.

## Architecture (December 2026)

```
 family phones (Xray-based clients: v2RayTun on Android, Happ on iOS)
   │  one HTTPS subscription URL → one Xray JSON profile with automatic failover
   │  VLESS + XHTTP, no TLS, VLESS Encryption (post-quantum ML-KEM), 3 ports
   ▼
 ENTRY node (in the users' country; 1 vCPU / 1 GB, Ubuntu 24.04, 3x-ui + Xray)
   ├─ domestic sites and services ──────────────────────────► direct
   └─ blocked + unknown traffic, UDP calls ─► balancers "exit" / "calls":
          Hysteria2 (QUIC over UDP, real certificate) ──► EXIT    ← primary
          VLESS + Reality over TCP ─────────────────────► EXIT    ← fallback
                                                   ▼
                    EXIT node (EU, large cloud provider; plain Xray + nginx) ──► internet

 Subscriptions and the owner's split profile:
   client → CDN → nginx on EXIT → localhost relay → tunnel → ENTRY
   (subscription: TLS with a pinned self-signed certificate; split: the 3 entry paths)
```

Every path leaves through **one** exit IP on purpose. When TCP signalling and UDP voice left from two different IPs, WhatsApp calls kept dropping.

Two servers are enough. The extra exits, reserve nodes and CDN-fronted paths of earlier versions were retired once the network made them useless (see below).

## What failed and what works

### 2022–2026: the entry

DPI in the users' networks breaks TLS to the entry node's IP. Only the first segment of the ClientHello arrives (1440 of ~1719 bytes), so the server logs `REALITY: failed to read client hello`. I saw this on two ISPs.

| Tried | Result |
|---|---|
| Outline (Shadowsocks) | worked in 2022, then blocked |
| VLESS + Reality, any SNI / port | handshake cut by DPI |
| Reality with small uTLS fingerprints | "received real certificate" |
| Shadowsocks-2022 | blocked |
| **VLESS + XHTTP without TLS + VLESS Encryption** | **works**: there is no ClientHello, so nothing to cut |

### December 2026: the link from entry to exit

The old entry IP was filtered completely. I rebuilt the entry at a new provider from the weekly backup within a day: same clients, keys and device bindings, so nobody's link changed. Then I measured what a domestic datacenter can still reach abroad:

| Tried (entry → exit) | Result |
|---|---|
| any small or medium hoster abroad | IP unreachable, TCP **and** UDP |
| VLESS + Reality / TLS / XHTTP / WebSocket over TCP | connection freezes after ~16–40 KB |
| same, fronted by a CDN | freezes the same way: the entry → CDN leg is throttled |
| AmneziaWG (obfuscated WireGuard) | dies |
| **Hysteria2 (QUIC/UDP) to a large cloud provider** | **works**: 14/14 checks, 25–50 MB/s |

Takeaways:
- Abroad, only big clouds are reachable from inside the country.
- Every TCP tunnel is throttled by volume.
- QUIC with a real certificate still passes.

A TCP path (Reality) stays as the fallback. The monitor sees it flap at night.

### Other findings

- **sing-box clients** (Hiddify) don't support XHTTP, so clients must use the Xray core.
- **Xray 26.10:** the `costs` weights of `leastLoad` barely matter, so the order is set by `selector` + `fallbackTag`.
- **Xray Hysteria2:** Xray has it built in (`protocol: "hysteria"`, `version: 2`), so the exit needs no separate server.

## Components

**Subscription service** (Python, stdlib only, systemd unit).
- Fetches the user's normal 3x-ui subscription. It forwards the phone's device headers, so the panel's per-device (HWID) limit still applies.
- Turns the subscription's links into a single Xray JSON config: all entry paths in a `leastLoad` balancer with `burstObservatory`.
- A `?split=` profile for a user abroad sends only domestic services through the tunnel, rewritten to go via the CDN, so that user's local ISP never sees the entry IP.
- The public URL goes CDN → nginx on the exit node → TLS with a pinned self-signed certificate → entry node. Relay ports listen on localhost only.
- The secret is compared with `hmac.compare_digest`.

**Monitoring** (systemd timer, every 5 min).
- For each outbound in the live Xray config (VLESS and Hysteria2), it starts a temporary Xray with a SOCKS inbound and probes `generate_204` through it.
- Also checks services, the whole HTTPS subscription chain and free disk.
- Alerts go to Telegram only on a state change:
  - broken after 2 failed checks in a row (30 minutes for the flapping TCP fallback);
  - recovered.
- Telegram is blocked in the users' country, so the alert itself goes through a live tunnel. An alert that could not be sent is retried on the next run and not marked as delivered.
- A real bug taught me that last rule: the monitor ignored the Hysteria2 path, so a "broken" alert got lost while every TCP path was down, and only the "recovered" one arrived.

**Safe edits of the panel database** (`xui.py`). One command for add / attach / remove / device reset:
1. Back up through the SQLite backup API. The DB runs in WAL mode, so a plain `cp` is incomplete.
2. Stop the panel and change everything in one transaction.
3. Start the panel and verify Xray is up.
4. Roll back otherwise.

The rollback once fired on a real bug in the health check itself and restored the server as designed.

**Routing as code** (`routing.py`). Routing rules and observatory live in a JSON file in the repo, managed with `pull` / `diff` / `apply`, with backup and automatic rollback.

**Backups and restore.**
- A weekly Windows scheduled task pulls panel DBs, Xray and nginx configs, firewall rules and service units from all servers.
- The last 8 sets are kept locally, the last 5 DB copies on each server.
- A restore script rebuilds the entry node on a fresh VPS from one backup set. This is what saved the December 2026 migration.

**DPI reconnaissance** (`scripts/blockcheck/`, built on [blockcheck2](https://github.com/bol-van/zapret2) from zapret2).
- zapret2 is installed only as a test tool: no bypass service, no permanent firewall rules. While a check runs, blockcheck2 adds its own nftables table scoped to the target's IPs and removes it afterwards.
- A short custom strategy set (split, disorder, fake, seqovl, hostfake; fake Initial and IP fragmentation for QUIC) keeps a run of ~20 checks to about 6 minutes instead of hours.
- A static curl with HTTP/3 is shipped next to it, because the distro curl has no QUIC.
- Every target and protocol collapses to one class: `OK`, `DPI` (blocked by content, a bypass strategy works), `БЛОК` (TCP connects, nothing passes, no strategy helps: IP whitelist), `ПОРТ-ЗАКРЫТ` (no TCP handshake), `НЕТ-ОТВЕТА`.
- Runs nightly on the entry node. When a class changes, the text goes to the monitor's outbox and leaves through a live tunnel to Telegram.
- The production exit and the entry itself are excluded by IP: otherwise the live Hysteria2 traffic would be queued through the test daemon for the duration of a check.

First results (December 2026), from the entry node:

| Target group | Result |
|---|---|
| small hosters abroad (incl. our retired nodes) | TCP connects, then silence, no strategy helps |
| some big-cloud and hoster sites, blocked sites, YouTube (TLS and QUIC) | blocked by content, a `multidisorder` split or a fake QUIC Initial passes |
| major clouds and CDNs incl. QUIC | open: Hysteria2 still has room |
| Telegram | no TCP handshake |

From the retired entry node (its IP is marked): only a handful of big clouds are reachable abroad and no strategy helps anywhere. Connections into it from inside the country complete the handshake and then carry no data, which is why phones could not use it.

**Diagnostics** (PowerShell). One script collects the state of every server into a log before any troubleshooting.

## Hardening and performance

- **SSH by key only.** The cloud-init drop-in re-enabled passwords, and in sshd the first match wins, so the hardening file is named `00-…`. Before that, one server got ~7,800 brute-force attempts per day.
- **Firewall and logs:**
  - fail2ban on every node;
  - ufw with per-port, per-source rules: the exit accepts QUIC/Reality only from the entry and HTTP(S) only from the CDN's ranges;
  - X11 forwarding off;
  - journald capped at 200 MB.
- **Certificates:** Let's Encrypt with renewal hooks that open port 80 only for the challenge, copy the certificate into Xray with group-only permissions and restart it.
- **TCP keepalive** on entry inbounds: phones had left ~3,000 hanging connections, some up to 4 days old.
- **TCP BBR** on all nodes: cascade throughput went from 32–119 to ~150–170 Mbit/s.

## Stack

Linux (Ubuntu), Xray-core (VLESS, XHTTP, Reality, Hysteria2), 3x-ui, nginx, Cloudflare, Let's Encrypt, systemd, ufw, fail2ban, SQLite, Python, Bash, PowerShell.

## Repository

```
README.md                    this file
diagnostics.ps1              collects the state of every server into one log
config/routing.json          entry routing rules and observatory (routing as code)
scripts/
  family_sub.py              subscription service: 3x-ui links -> one Xray JSON with failover
  vpn_monitor.py             health checks of every path, Telegram alerts, outbox for other tools
  vpn_monitor_install.sh     systemd service + 5-minute timer for the monitor
  xui.py                     safe edits of the 3x-ui database (backup, one transaction, check, rollback)
  routing.py                 pull / diff / apply for config/routing.json
  backup_pull.sh             weekly pull of DBs, configs, firewall rules and units to the PC
  restore_entry.sh           rebuilds the entry node on a fresh VPS from one backup set
  new_exit.sh                provisions an extra exit node and attaches it to the entry
  blockcheck/
    bc_watch.sh              nightly blockcheck2 run, one verdict per target, diff, alert
    bc_install.sh            installs zapret2 (test tool only) and the timer
    targets-entry.conf       targets: small hosters, big clouds, blocked sites
    vpnwatch/                short strategy lists for blockcheck2 (10-list.sh is from zapret2, MIT)
```

The scripts are the working ones with addresses, domains and names replaced by placeholders (`ENTRY_IP`, `EXIT_IP`, `cdn.example.org`, `PANEL_PATH`, …). Comments are in Russian. Keys, links, backups, logs and the change log stay in the private working copy.
