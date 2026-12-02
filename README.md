# vpn-cascade

A self-hosted, censorship-resistant VPN that I built and run for my family. In production since 2022, maintained by one person (me).

The hard part is not the VPN itself but the network it runs in: the users' ISPs use state-level DPI that cuts TLS handshakes to known hosting IPs, blocks protocols one by one, and at times switches mobile internet to whitelist-only mode. This repo documents how the system is built, what failed, and the tooling that keeps it running.

> All addresses, domains, keys, user names and secrets are removed. Servers are named by role only.

## Architecture

```
 family phones (Xray-based clients: v2RayTun on Android, Happ on iOS)
   │  one HTTPS subscription URL → one Xray JSON profile with automatic failover
   │  VLESS + XHTTP, no TLS, VLESS Encryption (post-quantum ML-KEM), 3 ports
   ▼
 ENTRY node (in the users' country; 1 vCPU / 1 GB, Ubuntu 24.04, 3x-ui + Xray)
   ├─ domestic sites and services ─────────────────────────────► direct
   ├─ TCP: blocked + unknown traffic ─► balancer "exit": EXIT via CDN ─(dead)─► RESERVE
   └─ UDP (voice/video calls) ────────► balancer "calls": EXIT direct ─(dead)─► EXIT via CDN
                                          ▼
                              EXIT node (EU; plain Xray + nginx) ──► internet
 RESERVE node (EU, other provider): cold standby behind the CDN
 Backup path for phones if every entry port is dead: phone → CDN → EXIT
```

All paths leave through **one** exit IP on purpose: when TCP signalling and UDP voice left from two different IPs, WhatsApp calls kept dropping.

## What failed and what works

DPI in the users' networks breaks TLS to the entry node's IP: only the first segment of the ClientHello arrives (1440 of ~1719 bytes), so the server logs `REALITY: failed to read client hello`. Tested on two ISPs.

| Tried | Result |
|---|---|
| Outline (Shadowsocks) | worked 2022, then blocked |
| VLESS + Reality, any SNI / port | handshake cut by DPI |
| Reality with small uTLS fingerprints | "received real certificate" |
| Shadowsocks-2022 | blocked |
| **VLESS + XHTTP without TLS + VLESS Encryption** | **works**: no ClientHello, nothing to cut |

Other findings: sing-box clients (Hiddify) don't support XHTTP, so clients must use the Xray core; in Xray 26.10 the `costs` weights of `leastLoad` barely matter, so order is set by `selector` + `fallbackTag`.

When a hosting provider's route got throttled (handshake passes, data doesn't), I moved the exit to another country within a day and kept the old server as a cold reserve behind a CDN.

## Components

**Subscription service** (Python, stdlib only, systemd unit). Fetches the user's normal 3x-ui subscription, forwarding the phone's device headers so the panel's per-device (HWID) limit still applies, and turns its links into a single Xray JSON config: all entry paths in a `leastLoad` balancer with `burstObservatory`, plus a fallback path used only when every entry is dead. A `?split=` profile for users abroad sends only domestic services through the tunnel. The public URL goes CDN → nginx on the exit node → **TLS with a pinned self-signed certificate** → entry node; the port is open only to the exit node's IP. Secret compared with `hmac.compare_digest`.

**Monitoring** (systemd timer, every 5 min). For each outbound in the live Xray config it starts a temporary Xray with a SOCKS inbound and probes `generate_204` through it. Also checks services, the whole HTTPS subscription chain and free disk. Alerts to Telegram only on state change (broken after 2 failed checks in a row, then recovered). Telegram is blocked in the users' country, so the alert itself is sent through a live tunnel.

**Safe edits of the panel database** (`xui.py`). One command for add/attach/remove/reset: backup through the SQLite backup API (the DB runs in WAL mode, a plain `cp` is incomplete), stop the panel, change everything in one transaction, start, verify Xray is up, roll back otherwise. The rollback once fired on a real bug in the health check itself and restored the server as designed.

**Routing as code** (`routing.py`). Routing rules and observatory live in a JSON file in the repo: `pull` / `diff` / `apply`, with backup and automatic rollback.

**Backups.** A weekly Windows scheduled task pulls panel DBs, Xray and nginx configs, firewall rules and service units from all servers; last 8 sets kept locally, last 5 DB copies on each server.

**Diagnostics** (PowerShell). One script collects the state of every server into a log before any troubleshooting.

**Emergency channel.** For whitelist-only mobile internet: an experimental open-source tunnel (OpenFlux) that carries traffic as an encrypted video stream through a video-call service that stays reachable. Tested: ~0.4 s latency, ~1.2 MB/s, ~50 MB RAM on the exit.

## Hardening and performance

- SSH by key only. The cloud-init drop-in re-enabled passwords, and in sshd the first match wins, so the hardening file is named `00-…`. Before that: ~7,800 brute-force attempts per day on one server.
- fail2ban, ufw with per-port rules, journald capped at 200 MB.
- TCP keepalive on entry inbounds: phones had left ~3,000 hanging connections, some up to 4 days old.
- TCP BBR on all nodes: cascade throughput went from 32–119 to ~150–170 Mbit/s.

## Stack

Linux (Ubuntu), Xray-core, 3x-ui, nginx, Cloudflare, Let's Encrypt, systemd, ufw, fail2ban, iptables, SQLite, Python, Bash, PowerShell, Docker (for neighbouring services on the same hosts).

## Repository

This public repo contains the documentation only. The working copy with scripts, configs and the change log is private because it holds addresses and keys.
