# SOVA — Network Security Monitoring Lab

A self-hosted lab that emulates an **IT/OT converged network** and defends it with a
layered detection stack: network segmentation, an intrusion detection system with an
industrial-protocol parser, centralized log aggregation, live dashboards, and an
alert-enrichment pipeline that pushes context-aware notifications to Discord.

The core scenario the lab is built to demonstrate: a firewall permits a TCP session by
port, but only deep packet inspection on layer 7 can tell an authorized Modbus **read**
apart from a malicious **write** to a PLC register. SOVA detects exactly that.

---

## Table of contents

- [Overview](#overview)
- [Network architecture](#network-architecture)
- [Data flow](#data-flow)
- [Environment](#environment)
- [Network segmentation](#network-segmentation)
- [Detection: Suricata + custom Modbus rule](#detection-suricata--custom-modbus-rule)
- [OT / ICS simulation](#ot--ics-simulation)
- [Log aggregation and visualization](#log-aggregation-and-visualization)
- [Alert enrichment and notification](#alert-enrichment-and-notification)
- [Testing and validation](#testing-and-validation)
- [Repository layout](#repository-layout)
- [Challenges and lessons learned](#challenges-and-lessons-learned)
- [Secrets and configuration](#secrets-and-configuration)

---

## Overview

SOVA runs entirely on a single Proxmox host. A software firewall (OPNsense) sits between
the home network and an isolated virtual bridge, routing three VLANs that model a typical
industrial network:

| Zone | VLAN | Subnet | Role |
|------|------|--------|------|
| LAN | 10 | `192.168.10.0/24` | Trusted management and monitoring |
| DMZ | 20 | `192.168.20.0/24` | MES workstation (business-to-plant boundary) |
| OT | 40 | `192.168.40.0/24` | PLC / industrial control (Modbus) |

Traffic between zones is governed by least-privilege firewall rules. The only permitted
cross-zone industrial flow is `MES → PLC` on TCP 502 (Modbus). Suricata inspects that flow
on layer 7; a custom signature raises an alert whenever a Modbus **write** function code is
seen, regardless of the fact that the firewall allowed the packet.

Two independent consumers read Suricata's `eve.json`:

1. **Promtail → Loki → Grafana** — a security dashboard for visual analysis.
2. **`sova-parser` (Python) → AbuseIPDB → Discord** — enriches alerts with IP reputation
   and asset context, then delivers real-time notifications.

---

## Network architecture

![Network topology](images/Topology.png)

OPNsense operates as a **router-on-a-stick**: a single trunk interface (`vtnet1`) carries
all three VLAN tags into the firewall, which splits them into isolated subnets and routes
between them. The WAN interface (`vtnet0`) faces the home network on `vmbr0`; the trunk
sits on `vmbr1`, an isolated VLAN-aware bridge with **no physical NIC**. Because nothing on
`vmbr1` can reach the outside world except through OPNsense, every packet leaving the lab is
forced through the firewall.

- `vtnet0` (WAN) → `vmbr0` → home network `192.168.77.0/24`
- `vtnet1` (LAN trunk) → `vmbr1` → VLANs 10 / 20 / 40

---

## Data flow

![Data flow](images/data-flow.png)

A single OPNsense host feeds three parallel pipelines:

- **Metrics** — SNMP is scraped by `snmp_exporter`, stored in Prometheus, visualized in Grafana.
- **Logs** — Suricata's `eve.json` is shipped by Promtail into Loki, queried by Grafana.
- **Enrichment** — the same `eve.json` is read by a Python service that queries AbuseIPDB
  for public-IP reputation and pushes enriched alerts to a Discord webhook.

> **Note on log transport.** OPNsense's native EVE-over-syslog output did not reliably reach
> the monitoring host in this environment, so `eve.json` is synchronized to `ct-mon` over
> SSH (`scp` on a one-minute cron). Both consumers (Promtail and the parser) read the local
> copy. This is a deliberate workaround — see [Challenges](#challenges-and-lessons-learned).

---

## Environment


| Component | Detail |
|-----------|--------|
| Hypervisor | Proxmox VE 9.2.3 |
| Host CPU | Intel Core i5-7500 (4 cores) |
| Host RAM | 16 GB |
| Firewall | OPNsense 26.1 (2 vCPU / 4 GB / 20 GB) |
| Containers | Debian 12 LXC (unprivileged) |
| Host address | `192.168.77.10` (PVE) |
| Firewall address | `192.168.77.86` (OPNsense WAN) |

**Containers**

| Container | VLAN | Address | Role |
|-----------|------|---------|------|
| `ct-mon` | 10 (LAN) | `192.168.10.10` | Monitoring stack + management + parser |
| `ct-mes` | 20 (DMZ) | `192.168.20.50` | MES workstation (Modbus client) |
| `ct-plc` | 40 (OT) | `192.168.40.10` | PLC simulator (Modbus server) |

---

## Network segmentation

The firewall follows **default-deny**: each interface silently drops anything not explicitly
permitted. Rules are ordered top-to-bottom, first match wins, and state is tracked so replies
return automatically without an explicit reverse rule.

Key rules:

| Source | Destination | Port | Action | Purpose |
|--------|-------------|------|--------|---------|
| LAN | any | any | Pass | Trusted management / monitoring |
| MES (DMZ) | PLC (OT) | TCP 502 | Pass + log | Only permitted industrial flow |
| DMZ | LAN | any | Block + log | Prevent lateral movement into trusted zone |
| DMZ | OT (except 502) | any | Block + log | Isolate the controller |
| OT | any | any | Block + log | PLC never initiates outbound traffic |

The design mirrors the zone-and-conduit model (IEC 62443): traffic from a less-trusted zone
never enters a more-trusted one, and the industrial conduit is narrowed to a single host,
single port.

---

## Detection: Suricata + custom Modbus rule

Suricata runs as a built-in OPNsense service in IDS mode (`PCAP live`), listening on the
DMZ interface (`vlan020`) where the `MES → PLC` session originates. The Emerging Threats Open
ruleset is enabled (scan, malware, exploit, policy, SCADA), and the Modbus application-layer
parser is active on port 502 — visible as `"app_proto":"modbus"` in alert output.

The centerpiece is a **custom signature** that detects an unauthorized Modbus write
(function code `0x06`, write single register) directed at the PLC:

```
alert tcp any any -> 192.168.40.10 502 ( \
    msg:"OT UNAUTHORIZED Modbus Write FC6"; \
    flow:to_server,established; \
    content:"|06|"; offset:7; depth:1; \
    sid:9000001; rev:1; )
```

The rule matches the Modbus function-code byte at offset 7 (after the 7-byte MBAP header).
Because the firewall allows all traffic on port 502, this write **reaches** the PLC — but
Suricata raises an alert on it. That is the layered-defense thesis of the whole project:
the firewall decides *who* and *which port*; the IDS decides *what the packet actually does*.

> The rule lives in a user rules file loaded via `installed_rules.yaml`. OPNsense regenerates
> its rules directory on "Download & Update Rules", so a small restore script re-applies the
> signature and hot-reloads Suricata (`kill -USR2`). See `scripts/restore_modbus_rule.sh`.

---

## OT / ICS simulation

A Python Modbus TCP server (`pymodbus`) simulates a PLC on `ct-plc`, exposing holding
registers (setpoints), input registers (sensor values), and coils. It runs as a systemd
service so it survives reboots and restarts on failure.

![PLC simulator service](images/plc-sim-status.png)

The MES workstation (`ct-mes`) runs two clients:

- `mes_read.py` — legitimate read of PLC registers (baseline "good" traffic).
- `mes_attack.py` — an unauthorized **write** (FC6), simulating a compromised MES changing
  a setpoint.

![Modbus write attack](images/mes_attack.png)

The attack succeeds at the network level (the firewall permits port 502) — which is exactly
why layer-7 detection is required.

---

## Log aggregation and visualization

Two Grafana dashboards separate operational monitoring from security monitoring — different
purposes, different audiences.

**Network dashboard** (Prometheus / SNMP): per-interface throughput and link status.

![Network dashboard](images/grafana-network.png)

The DMZ and OT VLANs sit near zero throughput — a visual confirmation that the firewall is
suppressing cross-zone traffic exactly as designed.

**Security dashboard** (Loki): alerts over time, top source IPs, most common signatures,
severity breakdown, and a raw alert stream.

![Security dashboard](images/grafana-suricata.png)

The `OT UNAUTHORIZED Modbus Write FC6` signature and the DMZ source IP (`192.168.20.50`)
appear directly on the dashboard, driven by real generated attacks.

---

## Alert enrichment and notification

`sova-parser` is a Python service on `ct-mon` that tails the synchronized `eve.json`,
deduplicates alerts by content hash, enriches them, and delivers them to Discord.

Enrichment steps:

- **Asset mapping** — raw IPs are resolved to friendly names (`192.168.40.10 → Main PLC (OT Production)`).
- **IP reputation** — public source IPs are checked against **AbuseIPDB** for country and
  abuse score. Private (RFC 1918) addresses are skipped, since they carry no external reputation.
- **Delivery** — a formatted embed is posted to a Discord webhook.

![Parser service](images/parser-status.png)

The service log shows both an external-scanner alert (public IP `8.8.8.8`, enriched with a
US country flag and AbuseIPDB score) and an internal Modbus-write alert (`MES → PLC`):

![Parser log](images/journalctl-parser.png)

The resulting Discord notifications:

![Discord notification](images/discord-notification.png)

Together, Grafana and the Discord pipeline cover the two halves of a modern SOC: **visual
analysis** (SIEM-style, "look and investigate") and **active enrichment and notification**
(SOAR-style, "react to an event").

---

## Testing and validation

Segmentation was verified with controlled tests rather than assumed:

| Test | From → To | Expected | Result |
|------|-----------|----------|--------|
| Modbus read | MES → PLC:502 | Allowed | Registers returned |
| Modbus write (FC6) | MES → PLC:502 | Allowed by FW, alerted by IDS | Alert `sid:9000001` |
| SSH lateral | DMZ → LAN:22 | Dropped | Connection timed out |
| OT egress | PLC → internet | Dropped | 100% packet loss |

A useful diagnostic distinction surfaced during testing: a **permitted** port with no service
returns `Connection refused` immediately (host reached, port closed), while a
**firewall-blocked** port hangs until timeout (packet dropped, no response). The `nc` reaction
alone reveals whether the firewall or the absence of a service is responsible.

---

## Repository layout

```
sova-soc/
├── README.md
├── images/                       # topology, data-flow, dashboards, proof screenshots
├── opnsense/
│   ├── local.rules               # custom Suricata Modbus signature
│   └── restore_modbus_rule.sh    # re-applies rule after GUI rule update
├── ct-plc/
│   └── plc_sim.py                # Modbus TCP PLC simulator
├── ct-mes/
│   ├── mes_read.py               # legitimate Modbus read
│   └── mes_attack.py             # unauthorized Modbus write (FC6)
├── ct-mon/
│   ├── monitoring/
│   │   ├── docker-compose.yml    # Prometheus, Loki, Promtail, Grafana, snmp_exporter
│   │   ├── prometheus/
│   │   ├── loki/
│   │   ├── promtail/
│   │   └── sync_eve.sh           # scp eve.json from OPNsense (cron)
│   └── sova-automation/
│       ├── parser.py             # alert enrichment + Discord notifier
│       └── .env.example          # secret template (no real keys committed)
└── systemd/
    ├── plc-sim.service
    └── sova-parser.service
```

---

## Challenges and lessons learned

Real problems solved during the build — the most instructive part of the project.

- **Custom rules vs. a managed platform.** OPNsense regenerates its Suricata rules directory
  on every rules update, which repeatedly wiped the custom signature. Understanding the
  `installed_rules.yaml` include mechanism and writing a restore script (`kill -USR2` hot
  reload) turned a recurring failure into a one-command recovery.

- **VLAN tags lost to the Proxmox firewall.** Containers initially landed on VLAN 1 instead
  of their tagged VLAN. The cause was Proxmox's per-NIC firewall inserting an intermediate
  bridge that stripped the tag; disabling it on the container NIC restored correct tagging.

- **Reply-to / asymmetric routing.** Because the management host and the OPNsense WAN share
  the same subnet, stateful `reply-to` handling caused management connections to hang. This
  is a lab-specific artifact of managing the firewall from the WAN side; it was resolved by
  disabling `reply-to` and adjusting state binding.

- **ET SCAN rules don't fire on internal traffic.** Emerging Threats scan signatures are
  written for `$EXTERNAL_NET → $HOME_NET`. Internal `nmap` between VLANs (both in `$HOME_NET`)
  doesn't match — a reminder that signature scope matters as much as signature content.
  This is precisely why a purpose-built Modbus rule, not a generic scan rule, detects the OT attack.

- **Log transport fallback.** OPNsense's EVE-over-syslog output did not reach the monitoring
  host reliably, so `eve.json` is synchronized over SSH instead. The parser deduplicates by
  content hash rather than file offset, so a periodically overwritten file never produces
  duplicate notifications.

- **IDS ≠ IPS.** The lab runs Suricata in detection mode: the Modbus write is *alerted* but
  not *blocked* — it reaches the PLC. A production deployment would switch to IPS to drop the
  packet. Knowing the difference (and its trade-offs) is part of the design.

---

## Secrets and configuration

No credentials are committed. The parser reads its Discord webhook and AbuseIPDB API key
from environment variables loaded from a local `.env` file, which is git-ignored:

```bash
# ct-mon/sova-automation/.env  (never committed)
ABUSEIPDB_API_KEY=your_key_here
DISCORD_WEBHOOK_URL=your_webhook_here
```

```python
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY")
WEBHOOK_URL       = os.environ.get("DISCORD_WEBHOOK_URL")
```

A `.env.example` documents the required variables without exposing real values.

### snmp_exporter config

`snmp.yml` is intentionally **not committed** to keep the repository clean: it is the
large upstream snmp_exporter default config with only the SNMP community string changed
to the lab value. Recreate it with:

```bash
curl -fsSL https://raw.githubusercontent.com/prometheus/snmp_exporter/main/snmp.yml -o snmp_exporter/snmp.yml
sed -i 's/community: public/community: <your-community>/' snmp_exporter/snmp.yml
```
---

*SOVA is a home lab built for learning IT/OT security monitoring. It is not a production
system; several components use deliberate lab shortcuts documented above.*
