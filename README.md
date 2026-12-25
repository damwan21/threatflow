<div align="center">

# 🛡️ ThreatFlow

**Public threat intelligence, enforced on the Windows workstation in seconds.**

[![Capstone](https://img.shields.io/badge/Capstone-C1NE.09-FF6A1A?style=for-the-badge)](https://threatflow-site.vercel.app/)
[![University](https://img.shields.io/badge/Duy_Tan-University-1F2937?style=for-the-badge)](https://duytan.edu.vn/)
[![Demo](https://img.shields.io/badge/Live_demo-Vercel-000000?style=for-the-badge&logo=vercel&logoColor=white)](https://threatflow-site.vercel.app/)

[![OpenCTI](https://img.shields.io/badge/OpenCTI-7-0B5FFF?style=flat-square)](https://www.opencti.io/)
[![Shuffle](https://img.shields.io/badge/Shuffle-SOAR-6366F1?style=flat-square)](https://shuffler.io/)
[![Wazuh](https://img.shields.io/badge/Wazuh-4.14.9-3B82F6?style=flat-square)](https://wazuh.com/)
[![Windows](https://img.shields.io/badge/Windows-10_%7C_11-0078D6?style=flat-square&logo=windows&logoColor=white)](https://www.microsoft.com/windows)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white)](https://docs.docker.com/compose/)

[🌐 Project page](https://threatflow-site.vercel.app/) · [📄 Plain-text guide](readme.txt) · [💻 Source](https://github.com/damwan21/threatflow)

</div>

---

> [!NOTE]
> **ThreatFlow** turns public indicators of compromise into a firewall block on every
> Windows workstation — automatically, in seconds, with a 900-second TTL so a wrong
> indicator heals itself.

## ✨ What it does

| Stage | What happens |
|---|---|
| 🌐 **Collect** | OpenCTI + `connector-threatflow` pull Feodo Tracker, Emerging Threats, IPsum and OpenPhish every hour |
| 🧠 **Score** | Normalise, deduplicate and score IOCs (Threat Score = best source confidence + 5 per extra confirming source) as STIX 2.1 indicators |
| 🔀 **Orchestrate** | A new indicator with score ≥ 70 fires a webhook to Shuffle SOAR; a 5-minute schedule also reconciles every indicator |
| 📦 **Distribute** | Shuffle writes the CDB lists `threatflow-ip` / `threatflow-domain` to Wazuh and reloads the ruleset without a restart |
| 👁️ **Detect** | Sysmon on every workstation reports Event 3 (network), 22 (DNS) and 1 (process); Wazuh rules 100200/100201 and 100220–100224 match |
| 🔒 **Respond** | Active Response runs `threatflow-block.ps1`: firewall in+out, hosts sinkhole, kill + quarantine — every block expires after 900 s |
| 📊 **Report** | Alerts and enforcement results return to the Wazuh dashboard as rules 100210 / 100211 / 100212 |

## 🧭 Pipeline at a glance

```mermaid
flowchart TD
    F["🌐 Public CTI feeds<br/>Feodo Tracker · ET Open · IPsum · OpenPhish"] -->|hourly| O["🧠 OpenCTI 7<br/>normalise · dedupe · Threat Score"]
    O -->|"new indicator · score ≥ 70"| S["🔀 Shuffle SOAR<br/>allowlist · write CDB lists"]
    O -.->|"every 5 min"| S
    S -->|Wazuh API| W["🛡️ Wazuh manager<br/>CDB lists · rules 100200/100201/100220–224"]
    W -->|"agent group: threatflow"| H["💻 Windows workstations<br/>Sysmon + Wazuh agent"]
    H -->|"Sysmon Event 3 / 22"| W
    W -->|Active Response| B["🔒 threatflow-block.ps1<br/>firewall · sinkhole · quarantine"]
    B -->|"TTL 900 s"| H

    classDef ember fill:#FF6A1A,stroke:#1a1a1a,color:#111,font-weight:bold;
    classDef dark fill:#1F2937,stroke:#FF6A1A,color:#fff;
    class O,S,W ember;
    class F,H,B dark;
```

## ⚡ How it works in detail

1. **OpenCTI + connector** — `server/opencti/connector-threatflow/feeds.py` pulls and scores indicators, stored as STIX 2.1.
2. **Trigger** — `setup_trigger.py` registers a notifier + trigger for the `shuffle-soar` account: new indicator, score ≥ 70 → webhook.
3. **Shuffle workflow** — `ThreatFlow IOC Sync` runs `sync_iocs.py`: reads live indicators, removes protected assets, writes CDB lists, pushes to Wazuh API and reloads rules.
4. **Agent sync** — manager pushes the `threatflow` agent-group configuration (Sysmon channels, Active Response) over TCP 1514.
5. **Telemetry** — `client/sysmon-config.xml` records process, network and DNS events; the Wazuh agent forwards them.
6. **Match + respond** — rules 100200/100201 match IOC lists; 100220–100224 flag execution from user folders and persistence (Run key, Startup, service, scheduled task). Active Response runs `client/threatflow-block.ps1`: IP → Windows Firewall (in + out); domain → hosts sinkhole `0.0.0.0`; offending process started from a user folder → kill + quarantine in `C:\ProgramData\ThreatFlow\quarantine`. Every block lifts after 900 s.
7. **Report** — Wazuh Dashboard shows level-12 IOC alerts with process, PID and user, plus enforcement results (100210 success / 100211 failed or skipped).

> [!TIP]
> Two layers prevent wrong blocks: Shuffle drops private IPs, the server IP, public DNS and top domains, then the script on the workstation re-checks the allowlist and logs `skipped` instead of blocking.

## 🧩 Repository layout

```
threatflow/
├── readme.txt, README.md        # This guide (plain text + GitHub version)
├── client/                      # Windows client kit: installer, Sysmon config, block script, demo scripts
├── server/
│   ├── opencti/                 # OpenCTI stack + connector-threatflow (feeds, scoring, trigger)
│   ├── shuffle/                 # Shuffle SOAR stack + IOC sync workflow
│   ├── wazuh/                   # Wazuh stack, ThreatFlow rules, agent group config
│   ├── tf.py                    # SOC operations tool
│   ├── threatflow.sh            # docker compose wrapper for all three stacks
│   ├── make-client-kit.sh       # builds threatflow-client.zip
│   └── CREDENTIALS.example.txt  # copy to CREDENTIALS.txt and fill in
├── monitor/                     # Read-only status board (port 8085)
├── lab-vm/                      # Isolated INetSim gateway for the malware lab
├── site/                        # Showcase page source (Vercel)
└── docs/                        # GitHub Pages redirect to the Vercel site
```

## 🚀 Quick start

### 1. Prerequisites

| Where | Needs |
|---|---|
| **Server** (Ubuntu 22.04 x86_64 tested) | Docker Engine + Compose plugin, Python 3.10+, `requests`, `urllib3`, `git`, `curl`, `openssl`, `sudo`; 8 GB RAM (16 GB recommended), 4 vCPU, 60 GB disk |
| **Ports** | 1514/tcp, 1515/tcp (agents), 8080 (OpenCTI), 3001 (Shuffle), 5601 (Wazuh dashboard), 55000 (Wazuh API), 8085 (monitor, optional) |
| **Client** | Windows 10/11 x64, Administrator, PowerShell 5.1, reachable TCP 1514/1515 to the server |

### 2. Clone & install dependencies

```bash
git clone git@github.com:damwan21/threatflow.git
cd threatflow

sudo apt update
sudo apt install -y git python3 python3-pip curl openssl
sudo pip3 install requests urllib3
# Docker Engine + Compose plugin: https://docs.docker.com/engine/install/ubuntu/

# Wazuh Indexer needs a higher mmap count
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-wazuh.conf
sudo sysctl --system
```

### 3. Configure

```bash
cp server/opencti/.env.example  server/opencti/.env
cp server/shuffle/.env.example  server/shuffle/.env
cp server/wazuh/.env.example    server/wazuh/.env
cp server/CREDENTIALS.example.txt server/CREDENTIALS.txt
```

- Fill in every empty variable in the three `.env` files (OpenCTI tokens/keys, Shuffle API key/encryption key, Wazuh passwords).
- Set the Wazuh API password in `server/wazuh/config/wazuh_dashboard/wazuh.yml` (`<WAZUH_API_PASSWORD>`).
- Fill in real values in `server/CREDENTIALS.txt`, keeping the exact line format — scripts parse it with regex. The enrollment password and `SHUFFLE webhook` line are added in the next steps.
- Replace `<SERVER_IP>` in `server/make-client-kit.sh` (`MANAGER=`) and `server/shuffle/threatflow/setup_shuffle.py` (`HOST=`).

<details>
<summary>🔑 <b>CREDENTIALS.txt format</b></summary>

```text
WAZUH dashboard  https://<SERVER_IP>:5601  user: <user>  pass: <password>
WAZUH API (55000) user: <user> pass: <password>
WAZUH kibanaserver pass: <password>
OPENCTI          http://<SERVER_IP>:8080  user: <email>  pass: <password>
OPENCTI API token: <token>
SHUFFLE          http://<SERVER_IP>:3001 (https :3443)  user: <user>  pass: <password>
SHUFFLE API key: <key>
SHUFFLE webhook: <filled in step 5>
WAZUH agent enrollment password: <auto-generated in step 4>
OPENCTI shuffle-soar token: <token>
ABUSECH Auth-Key: <key>
```
</details>

### 4. Deploy the server

```bash
cd server

# one-time: Wazuh indexer certificates
cd wazuh && sudo docker compose -f generate-indexer-certs.yml run --rm generator && cd ..

# start all three stacks (Wazuh, OpenCTI, Shuffle)
./threatflow.sh up -d
docker compose -p opencti -f opencti/docker-compose.yml up -d --build connector-threatflow
# wait 3-5 min, then check: docker ps

# load ThreatFlow rules, CDB lists and the threatflow agent group into Wazuh
wazuh/threatflow/setup-wazuh.sh

# create the Shuffle workflow; copy the printed webhook_url into CREDENTIALS.txt
python3 shuffle/threatflow/setup_shuffle.py

# register the OpenCTI notifier + trigger for that webhook
python3 opencti/connector-threatflow/setup_trigger.py <webhook_url>

# build the Windows client kit (fills in server IP + enrollment password)
./make-client-kit.sh
```

### 5. Deploy on a Windows workstation

```powershell
scp <user>@<SERVER_IP>:~/threatflow/threatflow-client.zip $HOME\Downloads\
Expand-Archive $HOME\Downloads\threatflow-client.zip -DestinationPath $HOME\Downloads

cd $HOME\Downloads\threatflow-client
Set-ExecutionPolicy -Scope Process Bypass
.\install-threatflow.ps1
```

The installer checks TCP 1514/1515, installs Sysmon with `sysmon-config.xml`, installs the Wazuh agent in group `threatflow`, places the enforcement script and restarts `WazuhSvc`. When it prints `OK: agent ... da ket noi`, verify on the server:

```bash
python3 server/tf.py agents     # active · group=['threatflow'] · config=synced
```

Quick self-test on the workstation:

```powershell
.\demo.ps1 domain      # should print "BI CHAN"
.\reset-demo.ps1       # remove the demo block
.\demo.ps1 ip
```

### 6. Run the monitor (optional)

```bash
nohup python3 monitor/app.py >> monitor/monitor.log 2>&1 &
# http://<SERVER_IP>:8085 — credentials are generated in monitor/monitor-credentials.txt
pkill -f monitor/app.py   # stop
```

## 🛠️ Operations

```bash
cd server
./threatflow.sh ps          # status of all stacks
./threatflow.sh logs -f     # follow logs
./threatflow.sh stop        # stop
./threatflow.sh down        # remove
```

| Command | Purpose |
|---|---|
| `python3 tf.py status` | Stack health + IOC counts currently distributed |
| `python3 tf.py agents` | Workstation status, heartbeat, group, config sync |
| `python3 tf.py has <ip\|domain>` | Is the IOC in the distributed CDB list? |
| `python3 tf.py add-ioc <ip\|domain> [score]` | Add IOC as an analyst in OpenCTI |
| `python3 tf.py del-ioc <ip\|domain>` | Remove IOC |
| `python3 tf.py sync` | Force Shuffle to sync OpenCTI → Wazuh now |
| `python3 tf.py alerts [n]` | Last n ThreatFlow alerts with detection latency |
| `python3 tf.py block <agent_id> <ip\|domain>` | Emergency SOC block on a workstation |
| `python3 tf.py unblock <agent_id> <ip\|domain>` | Emergency unblock |
| `python3 tf.py reset-lab` | Remove lab test IOCs |

## 🧪 Validated on real malware

Real samples run only inside an isolated Windows 10 VM behind the `lab-vm/` gateway (INetSim; only Wazuh ports reach the server). Take a clean snapshot before running and revert afterwards. See `lab-vm/README.md`.

| Date | Host | Sample | Result |
|---|---|---|---|
| 08 Nov 2026 | DESKTOP-DU5Q8PB | `ed91e797…` → C2 `203.202.232.26:14641` | Rule 100200 alert after **2.7 s**; IP blocked **2.9 s** later; removed after 900 s |
| 08 Nov 2026 | DESKTOP-B90A8LN | `ed91e797…` | Rule 100200 after **0.8 s**; blocked after **12.2 s** |
| 11 Dec 2026 | OPREKIN-PC, QUOCDAT | `8ae9be88…`, `ed91e797…` | Rule 100220 fired 9× as samples ran from `Downloads` |

## 📊 Measured results

| ID | Requirement | Measured |
|---|---|---|
| QA01 | Indicator reaches Wazuh lists within 180 s | 75–123 s |
| QA02 | Median endpoint event → alert ≤ 10 s | 2.7 s · 0.8 s |
| QA03 | Median alert → applied block ≤ 10 s | 2.9 s · 12.2 s (over target, flagged) |
| ENF-04 | Every block removes itself after 900 s | 900 s |
| MON-02 | Rule 100220 flags programs started from user folders | 9 alerts, 2 real samples |
| ING-01 | Indicators collected and scored in OpenCTI | 21,494 |
| DIS-03 | Indicators distributed as CDB lists | 1,206 IP · 16,534 domain |

## ⚠️ Known limits

- Matching runs on the Wazuh manager: a workstation that loses its agent connection gets no detection.
- Malware with its own DNS-over-HTTPS client hides DNS queries; only the IP path remains.
- File-hash indicators are stored in OpenCTI but not matched on the endpoint yet.
- Enforcement targets Windows 10/11 only.
- Management interfaces must sit behind a VPN or TLS reverse proxy before production use.

## 👥 Team C1NE.09

| Member | Role |
|---|---|
| **Huỳnh Đông Quang** | Leader · Wazuh, Sysmon, malware lab |
| **Lê Công Thái Bảo** | CTI and OpenCTI |
| **Trần Đức Trọng** | SOAR and integration |
| **Nguyễn Quốc Đạt** | Enforcement and testing |
| **MSc. Trần Bàn Thạch** | Mentor |

## 🔐 Security notes

- Never commit `.env`, `CREDENTIALS.txt`, `monitor-credentials.txt` or certificates (covered by `.gitignore`).
- Copy `server/CREDENTIALS.example.txt` to `server/CREDENTIALS.txt` locally on the server only.
- Run real malware only inside the isolated lab VM (`lab-vm/`).

---

<div align="center">

**ThreatFlow · Capstone Project 1 · International School, Duy Tan University**

[⬆ Back to top](#️-threatflow)

</div>
