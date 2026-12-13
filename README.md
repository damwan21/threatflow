# ThreatFlow (C1NE.09)

Threat Intelligence Pipeline for Automated IOC Alerting and Blocking in a Simulated Enterprise Network.
Capstone Project 1, International School, Duy Tan University.

Project page: https://threatflow-site.vercel.app/ (source in `site/`, deployed by Vercel). The old GitHub Pages address redirects there.

ThreatFlow moves public threat intelligence to every Windows workstation and blocks the threat there:

1. **OpenCTI** + `connector-threatflow` pull public feeds (Feodo Tracker, Emerging Threats, IPsum, OpenPhish),
   normalize, deduplicate and score IOCs (Threat Score) and store them as STIX 2.1 Indicators.
2. An OpenCTI trigger calls **Shuffle SOAR** for every new indicator with a score of 70 or higher;
   the workflow "ThreatFlow IOC Sync" also reconciles every 5 minutes.
3. Shuffle publishes the CDB lists `threatflow-ip` / `threatflow-domain` to the **Wazuh** manager.
4. Workstations run **Sysmon** and the **Wazuh agent** (group `threatflow`).
5. Rules 100200 / 100201 match Sysmon Event 3 / 22 against the lists; behaviour rules 100220–100224
   flag execution from user folders and persistence.
6. Wazuh Active Response runs `threatflow-block.ps1`: Windows Firewall block (in + out), hosts sinkhole,
   kill + quarantine of the offending process; every block expires after 900 s.
7. Results come back as rules 100210 / 100211 / 100212 on the Wazuh dashboard.

## Layout

| Path | Content |
|---|---|
| `server/opencti/` | OpenCTI stack and `connector-threatflow` (feeds, scoring, trigger setup) |
| `server/shuffle/` | Shuffle stack and the IOC sync workflow (`threatflow/`) |
| `server/wazuh/` | Wazuh stack, ThreatFlow rules, agent group config |
| `server/tf.py` | SOC operations tool: status, agents, alerts, emergency block / unblock |
| `client/` | Windows client kit: installer, Sysmon config, enforcement script |
| `monitor/` | Read-only status board |
| `lab-vm/` | Isolated malware lab gateway (INetSim) for running samples safely |
| `DEMO.md`, `TESTPLAN.md`, `DEFENSE-QA.md` | Real-malware demo run book, acceptance tests, measured results |

## Validation with real malware

Real samples run only in an isolated Windows 10 lab VM behind the `lab-vm/` gateway (INetSim, only Wazuh ports
reach the server). On 08 Nov 2026 a real sample (SHA-256 `ed91e797…`) contacting its C2 203.202.232.26 was
detected 2.7 s after the Sysmon event and blocked 2.9 s later; the block was removed automatically after 900 s.
On 11 Dec 2026 rule 100220 flagged two real samples as soon as they ran from `Downloads`. See `DEMO.md`.

## Setup (server)

```
cp server/opencti/.env.example server/opencti/.env      # fill in
cp server/shuffle/.env.example server/shuffle/.env      # fill in
cp server/wazuh/.env.example server/wazuh/.env          # fill in
# set the Wazuh API password in server/wazuh/config/wazuh_dashboard/wazuh.yml
# generate Wazuh certificates: docker compose -f server/wazuh/generate-indexer-certs.yml run --rm generator
cd server && ./threatflow.sh up -d
wazuh/threatflow/setup-wazuh.sh
python3 shuffle/threatflow/setup_shuffle.py
python3 opencti/connector-threatflow/setup_trigger.py <webhook_url>
./make-client-kit.sh
```

Scripts read credentials from `server/CREDENTIALS.txt`, which is not in this repository. Copy
`server/CREDENTIALS.example.txt` to `server/CREDENTIALS.txt` and fill in the values; add the webhook URL printed by
`setup_shuffle.py` on the `SHUFFLE webhook:` line.

## Security notes

- Never commit `.env`, `CREDENTIALS.txt` or certificates (see `.gitignore`).
- Management ports (8080, 3001, 5601, 55000) must sit behind a VPN or TLS reverse proxy in production.
- Run real malware only inside the isolated lab VM (`lab-vm/`).
