===============================================================================
   ______  __  __  ___    _    ____  ____  _____  _     ___        __
  /_  __/ / / / / /   |  /   |/ __ \/ __ \/ ___/ | |   / / /   ____/ /__
   / /   / /_/ / / /| | / /| |/ /_/ / /_/ / __/  | |  / / /   / __  / _ \
  / /   / __  / / ___ |/ ___ / _, _/ ____/ /___  | |_/ / /___/ /_/ /  __/
 /_/   /_/ /_/_/_/  |_/_/  |_/_/ |_/_/    \____/  |___/\____/\____/\___/
===============================================================================
   THREATFLOW  *  SOURCE CODE (C1NE.09)
   Threat Intelligence Pipeline for Automated IOC Alerting and Blocking
   in a Simulated Enterprise Network
   Capstone Project 1 - International School, Duy Tan University
===============================================================================

GitHub repository : git@github.com:damwan21/threatflow.git
Project page      : https://threatflow-site.vercel.app/  (source in site/)

-------------------------------------------------------------------------------
1. 🎯 INTRODUCTION
-------------------------------------------------------------------------------
ThreatFlow automatically carries threat intelligence (IOCs) from public
sources down to Windows workstations and blocks the threat right on the
workstation:

  1) OpenCTI + connector-threatflow pulls public feeds (Feodo Tracker,
     Emerging Threats, IPsum, OpenPhish), normalises, deduplicates and scores
     IOCs (Threat Score = highest source confidence + 5 points per extra
     confirming source) and stores them as STIX 2.1 Indicators.
  2) An OpenCTI Trigger sends a webhook to Shuffle SOAR when a new Indicator
     has score >= 70; the "ThreatFlow IOC Sync" workflow also runs every
     5 minutes.
  3) Shuffle writes the CDB lists threatflow-ip / threatflow-domain and
     publishes them to the Wazuh manager through the Wazuh API.
  4) The Wazuh manager pushes the "threatflow" agent-group configuration to
     the workstations.
  5) Windows workstations run Sysmon + Wazuh agent and send Event 3 (network
     connection), Event 22 (DNS query) and Event 1 (process) to the server.
  6) Wazuh rules 100200/100201 match IOCs (level 12); rules 100220-100224 flag
     suspicious behaviour; Active Response "threatflow-block" runs on the
     workstation:
       - IP     -> block with Windows Firewall (in + out)
       - domain -> sinkhole 0.0.0.0 in the hosts file
       - process launched from a user folder -> kill + quarantine the file
     Every block is removed automatically after 900 seconds (15 minutes).
  7) Results return to the dashboard as rules 100210 / 100211 / 100212.

Components:
  - server/opencti   : OpenCTI stack + connector-threatflow (feeds, scoring, trigger)
  - server/shuffle   : Shuffle SOAR stack + IOC sync workflow
  - server/wazuh     : Wazuh stack, ThreatFlow rules, agent group config
  - server/tf.py     : SOC operations tool (status, agents, alerts, block/unblock...)
  - client/          : Windows workstation kit (installer, Sysmon config, block script)
  - monitor/         : read-only status board (port 8085)
  - lab-vm/          : INetSim gateway for the isolated malware lab

-------------------------------------------------------------------------------
   DATA PIPELINE DIAGRAM

   +------------------+     +------------------+     +------------------+
   |  PUBLIC CTI      |     |  OPENCTI 7       |     |  SHUFFLE SOAR    |
   |  Feodo / ET /    | --> |  normalize       | --> |  score >= 70     |
   |  IPsum /OpenPhish|     |  dedupe          |     |  write CDB lists |
   +------------------+     |  Threat Score    |     +---------+--------+
                            +------------------+               |
                                                             v (Wazuh API)
   +------------------+     +------------------+     +------------------+
   |  WINDOWS 10/11   | <-- |  WAZUH MANAGER   | <-- |  CDB LISTS       |
   |  Sysmon + agent  |     |  rules 100200/   |     |  threatflow-ip   |
   |  threatflow-block| --> |  201/220..224    |     |  threatflow-dom  |
   +------------------+     +------------------+     +------------------+
             ^  alert level 12 / active response (TTL 900 s)  |
             +------------------------------------------------+

   Collect -> Score -> Orchestrate -> Distribute -> Detect -> Respond -> Report

-------------------------------------------------------------------------------
2. 📋 SYSTEM REQUIREMENTS
-------------------------------------------------------------------------------
Server (Linux, tested on Ubuntu 22.04 Server x86_64):
  - Docker Engine + Docker Compose plugin (docker compose)
  - Python 3.10 or newer, pip
  - Python packages: requests, urllib3 (connector-threatflow installs pycti inside Docker)
  - git, curl, openssl, sudo
  - Minimum resources: 8 GB RAM, 4 vCPU, 60 GB disk (16 GB RAM recommended)
  - Ports to open: 1514/tcp, 1515/tcp (Wazuh agent), 8080/tcp (OpenCTI),
    3001/tcp (Shuffle), 5601/tcp (Wazuh Dashboard), 55000/tcp (Wazuh API),
    8085/tcp (monitor, optional)
  - Management ports (8080, 3001, 5601, 55000) should sit behind a VPN or
    TLS reverse proxy

Workstation (client):
  - Windows 10/11 x64, Administrator privileges
  - Able to reach the server on TCP 1514 and 1515
  - PowerShell 5.1, Sysmon, Wazuh Agent (the installer downloads them)

Optional (real malware lab):
  - Laptop >= 16 GB RAM, VMware Workstation, Ubuntu Server 22.04 ISO,
    Windows 10 VM; see lab-vm/README.md

-------------------------------------------------------------------------------
3. 📁 DIRECTORY STRUCTURE
-------------------------------------------------------------------------------
threatflow/
|-- readme.txt                 (this guide)
|-- README.md                  (GitHub landing page)
|-- .gitignore
|-- client/
|   |-- install-threatflow.ps1  (installs Sysmon + Wazuh agent + block script)
|   |-- sysmon-config.xml
|   |-- threatflow-block.ps1    (enforcement: firewall, hosts, quarantine)
|   |-- threatflow-block.cmd
|   |-- demo.ps1                (demo: .\demo.ps1 domain | ip)
|   `-- reset-demo.ps1          (removes demo results)
|-- server/
|   |-- threatflow.sh           (controls all 3 docker compose stacks)
|   |-- tf.py                   (SOC operations tool)
|   |-- make-client-kit.sh      (packages client/ into threatflow-client.zip)
|   |-- CREDENTIALS.example.txt (template - copy to CREDENTIALS.txt)
|   |-- opencti/                (docker-compose.yml, .env.example, connector-threatflow/)
|   |-- shuffle/                (docker-compose.yml, .env.example, threatflow/)
|   `-- wazuh/                  (docker-compose.yml, .env.example, config/, threatflow/)
|-- monitor/                    (app.py, index.html)
|-- lab-vm/                     (gateway-setup.sh, README.md)
|-- site/                       (showcase page, deployed on Vercel)
`-- docs/                       (GitHub Pages redirect -> Vercel)

-------------------------------------------------------------------------------
4. ⚙️ INSTALLATION
-------------------------------------------------------------------------------
4.1. Get the source code from GitHub
    git clone git@github.com:damwan21/threatflow.git
    cd threatflow
  (HTTPS also works: git clone https://github.com/damwan21/threatflow.git)

4.2. Install dependencies on the server
    sudo apt update
    sudo apt install -y git python3 python3-pip curl openssl
    sudo pip3 install requests urllib3
    # Install Docker Engine + Compose plugin from the official docs:
    # https://docs.docker.com/engine/install/ubuntu/
    docker --version && docker compose version

4.3. Raise max_map_count for Wazuh Indexer (once, as root)
    sudo sysctl -w vm.max_map_count=262144
    echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-wazuh.conf
    sudo sysctl --system

-------------------------------------------------------------------------------
5. 🔧 CONFIGURATION
-------------------------------------------------------------------------------
5.1. Environment files (.env) for each stack
    cp server/opencti/.env.example  server/opencti/.env
    cp server/shuffle/.env.example  server/shuffle/.env
    cp server/wazuh/.env.example    server/wazuh/.env
  Open each .env file and fill in every empty variable:
    - opencti/.env : OPENCTI_VERSION, OPENCTI_ADMIN_EMAIL, OPENCTI_ADMIN_PASSWORD,
                     OPENCTI_ADMIN_TOKEN, OPENCTI_ENCRYPTION_KEY, MINIO_*,
                     RABBITMQ_*, CONNECTOR_OPENCTI_ID, CONNECTOR_MITRE_ID, ...
    - shuffle/.env : SHUFFLE_DEFAULT_USERNAME/PASSWORD/APIKEY, SHUFFLE_ENCRYPTION_MODIFIER,
                     SHUFFLE_OPENSEARCH_*, BASE_URL, ...
    - wazuh/.env   : INDEXER_PASSWORD, API_PASSWORD, DASHBOARD_PASSWORD, ...
  See the comments in each stack's docker-compose.yml and
  server/wazuh/config/wazuh_dashboard/wazuh.yml.

5.2. Wazuh Dashboard password
  Edit server/wazuh/config/wazuh_dashboard/wazuh.yml and replace
    password: "<WAZUH_API_PASSWORD>"
  with the real API password (matching API_PASSWORD in wazuh/.env).

5.3. CREDENTIALS.txt (required, never commit it to git)
    cp server/CREDENTIALS.example.txt server/CREDENTIALS.txt
  Fill in the real values keeping the exact line format (the scripts parse
  this file with regex):
    WAZUH dashboard  https://<SERVER_IP>:5601  user: <user>  pass: <password>
    WAZUH API (55000) user: <user> pass: <password>
    WAZUH kibanaserver pass: <password>
    OPENCTI          http://<SERVER_IP>:8080  user: <email>  pass: <password>
    OPENCTI API token: <token>
    SHUFFLE          http://<SERVER_IP>:3001 (https :3443)  user: <user>  pass: <password>
    SHUFFLE API key: <key>
    SHUFFLE webhook: <filled in step 6.4>
    WAZUH agent enrollment password: <auto-generated in step 6.3>
    OPENCTI shuffle-soar token: <token>
    ABUSECH Auth-Key: <key>
  Note: the "WAZUH agent enrollment password" line is appended by
  setup-wazuh.sh if missing; the "SHUFFLE webhook" line must be filled in
  before running tf.py.

5.4. Server address in scripts
  Replace <SERVER_IP> in:
    - server/make-client-kit.sh  (MANAGER=<SERVER_IP>)
    - server/shuffle/threatflow/setup_shuffle.py (HOST="<SERVER_IP>")
    - server/opencti/connector-threatflow/setup_trigger.py (webhook URL is passed as an argument)

-------------------------------------------------------------------------------
6. 🚀 SERVER DEPLOYMENT
-------------------------------------------------------------------------------
Run all commands from the server/ directory.

6.1. Generate Wazuh Indexer certificates (first time only)
    cd server/wazuh
    sudo docker compose -f generate-indexer-certs.yml run --rm generator
    cd ..

6.2. Start all three stacks (Wazuh, OpenCTI, Shuffle)
    cd server
    ./threatflow.sh up -d
    # Wait 3-5 minutes for OpenCTI/Wazuh to become healthy; check:
    docker ps
    # Build the ThreatFlow connector (first time or after connector changes):
    docker compose -p opencti -f opencti/docker-compose.yml up -d --build connector-threatflow

6.3. Load the ThreatFlow configuration into Wazuh
    wazuh/threatflow/setup-wazuh.sh
    # The script creates CDB lists, loads rules, creates the "threatflow"
    # group, pushes agent.conf, generates the agent enrollment password and
    # recreates the manager container.

6.4. Create the Shuffle workflow "ThreatFlow IOC Sync"
    python3 shuffle/threatflow/setup_shuffle.py
    # The script prints JSON containing "webhook_url". Copy that URL into
    # the "SHUFFLE webhook: <url>" line in server/CREDENTIALS.txt

6.5. Create the OpenCTI notifier + trigger to Shuffle
    python3 opencti/connector-threatflow/setup_trigger.py <webhook_url>
    # Replace <webhook_url> with the value from step 6.4

6.6. Build the Windows workstation client kit
    ./make-client-kit.sh
    # Creates threatflow-client.zip in the parent folder (threatflow/), with
    # the server IP and agent enrollment password already filled in.

6.7. Verify the system
    python3 tf.py status
    python3 tf.py agents
    python3 tf.py alerts 20

-------------------------------------------------------------------------------
7. 💻 WINDOWS WORKSTATION DEPLOYMENT AND RUN
-------------------------------------------------------------------------------
7.1. Copy the kit to the workstation (PowerShell):
    scp <user>@<SERVER_IP>:~/threatflow/threatflow-client.zip $HOME\Downloads\
    Expand-Archive $HOME\Downloads\threatflow-client.zip -DestinationPath $HOME\Downloads

7.2. Open PowerShell (Run as Administrator) in the threatflow-client folder:
    Set-ExecutionPolicy -Scope Process Bypass
    .\install-threatflow.ps1
  The installer will:
    - Check TCP 1514/1515 connectivity to the server
    - Download and install Sysmon with sysmon-config.xml
    - Download and install the Wazuh Agent (group "threatflow", register with manager)
    - Place the enforcement script threatflow-block.ps1
    - Restart WazuhSvc
  Success is reported as "OK: agent ... da ket noi".

7.3. Verify on the server:
    python3 server/tf.py agents
  The workstation must be active, group=['threatflow'], config=synced.

7.4. Quick demo on the workstation (no malware needed):
    .\demo.ps1 domain      # should print "BI CHAN"
    .\reset-demo.ps1       # remove the demo block
    .\demo.ps1 ip          # IP block demo (optional)

-------------------------------------------------------------------------------
8. 📊 RUNNING THE MONITOR (STATUS BOARD - OPTIONAL)
-------------------------------------------------------------------------------
  On the server, from the threatflow/ root directory:
    nohup python3 monitor/app.py >> monitor/monitor.log 2>&1 &
  Open: http://<SERVER_IP>:8085
  Login credentials are generated in monitor/monitor-credentials.txt
  (not in git, do not submit it).
  Stop: pkill -f monitor/app.py
  Requirements: server/CREDENTIALS.txt must be complete; the monitor reads
  Docker, Wazuh API :55000 and OpenCTI GraphQL :8080 directly.

-------------------------------------------------------------------------------
9. 🧪 OPERATIONS AND TESTING
-------------------------------------------------------------------------------
9.1. Control the stacks (from server/):
    ./threatflow.sh ps
    ./threatflow.sh logs -f
    ./threatflow.sh stop
    ./threatflow.sh down

9.2. Operations tool tf.py (from server/):
    python3 tf.py status                       # system health + distributed IOC counts
    python3 tf.py agents                       # workstation status
    python3 tf.py has <ip|domain>              # is the IOC in the CDB list?
    python3 tf.py add-ioc <ip|domain> [score]  # add an IOC as an OpenCTI analyst
    python3 tf.py del-ioc <ip|domain>          # delete an IOC
    python3 tf.py sync                         # force Shuffle to sync OpenCTI -> Wazuh now
    python3 tf.py alerts [n]                   # last n ThreatFlow alerts
    python3 tf.py block <agent_id> <ip|domain> # emergency block on a workstation
    python3 tf.py unblock <agent_id> <ip|domain> # emergency unblock
    python3 tf.py reset-lab                    # remove lab test IOCs

9.3. Acceptance testing and real-malware demo in the isolated lab:
     see lab-vm/README.md (run malware only inside the isolated VM).
     WARNING: run malware only in an isolated VM, never on a personal
     machine; take a clean snapshot first and revert afterwards.

9.4. Web interfaces:
    - OpenCTI        : http://<SERVER_IP>:8080
    - Shuffle        : http://<SERVER_IP>:3001
    - Wazuh Dashboard: https://<SERVER_IP>:5601
    - Monitor        : http://<SERVER_IP>:8085

-------------------------------------------------------------------------------
10. ⚠️ TROUBLESHOOTING
-------------------------------------------------------------------------------
- Installer cannot connect on 1514/1515: school network blocks the port ->
  use a phone hotspot or open the firewall.
- Agent not Active: check C:\Program Files (x86)\ossec-agent\ossec.log.
- IOC alert fires but no block: check C:\ProgramData\ThreatFlow\actions.log.
- demo.ps1 domain never blocks: run it from PowerShell (browsers using
  DNS-over-HTTPS do not generate Sysmon Event 22).
- OpenCTI unhealthy / ENOTFOUND in logs: Docker internal DNS broken ->
  cd server/opencti && docker compose restart (same for wazuh).
- Want an immediate IOC sync: python3 tf.py sync.
- Wazuh Indexer max virtual memory error: repeat step 4.3.

-------------------------------------------------------------------------------
11. 🔄 REINSTALL FROM SCRATCH (SERVER)
-------------------------------------------------------------------------------
  cd server
  ./threatflow.sh up -d
  docker compose -p opencti -f opencti/docker-compose.yml up -d --build connector-threatflow
  wazuh/threatflow/setup-wazuh.sh
  python3 shuffle/threatflow/setup_shuffle.py
  python3 opencti/connector-threatflow/setup_trigger.py <webhook_url>
  ./make-client-kit.sh

-------------------------------------------------------------------------------
12. 🔐 SECURITY NOTES
-------------------------------------------------------------------------------
- Never commit .env, CREDENTIALS.txt, monitor-credentials.txt or certificates
  (covered by .gitignore). Create .env / CREDENTIALS.txt locally on the
  server only; they are not part of the submitted source package.
- Management ports (8080, 3001, 5601, 55000) must sit behind a VPN or TLS
  reverse proxy in production.
- Run real malware only inside the isolated lab VM (lab-vm/).
===============================================================================
