===============================================================================
   ______  __  __  ___    _    ____  ____  _____  _     ___        __
  /_  __/ / / / / /   |  /   |/ __ \/ __ \/ ___/ | |   / / /   ____/ /__
   / /   / /_/ / / /| | / /| |/ /_/ / /_/ / __/  | |  / / /   / __  / _ \
  / /   / __  / / ___ |/ ___ / _, _/ ____/ /___  | |_/ / /___/ /_/ /  __/
 /_/   /_/ /_/_/_/  |_/_/  |_/_/ |_/_/    \____/  |___/\____/\____/\___/
===============================================================================
   THREATFLOW  *  MA NGUON (C1NE.09)
   Threat Intelligence Pipeline for Automated IOC Alerting and Blocking
   in a Simulated Enterprise Network
   Capstone Project 1 - International School, Duy Tan University
===============================================================================

Repo GitHub goc : git@github.com:damwan21/threatflow.git
Trang gioi thieu : https://threatflow-site.vercel.app/  (ma nguon trong site/)

-------------------------------------------------------------------------------
1. 🎯 GIOI THIEU HE THONG
-------------------------------------------------------------------------------
ThreatFlow tu dong dua tinh bao mang (IOC) tu nguon cong khai xuong cac may
tram Windows va chan moi nguy hiem ngay tren may tram:

  1) OpenCTI + connector-threatflow keo feed cong khai (Feodo Tracker,
     Emerging Threats, IPsum, OpenPhish), chuan hoa, gop trung, cham Threat
     Score (do tin cay nguon cao nhat + 5 diem/nguon xac nhan them) va luu
     thanh STIX 2.1 Indicator.
  2) OpenCTI Trigger gui webhook sang Shuffle SOAR khi co Indicator moi co
     score >= 70; workflow "ThreatFlow IOC Sync" cung chay lai moi 5 phut.
  3) Shuffle tao CDB list threatflow-ip / threatflow-domain va day sang Wazuh
     manager qua Wazuh API.
  4) Wazuh manager day cau hinh nhom agent "threatflow" xuong may tram.
  5) May tram Windows chay Sysmon + Wazuh agent, gui Event 3 (ket noi mang),
     Event 22 (DNS) va Event 1 (tien trinh) len server.
  6) Wazuh rule 100200/100201 so khop IOC (level 12), rule 100220-100224 bat
     hanh vi dang ngo; Active Response "threatflow-block" chay tren may tram:
       - IP     -> chan Windows Firewall (in + out)
       - domain -> sinkhole 0.0.0.0 trong file hosts
       - tien trinh chay tu thu muc nguoi dung -> kill + cach ly file
     Moi lenh chan tu go sau 900 giay (15 phut).
  7) Ket qua tra ve dashboard qua rule 100210 / 100211 / 100212.

Cac thanh phan:
  - server/opencti   : OpenCTI stack + connector-threatflow (feeds, scoring, trigger)
  - server/shuffle   : Shuffle SOAR stack + workflow dong bo IOC
  - server/wazuh     : Wazuh stack, rule ThreatFlow, cau hinh agent group
  - server/tf.py     : cong cu van hanh SOC (status, agents, alerts, block/unblock...)
  - client/          : bo cai may tram Windows (installer, Sysmon config, script chan)
  - monitor/         : bang theo doi trang thai (chi doc, port 8085)
  - lab-vm/          : gateway INetSim cho lab ma doc co lap

-------------------------------------------------------------------------------
   SO DO LUONG DU LIEU (PIPELINE)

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
2. 📋 YEU CAU HE THONG
-------------------------------------------------------------------------------
Server (Linux, da thu nghiem Ubuntu 22.04 Server x86_64):
  - Docker Engine + Docker Compose plugin (docker compose)
  - Python 3.10 tro len, pip
  - Cac goi Python: requests, urllib3 (connector-threatflow cai pycti trong Docker)
  - git, curl, openssl, sudo
  - Tai nguyen toi thieu: 8 GB RAM, 4 vCPU, 60 GB disk (khuyen nghi 16 GB RAM)
  - Cac cong can mo: 1514/tcp, 1515/tcp (Wazuh agent), 8080/tcp (OpenCTI),
    3001/tcp (Shuffle), 5601/tcp (Wazuh Dashboard), 55000/tcp (Wazuh API),
    8085/tcp (monitor, tuy chon)
  - Cac cong quan tri (8080, 3001, 5601, 55000) nen dat sau VPN / TLS proxy

May tram (client):
  - Windows 10/11 x64, quyen Administrator
  - Ket noi duoc toi server qua TCP 1514 va 1515
  - PowerShell 5.1, Sysmon, Wazuh Agent (installer tu tai)

Tuy chon (lab ma doc that):
  - Laptop >= 16 GB RAM, VMware Workstation, ISO Ubuntu Server 22.04,
    VM Windows 10; xem lab-vm/README.md

-------------------------------------------------------------------------------
3. 📁 CAU TRUC THU MUC
-------------------------------------------------------------------------------
threatflow/
|-- readme.txt                 (tai lieu huong dan nay)
|-- README.md                  (ban trinh bay tren GitHub)
|-- .gitignore
|-- client/
|   |-- install-threatflow.ps1  (cai Sysmon + Wazuh agent + script chan)
|   |-- sysmon-config.xml
|   |-- threatflow-block.ps1    (thuc thi chan: firewall, hosts, quarantine)
|   |-- threatflow-block.cmd
|   |-- demo.ps1                (demo: .\demo.ps1 domain | ip)
|   `-- reset-demo.ps1          (go ket qua demo)
|-- server/
|   |-- threatflow.sh           (dieu khien ca 3 stack docker compose)
|   |-- tf.py                   (cong cu van hanh SOC)
|   |-- make-client-kit.sh      (dong goi client/ thanh threatflow-client.zip)
|   |-- CREDENTIALS.example.txt (mau file mat khau - phai chep thanh CREDENTIALS.txt)
|   |-- opencti/                (docker-compose.yml, .env.example, connector-threatflow/)
|   |-- shuffle/                (docker-compose.yml, .env.example, threatflow/)
|   `-- wazuh/                  (docker-compose.yml, .env.example, config/, threatflow/)
|-- monitor/                    (app.py, index.html)
|-- lab-vm/                     (gateway-setup.sh, README.md)
|-- site/                       (trang showcase, deploy tren Vercel)
`-- docs/                       (trang redirect GitHub Pages -> Vercel)

-------------------------------------------------------------------------------
4. ⚙️ CAI DAT
-------------------------------------------------------------------------------
4.1. Lay ma nguon tu GitHub
    git clone git@github.com:damwan21/threatflow.git
    cd threatflow
  (Co the dung HTTPS: git clone https://github.com/damwan21/threatflow.git)

4.2. Cai cac goi phu thuoc tren server
    sudo apt update
    sudo apt install -y git python3 python3-pip curl openssl
    sudo pip3 install requests urllib3
    # Cai Docker Engine + Compose plugin theo tai lieu chinh thuc:
    # https://docs.docker.com/engine/install/ubuntu/
    docker --version && docker compose version

4.3. Tang max_map_count cho Wazuh Indexer (chay 1 lan, can root)
    sudo sysctl -w vm.max_map_count=262144
    echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-wazuh.conf
    sudo sysctl --system

-------------------------------------------------------------------------------
5. 🔧 CAU HINH
-------------------------------------------------------------------------------
5.1. Bien moi truong .env cho tung stack
    cp server/opencti/.env.example  server/opencti/.env
    cp server/shuffle/.env.example  server/shuffle/.env
    cp server/wazuh/.env.example    server/wazuh/.env
  Mo tung file .env va dien day du cac bien con trong:
    - opencti/.env : OPENCTI_VERSION, OPENCTI_ADMIN_EMAIL, OPENCTI_ADMIN_PASSWORD,
                     OPENCTI_ADMIN_TOKEN, OPENCTI_ENCRYPTION_KEY, MINIO_*,
                     RABBITMQ_*, CONNECTOR_OPENCTI_ID, CONNECTOR_MITRE_ID, ...
    - shuffle/.env : SHUFFLE_DEFAULT_USERNAME/PASSWORD/APIKEY, SHUFFLE_ENCRYPTION_MODIFIER,
                     SHUFFLE_OPENSEARCH_*, BASE_URL, ...
    - wazuh/.env   : INDEXER_PASSWORD, API_PASSWORD, DASHBOARD_PASSWORD, ...
  Tham khao huong dan trong docker-compose.yml cua tung stack va
  server/wazuh/config/wazuh_dashboard/wazuh.yml.

5.2. Mat khau Wazuh Dashboard
  Sua server/wazuh/config/wazuh_dashboard/wazuh.yml, thay
    password: "<WAZUH_API_PASSWORD>"
  bang mat khau API that (trung voi API_PASSWORD trong wazuh/.env).

5.3. File CREDENTIALS.txt (bat buoc, khong duoc commit len git)
    cp server/CREDENTIALS.example.txt server/CREDENTIALS.txt
  Dien thong tin that theo dung dinh dang cac dong (cac script doc file nay
  bang regex, giu nguyen nhan):
    WAZUH dashboard  https://<SERVER_IP>:5601  user: <user>  pass: <password>
    WAZUH API (55000) user: <user> pass: <password>
    WAZUH kibanaserver pass: <password>
    OPENCTI          http://<SERVER_IP>:8080  user: <email>  pass: <password>
    OPENCTI API token: <token>
    SHUFFLE          http://<SERVER_IP>:3001 (https :3443)  user: <user>  pass: <password>
    SHUFFLE API key: <key>
    SHUFFLE webhook: <se duoc dien o buoc 6.3>
    WAZUH agent enrollment password: <se duoc tu sinh o buoc 6.2>
    OPENCTI shuffle-soar token: <token>
    ABUSECH Auth-Key: <key>
  Luu y: dong "WAZUH agent enrollment password" se duoc setup-wazuh.sh tu them
  neu chua co; dong "SHUFFLE webhook" phai duoc dien truoc khi chay tf.py.

5.4. Dia chi server trong script
  Sua <SERVER_IP> trong:
    - server/make-client-kit.sh  (bien MANAGER=<SERVER_IP>)
    - server/shuffle/threatflow/setup_shuffle.py (bien HOST="<SERVER_IP>")
    - server/opencti/connector-threatflow/setup_trigger.py (khong can, webhook tu truyen)

-------------------------------------------------------------------------------
6. 🚀 TRIEN KHAI SERVER
-------------------------------------------------------------------------------
Chay tat ca lenh trong thu muc server/.

6.1. Tao chung chi cho Wazuh Indexer (chi lan dau)
    cd server/wazuh
    sudo docker compose -f generate-indexer-certs.yml run --rm generator
    cd ..

6.2. Khoi dong ca 3 stack (Wazuh, OpenCTI, Shuffle)
    cd server
    ./threatflow.sh up -d
    # Doi 3-5 phut cho OpenCTI/Wazuh healthy; kiem tra:
    docker ps
    # Build connector ThreatFlow (lan dau hoac khi sua code connector):
    docker compose -p opencti -f opencti/docker-compose.yml up -d --build connector-threatflow

6.3. Nap cau hinh ThreatFlow vao Wazuh
    wazuh/threatflow/setup-wazuh.sh
    # Script tu tao CDB list, nap rule, tao group "threatflow", day agent.conf,
    # sinh mat khau dang ky agent va recreate container manager.

6.4. Tao workflow Shuffle "ThreatFlow IOC Sync"
    python3 shuffle/threatflow/setup_shuffle.py
    # Script in ra JSON co "webhook_url". Chep URL do vao dong
    # "SHUFFLE webhook: <url>" trong server/CREDENTIALS.txt

6.5. Tao notifier + trigger OpenCTI -> Shuffle
    python3 opencti/connector-threatflow/setup_trigger.py <webhook_url>
    # Thay <webhook_url> bang gia tri o buoc 6.4

6.6. Dong goi bo cai may tram Windows
    ./make-client-kit.sh
    # Tao ra threatflow-client.zip o thu muc cha (threatflow/), da dien san
    # IP server va mat khau dang ky agent.

6.7. Kiem tra he thong
    python3 tf.py status
    python3 tf.py agents
    python3 tf.py alerts 20

-------------------------------------------------------------------------------
7. 💻 TRIEN KHAI VA CHAY CLIENT TREN MAY TRAM WINDOWS
-------------------------------------------------------------------------------
7.1. Chep bo cai sang may tram (PowerShell):
    scp <user>@<SERVER_IP>:~/threatflow/threatflow-client.zip $HOME\Downloads\
    Expand-Archive $HOME\Downloads\threatflow-client.zip -DestinationPath $HOME\Downloads

7.2. Mo PowerShell (Run as Administrator) trong thu muc threatflow-client:
    Set-ExecutionPolicy -Scope Process Bypass
    .\install-threatflow.ps1
  Installer se:
    - Kiem tra ket noi TCP 1514/1515 toi server
    - Tai va cai Sysmon voi cau hinh sysmon-config.xml
    - Tai va cai Wazuh Agent (nhom "threatflow", dang ky voi manager)
    - Dat script enforcement threatflow-block.ps1
    - Khoi dong lai WazuhSvc
  Thanh cong khi thay "OK: agent ... da ket noi".

7.3. Kiem tra tren server:
    python3 server/tf.py agents
  May tram phai co trang thai active, group=['threatflow'], config=synced.

7.4. Demo nhanh tren may tram (khong can ma doc):
    .\demo.ps1 domain      # phai ra "BI CHAN"
    .\reset-demo.ps1       # go ket qua demo
    .\demo.ps1 ip          # demo chan IP (neu can)

-------------------------------------------------------------------------------
8. 📊 CHAY MONITOR (BANG THEO DOI TRANG THAI - TUY CHON)
-------------------------------------------------------------------------------
  Tren server, tai thu muc goc threatflow/:
    nohup python3 monitor/app.py >> monitor/monitor.log 2>&1 &
  Truy cap: http://<SERVER_IP>:8085
  Thong tin dang nhap duoc tu sinh trong monitor/monitor-credentials.txt
  (khong nam trong git, khong duoc nop kem).
  Dung: pkill -f monitor/app.py
  Yeu cau: file server/CREDENTIALS.txt da day du; cau hinh monitor doc truc tiep
  Docker, Wazuh API :55000, OpenCTI GraphQL :8080.

-------------------------------------------------------------------------------
9. 🧪 VAN HANH VA KIEM THU
-------------------------------------------------------------------------------
9.1. Dieu khien cac stack (trong server/):
    ./threatflow.sh ps
    ./threatflow.sh logs -f
    ./threatflow.sh stop
    ./threatflow.sh down

9.2. Cong cu van hanh tf.py (trong server/):
    python3 tf.py status                       # suc khoe he thong + so IOC dang phan phoi
    python3 tf.py agents                       # trang thai may tram
    python3 tf.py has <ip|domain>              # IOC co trong CDB list khong
    python3 tf.py add-ioc <ip|domain> [score]  # them IOC nhu analyst OpenCTI
    python3 tf.py del-ioc <ip|domain>          # xoa IOC
    python3 tf.py sync                         # ep Shuffle dong bo OpenCTI -> Wazuh ngay
    python3 tf.py alerts [n]                   # n alert ThreatFlow gan nhat
    python3 tf.py block <agent_id> <ip|domain> # chan khan cap tren may tram
    python3 tf.py unblock <agent_id> <ip|domain> # go chan khan cap
    python3 tf.py reset-lab                    # xoa IOC thu cua lab

9.3. Kiem thu nghiem thu va demo ma doc that trong lab co lap:
     xem lab-vm/README.md (chi chay ma doc trong VM co lap)
     (CANH BAO: chi chay ma doc trong VM co lap, khong chay tren may ca nhan;
      chup snapshot sach truoc va revert sau khi xong).

9.4. Dang nhap giao dien:
    - OpenCTI        : http://<SERVER_IP>:8080
    - Shuffle        : http://<SERVER_IP>:3001
    - Wazuh Dashboard: https://<SERVER_IP>:5601
    - Monitor        : http://<SERVER_IP>:8085

-------------------------------------------------------------------------------
10. ⚠️ XU LY SU CO THUONG GAP
-------------------------------------------------------------------------------
- Installer bao khong ket noi duoc 1514/1515: mang truong chan port ->
  dung hotspot dien thoai hoac mo firewall.
- Agent khong Active: xem C:\Program Files (x86)\ossec-agent\ossec.log.
- Co alert IOC match nhung khong chan: xem C:\ProgramData\ThreatFlow\actions.log.
- demo.ps1 domain khong bao gio bi chan: phai chay bang PowerShell
  (trinh duyet dung DNS-over-HTTPS se khong sinh Sysmon Event 22).
- OpenCTI unhealthy / log ENOTFOUND: DNS noi bo Docker hong ->
  cd server/opencti && docker compose restart (tuong tu voi wazuh).
- Muon dong bo IOC ngay: python3 tf.py sync.
- Wazuh Indexer loi max virtual memory: chay lai buoc 4.3.

-------------------------------------------------------------------------------
11. 🔄 CAI LAI TU DAU (SERVER)
-------------------------------------------------------------------------------
  cd server
  ./threatflow.sh up -d
  docker compose -p opencti -f opencti/docker-compose.yml up -d --build connector-threatflow
  wazuh/threatflow/setup-wazuh.sh
  python3 shuffle/threatflow/setup_shuffle.py
  python3 opencti/connector-threatflow/setup_trigger.py <webhook_url>
  ./make-client-kit.sh

-------------------------------------------------------------------------------
12. 🔐 GHI CHU BAO MAT
-------------------------------------------------------------------------------
- Khong bao gio commit .env, CREDENTIALS.txt, monitor-credentials.txt hoac
  chung chi (da co trong .gitignore). Moi file .env / CREDENTIALS.txt chi tao
  cuc bo tren server va khong nam trong goi ma nguon nop.
- Cac cong quan tri (8080, 3001, 5601, 55000) phai dat sau VPN hoac TLS
  reverse proxy khi trien khai that.
- Chi chay ma doc that trong VM co lap (lab-vm/).
===============================================================================
