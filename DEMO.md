# ThreatFlow – Hướng dẫn demo với mã độc thật (theo C1NE09.docx)

Server: `<SERVER_IP>` · Client: VM Windows 10 cô lập trong lab (`lab-vm/`) · Tài khoản: `server/CREDENTIALS.txt`
Kiểm thử nghiệm thu đầy đủ: `TESTPLAN.md` · Công cụ vận hành server: `server/tf.py`

## 1. Hệ thống hoạt động thế nào (7 bước trong docx ↔ cái đang chạy thật)

| Bước docx | Thành phần | Thực tế làm gì | File |
|---|---|---|---|
| 1. Pull IOCs | OpenCTI + connector `threatflow` | Mỗi giờ kéo Feodo Tracker (C2), Emerging Threats, IPsum, OpenPhish + IOC lab. Chuẩn hoá (IP hợp lệ/public, domain lowercase/IDNA), gộp trùng, chấm **Threat Score** = độ tin cậy nguồn cao nhất + 5 điểm cho mỗi nguồn xác nhận thêm. Lưu thành Indicator (STIX) | `server/opencti/connector-threatflow/feeds.py` |
| 2. Webhook | OpenCTI Trigger + Notifier | Khi có Indicator **mới** score ≥ 70 → OpenCTI gửi webhook sang Shuffle (trigger thuộc user `shuffle-soar`) | `setup_trigger.py` |
| 3. Rule transformation | Shuffle workflow "ThreatFlow IOC Sync" | Lấy toàn bộ IOC còn hiệu lực từ OpenCTI → bỏ tài sản cần bảo vệ (allowlist) → tạo **CDB list** `threatflow-ip`, `threatflow-domain` → đẩy qua **Wazuh API** → reload ruleset (không restart). Thêm lịch 5 phút để đối soát (gỡ IOC hết hạn/bị thu hồi) | `server/shuffle/threatflow/sync_iocs.py` |
| 4. Sync xuống agent | Wazuh manager → agent | Nhóm agent `threatflow`: server đẩy cấu hình (thu Sysmon + đọc log kết quả chặn) xuống laptop qua TCP 1514 (mã hoá) | `server/wazuh/threatflow/agent.conf` |
| 5. Telemetry | Sysmon trên laptop | Event 3 (kết nối mạng), Event 22 (DNS query), Event 1 (tiến trình) → Wazuh agent gửi lên server | `client/sysmon-config.xml` |
| 6. Match + Active Response | Wazuh rule 100200/100201 → `threatflow-block` | Rule so khớp IP đích / domain với CDB list → manager ra lệnh Active Response → laptop chạy script: **IP** → rule chặn Windows Defender Firewall (`netsh advfirewall`, in+out); **domain** → sinkhole `0.0.0.0` trong file hosts; tiến trình gây ra kết nối nếu chạy từ thư mục người dùng (Downloads, AppData…) → **kill + cách ly file**. Chặn tự gỡ sau **15 phút** (TTL) | `server/wazuh/threatflow/threatflow_rules.xml`, `client/threatflow-block.ps1` |
| 7. Báo cáo | Wazuh Dashboard | Alert khớp IOC (level 12, kèm process, PID, user) + kết quả thực thi (rule 100210 thành công / 100211 thất bại) | — |

**Lưu ý khi thầy hỏi:** docx ghi "Wazuh Agent so khớp local". Thực tế Wazuh agent **không** chạy rule; agent gửi log lên, **manager** so khớp CDB list rồi gửi lệnh chặn xuống agent (độ trễ vài giây). Đó là cách Wazuh thiết kế; phần "local" là việc thực thi chặn (firewall/hosts) ngay trên máy trạm.

Bảo vệ chống chặn nhầm (2 lớp): Shuffle bỏ IP private/IP server/DNS công cộng/domain lớn; script trên laptop kiểm tra lại (không chặn IP server, mạng nội bộ, allowlist) → ghi `skipped`.

## 2. Chuẩn bị (làm trước ngày demo, ~20 phút)

1. Bật server (nếu đang tắt): `ssh <user>@<SERVER_IP>` → `cd ~/capstone/server && ./threatflow.sh up -d` → đợi 3–5 phút.
2. Chép bộ cài sang laptop (PowerShell trên laptop):
   `scp <user>@<SERVER_IP>:~/capstone/threatflow-client.zip $HOME\Downloads\`
   Giải nén.
3. Mở **PowerShell (Run as Administrator)** trong thư mục `threatflow-client`:
   ```
   Set-ExecutionPolicy -Scope Process Bypass
   .\install-threatflow.ps1
   ```
   Thấy `OK: agent ... da ket noi` là xong. Nếu lúc tập, Windows Defender báo `HostsFileHijack` khi script sửa file hosts → Allow.
4. Kiểm tra trên Wazuh Dashboard (`https://<SERVER_IP>:5601`) → Agents: laptop **Active**, nhóm `threatflow`.
5. Tập thử: `.\demo.ps1 domain` (phải ra `BI CHAN`), rồi `.\reset-demo.ps1` để gỡ.

## 3. Kịch bản demo: chạy mẫu mã độc thật trong lab cô lập (~10 phút)

**An toàn trước hết.** Mẫu thật chỉ chạy trong VM Windows 10 nằm sau VM gateway (`lab-vm/README.md`):
máy nạn nhân không có Internet thật, chỉ ra được TCP 1514/1515 tới ThreatFlow Server, mọi kết nối khác đi vào INetSim.
Chụp snapshot sạch trước khi chạy, xong thì revert. Không bao giờ chạy mẫu trên máy cá nhân.

**Chuẩn bị**
1. VM nạn nhân đã cài client kit, agent `active`, nhóm `threatflow` (`python3 tf.py agents`).
2. Tải mẫu (file nén có mật khẩu) vào VM qua kênh lab, giải nén vào `Downloads`. Ghi lại SHA-256.
3. Mở sẵn Wazuh Dashboard → Threat Hunting, lọc `rule.groups: threatflow`.

**Màn 1: mẫu chạy**
4. Chạy mẫu trong VM. Ngay khi tiến trình khởi động, rule **100220** (tiến trình chạy từ thư mục người dùng,
   ATT&CK T1204.002) bắn alert level 12; các rule 100221–100224 bắt dấu hiệu persistence nếu mẫu cài Run key,
   Startup, service hoặc scheduled task.
5. Sysmon ghi kết nối/DNS của mẫu; xem địa chỉ C2 mẫu gọi tới (Event 3 / Event 22, hoặc log INetSim trên gateway).

**Màn 2: tin tình báo về C2 của mẫu**
6. Nhập C2 vào OpenCTI như một analyst (hoặc import bản tin STIX của đối tác):
   `python3 tf.py add-ioc <ip|domain> 95`. Shuffle nhận webhook và đẩy CDB list xuống Wazuh trong khoảng 1–2 phút
   (`python3 tf.py has <ip|domain>` để kiểm tra).

**Màn 3: phản ứng tự động**
7. Lần gọi C2 tiếp theo của mẫu: rule **100200** (IP) hoặc **100201** (domain) → Active Response `threatflow-block`:
   chặn IP bằng Windows Firewall (in + out) hoặc sinkhole domain; tiến trình chạy từ thư mục người dùng bị kill và
   cách ly vào `C:\ProgramData\ThreatFlow\quarantine`. Dashboard có thêm 100210/100212 (chặn thành công).
8. `python3 tf.py alerts 20` in chuỗi alert kèm `[detect Xs]`. Sau 900 s có alert `unblock ... TTL expired`.

**Kết quả thật đã ghi nhận** (xem thêm `DEFENSE-QA.md`):

| Ngày | Máy | Mẫu | Kết quả |
|---|---|---|---|
| 08/11/2026 | DESKTOP-DU5Q8PB | `ed91e797…` → C2 203.202.232.26:14641 | 100200 sau 2,7 s; chặn IP sau 2,9 s; tự gỡ sau 900 s |
| 08/11/2026 | DESKTOP-B90A8LN | `ed91e797…` | 100200 sau 0,8 s; chặn sau 12,2 s |
| 11/12/2026 | OPREKIN-PC, QUOCDAT | `8ae9be88…`, `ed91e797…` | 100220 bắn 9 lần khi mẫu chạy từ Downloads |

**Sau demo:** revert VM về snapshot sạch; server `python3 tf.py reset-lab` để xoá IOC thử.

## 4. Sự cố thường gặp

| Triệu chứng | Xử lý |
|---|---|
| Installer báo không kết nối được 1514/1515 | Mạng trường chặn port → dùng hotspot điện thoại |
| Agent không Active | Laptop: xem `C:\Program Files (x86)\ossec-agent\ossec.log` |
| Có alert IOC match nhưng không chặn | Laptop: `C:\ProgramData\ThreatFlow\actions.log`; sau khi revert snapshot thì đợi agent kết nối lại |
| `demo.ps1 domain` không bao giờ bị chặn | Phải chạy bằng PowerShell (trình duyệt dùng DNS-over-HTTPS sẽ không sinh Sysmon Event 22) |
| OpenCTI unhealthy / log `ENOTFOUND` | DNS nội bộ Docker hỏng: `cd ~/capstone/server/opencti && docker compose restart` (tương tự wazuh) |
| Muốn đồng bộ IOC ngay | `python3 tf.py sync` (webhook URL lấy từ dòng `SHUFFLE webhook:` trong `CREDENTIALS.txt`) |

## 5. Cài lại từ đầu (server)

```
cd ~/capstone/server
./threatflow.sh up -d
docker compose -p opencti -f opencti/docker-compose.yml up -d --build connector-threatflow
wazuh/threatflow/setup-wazuh.sh
python3 shuffle/threatflow/setup_shuffle.py            # in ra webhook_url, ghi vào CREDENTIALS.txt (SHUFFLE webhook:)
python3 opencti/connector-threatflow/setup_trigger.py <webhook_url>
./make-client-kit.sh                                    # tạo ~/capstone/threatflow-client.zip
```
