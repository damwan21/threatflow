# ThreatFlow – Kế hoạch kiểm thử nghiệm thu (Acceptance Test Plan)

Phiên bản 1.0 · Ngày 28/10/2026 · Sản phẩm: ThreatFlow (C1NE09) · Đặc tả: `C1NE09.docx`

## 0. Phạm vi và môi trường

| Vai trò | Máy | Thành phần |
|---|---|---|
| **ThreatFlow Server** | VPS `<SERVER_IP>` (Ubuntu 22.04, 8 vCPU, 15 GB RAM) | OpenCTI 7, Shuffle SOAR, Wazuh Manager/Indexer/Dashboard 4.14.9 (Docker) |
| **ThreatFlow Client** | Laptop Windows 10/11 | Sysmon, Wazuh Agent 4.14.9, Enforcement `threatflow-block` |

Ký hiệu trong các bước:
- `S$` = lệnh chạy trên **server**. Từ laptop, mở terminal: `ssh <user>@<SERVER_IP>`, rồi `cd ~/capstone/server`.
- `L>` = lệnh chạy trên **laptop**, trong **PowerShell (Run as Administrator)**, tại thư mục `threatflow-client`.
- `<ID>` = ID agent của laptop. Lấy từ `S$ python3 tf.py agents` (ví dụ `001`).

**Ghi bằng chứng:** với mỗi test case, chụp màn hình và điền vào bảng ở mục 10. Một test case chỉ **ĐẠT** khi đúng *toàn bộ* phần "Kết quả mong đợi".

Mức ưu tiên: **P1** = chặn phát hành nếu trượt · **P2** = phải ghi lỗi và có kế hoạch sửa · **P3** = ghi nhận.

---

## 1. Chuẩn bị môi trường (ENV)

| ID | P | Bước | Kết quả mong đợi |
|---|---|---|---|
| ENV-01 | P1 | `S$ python3 tf.py status` | Mọi container `Up`, không có `unhealthy`. `threatflow-ip` và `threatflow-domain` > 0 IOC |
| ENV-02 | P1 | `L> Get-NetFirewallProfile \| Select Name,Enabled` | Cả 3 profile `True` |
| ENV-03 | P1 | `L> 1514,1515 \| % { Test-NetConnection <SERVER_IP> -Port $_ } \| Select RemotePort,TcpTestSucceeded` | Cả 2 port `True`. Nếu không: đổi mạng (dùng hotspot) |
| ENV-04 | P3 | `L> winver`, ghi lại build Windows | Có thông tin trong biên bản |

## 2. Cài đặt và đăng ký máy trạm (INS)

| ID | P | Bước | Kết quả mong đợi |
|---|---|---|---|
| INS-01 | P1 | Tải bộ cài về laptop: `L> scp <user>@<SERVER_IP>:~/capstone/threatflow-client.zip $HOME\Downloads\`, giải nén, rồi `L> Set-ExecutionPolicy -Scope Process Bypass; Measure-Command { .\install-threatflow.ps1 \| Out-Host }` | Script in `OK: agent ... da ket noi`. Thời gian cài ≤ 5 phút |
| INS-02 | P1 | `S$ python3 tf.py agents` | Laptop ở trạng thái `active`, version `v4.14.9`, `group=['threatflow']`, `config=synced`. **Ghi lại `<ID>`** |
| INS-03 | P1 | `L> Get-Service Sysmon64,WazuhSvc \| Select Name,Status,StartType` | Cả 2 `Running`, `Automatic` |
| INS-04 | P2 | `L> Select-String 'Sysmon' "${env:ProgramFiles(x86)}\ossec-agent\shared\agent.conf"` | Có dòng `Microsoft-Windows-Sysmon/Operational`: chính sách do server đẩy xuống đã tới máy trạm |
| INS-05 | P2 | Chạy lại `L> .\install-threatflow.ps1` | Không lỗi. `S$ python3 tf.py agents` vẫn chỉ có **1** agent cho laptop |

## 3. Thu thập và chuẩn hoá CTI (CTI)

| ID | P | Bước | Kết quả mong đợi |
|---|---|---|---|
| CTI-01 | P1 | `S$ docker logs opencti-connector-threatflow-1 2>&1 \| tail -6`. Trên OpenCTI: *Observations → Indicators* | Log có số bản ghi của từng feed và dòng `upserted N indicators`. Trên UI thấy khoảng 970 Indicator, có label `threatflow-ip` / `threatflow-domain` |
| CTI-02 | P2 | Mở 1 Indicator nguồn Feodo Tracker và đọc *Description* | Thấy nguồn, công thức điểm, và `Score 90` |
| CTI-03 | P2 | `S$ python3 tf.py add-ioc 45.33.32.156 95` chạy **2 lần**. Tìm `45.33.32.156` trên OpenCTI | Chỉ có **1** Indicator (khử trùng lặp) |
| CTI-04 | P1 | `S$ python3 tf.py add-ioc 8.8.8.8 95; python3 tf.py add-ioc 10.10.10.10 95; python3 tf.py sync`, rồi `S$ python3 tf.py has 8.8.8.8; python3 tf.py has 10.10.10.10` | Cả 2 `KHÔNG có` trong danh sách phân phối: allowlist và IP nội bộ bị loại |
| CTI-05 | P2 | `S$ python3 tf.py del-ioc 45.33.32.156; python3 tf.py add-ioc 45.33.32.156 50; python3 tf.py sync; python3 tf.py has 45.33.32.156` | `KHÔNG có`, vì score 50 thấp hơn ngưỡng 70 |
| — | | Dọn dẹp: `S$ for v in 45.33.32.156 8.8.8.8 10.10.10.10; do python3 tf.py del-ioc $v; done; python3 tf.py sync` | |

## 4. Phân phối IOC Server → Client (DST)

| ID | P | Bước | Kết quả mong đợi |
|---|---|---|---|
| DST-01 | P1 | **SLA phân phối:** `S$ python3 tf.py add-ioc 45.33.32.156 95; t=$(date +%s); until python3 tf.py has 45.33.32.156 \| grep -q ' CÓ '; do sleep 10; done; echo "$(( $(date +%s)-t ))s"`. Sau đó **dọn ngay**: `S$ python3 tf.py del-ioc 45.33.32.156; python3 tf.py sync` | In ra số giây ≤ 180. Dọn xong thì `has 45.33.32.156` báo `KHÔNG có` (IP này còn dùng ở SOC-01) |
| DST-02 | P1 | Shuffle `:3001` → Workflows → *ThreatFlow IOC Sync* → Executions | Mỗi lần tạo IOC có một lần chạy nguồn `webhook`, mỗi 5 phút có một lần chạy nguồn `schedule`, tất cả `FINISHED` |
| DST-03 | P1 | Sau DET-02: `S$ python3 tf.py del-ioc 188.184.67.127`, đợi tối đa 6 phút, rồi `S$ python3 tf.py has 188.184.67.127` | `KHÔNG có`: IOC bị thu hồi được gỡ khỏi máy trạm ở lần đối soát tiếp theo |

## 5. Phát hiện và ngăn chặn tự động (DET), luồng chính

| ID | P | Bước | Kết quả mong đợi |
|---|---|---|---|
| DET-01 | P1 | **S1 – domain độc hại:** `L> .\demo.ps1 domain` | Có ít nhất 1 dòng `KET NOI DUOC`, sau đó `BI CHAN` trong ≤ 30 giây. In ra `0.0.0.0 neverssl.com # ThreatFlow`. `S$ python3 tf.py alerts 5` có `100201` (truy vấn domain độc hại) và `100210` (block domain thành công) |
| DET-02 | P1 | **S2 – IOC mới, toàn chuỗi:** (1) `L> .\demo.ps1 ip`, để chạy. (2) Trên OpenCTI UI: tạo Indicator `188.184.67.127`, pattern `[ipv4-addr:value = '188.184.67.127']`, type `IPv4-Addr`, score 95. Ghi lại giờ bấm *Create* | `demo.ps1` chuyển sang `BI CHAN` trong **≤ 3 phút** kể từ lúc Create. In ra rule `ThreatFlow-Block-188.184.67.127`. `tf.py alerts` có `100200` và `100210` |
| DET-03 | P2 | Sau DET-02: `L> (Select-String C:\ProgramData\ThreatFlow\actions.log -Pattern '"block".*188.184.67.127').Count` | `1`: traffic lặp lại không tạo thêm hành động chặn trùng |
| DET-04 | P1 | Wazuh Dashboard `:5601` → *Threat Hunting* → lọc `rule.id: 100200` → mở chi tiết alert | Có `data.win.eventdata.image` (process), `processId`, `user`, `destinationIp`, `agent.name`, timestamp. Đây là ngữ cảnh sự cố mà docx yêu cầu |
| DET-05 | P3 | `L> .\reset-demo.ps1`, rồi mở `http://neverssl.com` bằng Edge/Chrome | Ghi nhận có bị chặn không. Trình duyệt bật *Secure DNS (DoH)* sẽ không sinh Sysmon Event 22, đây là **giới hạn đã biết** |

## 6. Lệnh khẩn cấp từ SOC (Server → Client)

| ID | P | Bước | Kết quả mong đợi |
|---|---|---|---|
| SOC-01 | P1 | `L> (Test-NetConnection 45.33.32.156 -Port 80).TcpTestSucceeded`, sau đó `S$ python3 tf.py block <ID> 45.33.32.156`, rồi chạy lại lệnh `L>` sau 10 giây | Lần đầu `True`, sau khi chặn `False`. `tf.py alerts` có `100210 block ip 45.33.32.156 thành công` |
| SOC-02 | P1 | `S$ python3 tf.py unblock <ID> 45.33.32.156`, rồi chạy lại lệnh `L>` ở SOC-01 | `True`. `actions.log` có lý do `SOC emergency unblock` |
| SOC-03 | P1 | **Bảo vệ tài sản:** `S$ python3 tf.py block <ID> <SERVER_IP>` | `tf.py alerts` có `100211 ... skipped - protected asset`. `tf.py agents` vẫn `active`: hệ thống **không** tự cắt kết nối tới server |

## 7. Vòng đời và rollback (LCY)

| ID | P | Bước | Kết quả mong đợi |
|---|---|---|---|
| LCY-01 | P1 | Sau DET-02, đợi 15 phút, rồi `L> netsh advfirewall firewall show rule name=ThreatFlow-Block-188.184.67.127` | `No rules match`. `tf.py alerts` có `unblock ... TTL expired` |
| LCY-02 | P1 | `L> .\reset-demo.ps1`, sau đó `L> Get-NetFirewallRule -DisplayName 'ThreatFlow-*'; Select-String ThreatFlow C:\Windows\System32\drivers\etc\hosts` | Cả 2 lệnh không trả về gì |
| LCY-03 | P2 | (Làm **cuối cùng**) `L> .\reset-demo.ps1 -Uninstall` | `Get-Service WazuhSvc,Sysmon64` báo không tồn tại. `tf.py agents` báo laptop `disconnected` |

## 8. Độ bền (RES)

| ID | P | Bước | Kết quả mong đợi |
|---|---|---|---|
| RES-01 | P2 | Tắt Wi-Fi laptop 3 phút, kiểm tra `S$ python3 tf.py agents`. Bật lại Wi-Fi, kiểm tra lại | Khi tắt: `disconnected`. Khi bật: `active` trong ≤ 2 phút |
| RES-02 | P1 | Khởi động lại laptop, sau đó `L> .\reset-demo.ps1; .\demo.ps1 domain` | Agent tự `active`, DET-01 vẫn **ĐẠT** |
| RES-03 | P2 | `S$ ./threatflow.sh restart`, đợi 5 phút, sau đó `S$ python3 tf.py status` và `docker logs --tail 50 opencti-opencti-1 2>&1 \| grep -c ENOTFOUND` | Không có `unhealthy`, `ENOTFOUND` = 0, agent `active`. Chạy lại DET-01 vẫn **ĐẠT** |

## 9. Hiệu năng, báo động giả, bảo mật (PRF/SEC)

| ID | P | Bước | Kết quả mong đợi |
|---|---|---|---|
| PRF-01 | P2 | Dùng laptop bình thường 10 phút, rồi `L> Get-Process wazuh-agent,Sysmon64 \| Select Name,CPU,@{n='RAM_MB';e={[int]($_.WS/1MB)}}` và xem Task Manager | Mỗi tiến trình RAM < 100 MB, CPU trung bình < 2% (docx: 1–2%) |
| PRF-02 | P1 | **Báo động giả:** `S$ python3 tf.py alerts 50 > before.txt`. Duyệt web bình thường 15 phút (Google, YouTube, Facebook, VnExpress, Microsoft Update, ≥ 20 trang). Sau đó `S$ python3 tf.py alerts 50 > after.txt; diff before.txt after.txt` | Không có alert `100200`/`100201` mới. Tỉ lệ báo động giả = 0/20 trang |
| PRF-03 | P2 | **Đo MTTD/MTTR:** chạy DET-01 5 lần (mỗi lần trước đó `L> .\reset-demo.ps1`). Mỗi lần ghi `[detect Xs]` của alert `100201` (MTTD), và khoảng cách giữa timestamp alert `100201` với alert `100210` (MTTR) | MTTD trung vị ≤ 10 s. MTTR trung vị ≤ 10 s |
| SEC-01 | P1 | **Đăng ký trái phép:** `L> & "${env:ProgramFiles(x86)}\ossec-agent\agent-auth.exe" -m <SERVER_IP> -P saimatkhau -A hacker-pc` | Bị từ chối (`Invalid password`). `tf.py agents` không có `hacker-pc` |
| SEC-02 | P2 | `L> Select-String crypto_method "${env:ProgramFiles(x86)}\ossec-agent\ossec.conf"` | `aes`: kênh agent ↔ server được mã hoá |
| SEC-03 | P2 | `L> icacls "${env:ProgramFiles(x86)}\ossec-agent\active-response\bin\threatflow-block.ps1"` | Nhóm `Users` chỉ có `(RX)`: user thường không sửa được script chặn |
| SEC-04 | P1 | `L> 55000,8080,3001,5601 \| % { Test-NetConnection <SERVER_IP> -Port $_ } \| Select RemotePort,TcpTestSucceeded` | Ghi nhận. Hiện tại cả 4 port **mở ra Internet**, đây là **lỗi chặn phát hành** cho sản phẩm thật (xem mục 11) |

## 10. Biên bản kết quả

| ID | Ngày giờ | Người test | Kết quả thực tế / số đo | ĐẠT / KHÔNG | Ảnh minh chứng |
|---|---|---|---|---|---|
| ENV-01 | | | | | |
| … | | | | | |

Bảng số đo hiệu năng (PRF-03):

| Lần | MTTD (s) | MTTR (s) | DET-02 end-to-end (s) |
|---|---|---|---|
| 1 | | | |
| 2–5 | | | |
| **Trung vị** | | | |

## 11. Tiêu chí phát hành và giới hạn đã biết

**Đạt nghiệm thu khi:** mọi test case P1 ĐẠT; PRF-02 không có báo động giả; DET-02 end-to-end ≤ 3 phút; MTTD/MTTR trung vị ≤ 10 giây.

**Lỗi chặn phát hành (phải sửa trước khi bán):**
1. Các port quản trị `55000/8080/3001/5601` đang mở công khai. OpenCTI và Shuffle đang chạy HTTP không mã hoá → cần reverse proxy HTTPS, firewall chỉ mở 1514/1515 và 443, VPN cho quản trị.
2. Mật khẩu và token đang nằm trong file text (`CREDENTIALS.txt`) và trong code workflow Shuffle → cần chuyển sang secret store.

**Giới hạn đã biết so với docx (ghi vào báo cáo):**
- So khớp IOC chạy ở **Wazuh manager** (cách Wazuh thiết kế); máy trạm làm nhiệm vụ thực thi chặn.
- Chưa có lệnh *Isolate Host* và *Flush DNS* khẩn cấp. Chưa có IOC dạng file hash và chưa kill tiến trình.
- Chỉ có Windows client. Trình duyệt dùng DoH sẽ né được việc giám sát DNS. IOC IPv6 được hỗ trợ ở server nhưng chưa được test trên laptop.
- Server chạy 1 node, không có HA và chưa có backup tự động.
