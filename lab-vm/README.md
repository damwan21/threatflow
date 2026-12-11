# ThreatFlow malware lab: chạy mẫu thật trong VM cô lập

```
Laptop (VMware Workstation)
  VM VICTIM (Windows 10, 10.66.0.10) --LAN segment "malnet"--> VM GATEWAY (Ubuntu, 10.66.0.1) --NAT--> Internet
                                                               • TCP 1514/1515 -> <SERVER_IP> (Wazuh): cho đi
                                                               • DNS + mọi TCP khác -> INetSim (Internet giả)
                                                               • còn lại: chặn + ghi log "MALNET-DROP"
```

Nguyên tắc: VM nạn nhân **không** có Internet thật, chỉ nói chuyện được với ThreatFlow Server.
Malware vẫn "tưởng" mình ra được mạng, nên nó bộc lộ hành vi, và Sysmon ghi đúng IP/domain C2 thật.

Cần: laptop >= 16 GB RAM, VMware Workstation, ISO Ubuntu Server 22.04. VM Windows đã cài agent (`threatflow-client.zip`).

> **Không dùng cách chặn bằng Windows Firewall trên laptop.** Đã thử và thất bại: rule trên `vmnat.exe`
> cắt luôn đường của Wazuh agent, và dịch vụ NAT của VMware bị treo. Khi agent mất kết nối thì
> ThreatFlow không phát hiện gì, tức malware chạy mà không có giám sát. Dùng VM gateway dưới đây.

---

## Giai đoạn 0-A. Tạo VM nạn nhân mới (bỏ qua nếu dùng VM đã cài agent)

1. VM mới: Windows 10, 4 GB RAM, 60 GB đĩa, 2 vCPU. *Network Adapter* = **NAT** (cần Internet để cài).
2. Cài Windows. Hai điều quan trọng:
   - **Tên máy phải khác** laptop và khác mọi VM đã đăng ký. Ví dụ `LAB-VICTIM-01`.
     Trùng tên thì agent đăng ký bị lỗi. Đổi sau bằng `Rename-Computer -NewName LAB-VICTIM-01 -Restart`.
   - Chọn **tài khoản offline**, không đăng nhập bằng tài khoản Microsoft thật. Đây là máy sẽ chạy malware.
3. Bật OpenSSH Client để copy được bộ cài (PowerShell Admin), rồi **mở lại PowerShell**:

```
Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0
```

4. Lấy bộ cài và chạy. Bộ cài đã có sẵn địa chỉ server và mật khẩu đăng ký, không phải nhập gì:

```
cd $HOME\Downloads
scp <user>@<SERVER_IP>:~/capstone/threatflow-client.zip .
Expand-Archive .\threatflow-client.zip -DestinationPath C:\threatflow
cd C:\threatflow\threatflow-client
powershell -ExecutionPolicy Bypass -File .\install-threatflow.ps1
```

Script kiểm tra port 1514/1515, cài Sysmon và Wazuh agent (nhóm `threatflow`), đặt script enforcement,
rồi khởi động lại `WazuhSvc`.

5. Kiểm tra trên server: `python3 ~/capstone/server/tf.py agents`. VM mới phải `active`,
   `group=['threatflow']`, `config=synced`. Gọi lại sau 1 phút, `lastKeepAlive` phải tăng.

Xong thì làm tiếp Giai đoạn 0.

## Giai đoạn 0. Chuẩn bị VM nạn nhân (làm khi VM còn ở NAT, còn Internet)

1. Cài **7-Zip** (`https://www.7-zip.org/`, bản 64-bit x64). Windows không mở được file nén có mật khẩu.
2. Tắt Defender: *Windows Security -> Virus & threat protection -> Manage settings*, tắt
   **Tamper Protection** trước, rồi tắt **Real-time protection**. Không tắt thì Defender xoá mẫu
   trước khi ThreatFlow kịp thấy.
3. Tải file mẫu (dạng zip, **chưa giải nén**) vào `Downloads`. Zip có mật khẩu nên chưa nguy hiểm.
4. Kiểm tra agent còn sống: trên server `python3 ~/capstone/server/tf.py agents`, VM phải `active`.
5. Trong *VM Settings -> Options*: tắt **Shared Folders**, **Shared Clipboard**, **Drag and Drop**.

## Giai đoạn 1. Tạo VM gateway

1. VM mới: Ubuntu Server 22.04, 1 GB RAM, 10 GB đĩa, 1 vCPU.
2. *Network Adapter 1* = **NAT**.
3. *Add -> Network Adapter* -> *Network Adapter 2* = **LAN segment**: bấm *LAN Segments…* ->
   *Add* -> đặt tên `malnet` -> chọn `malnet` cho card này.
4. Cài Ubuntu Server bản minimal, bật OpenSSH server.

## Giai đoạn 2. Chạy script gateway

Trong VM gateway:

```
ip -br addr
```

Card có IP `192.168.x.x` là **WAN** (NAT). Card không có IP là **LAN** (`malnet`). Thường là `ens33` và `ens37`.

```
scp <user>@<SERVER_IP>:~/capstone/lab-vm/gateway-setup.sh .
sudo bash gateway-setup.sh <WAN> <LAN>
```

Script cài INetSim, đặt `10.66.0.1/24` cho card LAN, nạp luật `iptables` và lưu lại.
Chụp snapshot `gateway-ready`. Để VM gateway chạy suốt thời gian làm lab.

## Giai đoạn 3. Chuyển VM nạn nhân sang mạng cô lập

1. Tắt VM nạn nhân.
2. *Settings -> Network Adapter* -> **LAN segment** `malnet`. VM chỉ được có **một** card mạng.
3. Bật VM, PowerShell Admin:

```
New-NetIPAddress -InterfaceAlias Ethernet0 -IPAddress 10.66.0.10 -PrefixLength 24 -DefaultGateway 10.66.0.1
Set-DnsClientServerAddress -InterfaceAlias Ethernet0 -ServerAddresses 10.66.0.1
```

Tên card khác `Ethernet0` thì xem bằng `Get-NetAdapter`.

## Giai đoạn 4. Kiểm tra cô lập (phải đúng CẢ 4)

| Kiểm tra | Lệnh | Mong đợi |
|---|---|---|
| Tới được server | `Test-NetConnection <SERVER_IP> -Port 1514 -InformationLevel Quiet` | `True` |
| DNS là giả | `Resolve-DnsName google.com` | IP `10.66.0.1` |
| Web là giả | `(Invoke-WebRequest http://example.com -UseBasicParsing).Content` | trang mặc định INetSim |
| Agent còn báo về | trên server: `python3 tf.py agents` | `lastKeepAlive` tăng lên |

`lastKeepAlive` **phải tăng** giữa 2 lần gọi cách nhau 1 phút. Trạng thái `active` không đủ:
Wazuh giữ `active` tới 10 phút sau khi agent đã mất kết nối.

Đạt đủ 4 thì chụp snapshot **`clean-isolated`**. Đây là điểm quay về sau mỗi lần chạy mẫu.

## Giai đoạn 5. IOC của mẫu

ThreatFlow phát hiện bằng cách **so IOC**. Mẫu không có IOC C2 thì chạy xong không có alert nào.

Lấy IOC theo SHA-256 của mẫu, bằng trình duyệt trên laptop:

- `tria.ge` (tài khoản miễn phí): mục config trích từ malware, có dòng `C2`.
- `virustotal.com`: tab *Relations -> Contacted domains / IP addresses*.
- `threatfox.abuse.ch`: tìm theo hash.

Đưa vào ThreatFlow trên server:

```
python3 ~/capstone/server/tf.py add-ioc <domain-hoặc-IP-C2>
python3 ~/capstone/server/tf.py has <domain-hoặc-IP-C2>     # đợi báo CÓ, khoảng 2 phút
```

IOC dạng `ip:port` thì chỉ nhập phần IP. IOC dạng URL thì chỉ nhập tên miền.
**Không** nhập IOC là dịch vụ phổ biến (`api.telegram.org`, `discord.com`, `pastebin.com`):
sẽ chặn cả dịch vụ thật trên máy.

Script đồng bộ chỉ phân phối IP định tuyến được trên Internet (`sync_iocs.py:57`), nên IP dành riêng
như `192.0.2.1` sẽ không vào danh sách. Đó là hành vi đúng.

## Giai đoạn 6. Chạy mẫu

```
& "C:\Program Files\7-Zip\7z.exe" x "$env:USERPROFILE\Downloads\<file>.zip" -o"$env:USERPROFILE\Downloads\sample" -pinfected
```

Giải nén vào thư mục người dùng là đúng: script enforcement chỉ kill và cách ly tiến trình chạy từ
`Downloads`, `Desktop`, `Documents`, `AppData` hoặc `Temp`.

Mở sẵn Wazuh Dashboard (`http://<SERVER_IP>:5601`, lọc `rule.groups: threatflow`), rồi chạy file exe.

Kết quả mong đợi trong khoảng 10 giây:

- `100200` (kết nối tới IP C2) hoặc `100201` (truy vấn domain C2), kèm tên tiến trình là mẫu;
- `enforcement: block … thành công`;
- `enforcement: kill+quarantine … thành công`.

Bằng chứng trong VM:

```
Get-Content C:\ProgramData\ThreatFlow\actions.log -Tail 5
dir C:\ProgramData\ThreatFlow\quarantine
netsh advfirewall firewall show rule name=ThreatFlow-Block-<IP>
```

Bằng chứng phía mạng, trên VM gateway:

```
sudo tail /var/log/inetsim/service.log     # malware đã cố gọi gì về C2
sudo journalctl -k | grep MALNET-DROP      # gói bị chặn
```

Số liệu cho báo cáo: `python3 tf.py alerts 20`. MTTD là `[detect Xs]`; MTTR là khoảng cách giữa
alert phát hiện và alert chặn.

## Giai đoạn 7. Dọn dẹp (bắt buộc sau mỗi lần chạy)

1. VMware: *VM -> Snapshot -> Revert* về `clean-isolated`.
2. Trên server, nếu IOC chỉ dùng để thử: `python3 tf.py del-ioc <IOC>`.

---

## Quy tắc an toàn

- Chỉ giải nén và chạy mẫu khi VM ở LAN segment `malnet` **và** đã đạt đủ 4 điều ở giai đoạn 4.
- Sau khi đã chạy mẫu, **không bao giờ** đổi card VM đó về NAT hay Bridged. Muốn dùng lại thì revert snapshot trước.
- Không giải nén mẫu trên laptop thật. Không cắm USB vào VM. Không copy file từ VM ra laptop.
- **Tránh ransomware, worm và file infector.** Worm lây qua SMB (WannaCry, EternalRocks) tự quét và
  lây sang máy khác trong mạng; file infector (Virut, Allaple) lây vào các file exe khác và cả USB.
  Chọn RAT, loader hoặc infostealer: AsyncRAT, Remcos, RedLine, Formbook.
- Mẫu có C2 đã chết vẫn dùng được: ThreatFlow bắt từ lúc malware hỏi DNS hoặc mở kết nối.
- Nên báo và xin phép thầy hướng dẫn trước khi chạy mẫu thật.

## Xử lý sự cố

| Triệu chứng | Nguyên nhân / cách xử lý |
|---|---|
| `Test-NetConnection` in `Ping … failed` | Bình thường, server chặn ICMP. Đọc `TcpTestSucceeded`, hoặc thêm `-InformationLevel Quiet`. |
| VM mất mạng hoàn toàn | Dịch vụ NAT của VMware đã tắt hoặc treo. Tên dịch vụ có dấu cách: `Get-Service "VMware NAT Service"`. Treo khi stop thì `taskkill /F /IM vmnat.exe` rồi `Start-Service "VMware NAT Service"`. Không được thì khởi động lại laptop. |
| Dịch vụ NAT hay tự chết | Xung đột Hyper-V. Kiểm tra `bcdedit /enum \| findstr -i hypervisorlaunchtype` và `Get-Service vmcompute`. |
| `scp` / `Test-NetConnection` không có | Thiếu OpenSSH Client: `Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0`. `Test-NetConnection` là lệnh PowerShell, không chạy trong `cmd`. |
| Agent không `active` | Trong VM xem `C:\Program Files (x86)\ossec-agent\ossec.log`. Tên VM phải khác tên laptop. |
| Giải nén báo lỗi mật khẩu | Dùng 7-Zip, không dùng Explorer hay `Expand-Archive`. Mật khẩu thường là `infected`. |
| Chạy mẫu mà không có alert | 1) IOC có trong danh sách chưa (`tf.py has`); 2) `service.log` của INetSim có thấy malware gọi ra không. Nhiều mẫu nhận ra đang chạy trong máy ảo và nằm im. |
| Mẫu bị xoá ngay khi giải nén | Defender còn bật. Tắt Tamper Protection trước, rồi Real-time protection. |
