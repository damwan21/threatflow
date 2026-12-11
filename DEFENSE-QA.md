# ThreatFlow (C1NE09) — Câu hỏi phản biện và cách trả lời

Số liệu trong file là số đo thật trên hệ thống, cập nhật 2026-11-09. Khi báo cáo, đọc lại bằng
`python3 server/tf.py status` và `python3 server/tf.py alerts 20` để lấy số mới nhất.

Số liệu chốt: 4959 indicator trong OpenCTI; đang phân phối 1225 IOC dạng IP và 3114 dạng domain;
lan truyền từ OpenCTI tới máy trạm 75–123 giây; phát hiện 4,3 giây; chặn thêm 1 giây; chặn tự gỡ sau 900 giây.

---

## Nhóm 1. Giá trị của đề tài

**H: Cái này có thay thế được antivirus không?**

Không, và không nhằm thay thế. Antivirus nhìn vào **file**; ThreatFlow nhìn vào **hạ tầng của kẻ tấn công**,
tức domain và IP mà máy gọi tới.

Lý do ThreatFlow bắt được thứ antivirus bỏ sót nằm ở kinh tế của kẻ tấn công: biên dịch lại file cho khác
mã băm là việc rẻ, nên antivirus luôn chạy sau; còn dựng hạ tầng C2 thì đắt, nên cùng một domain C2 được
dùng lại cho rất nhiều biến thể. Tình huống thường gặp: file mã độc hoàn toàn mới, antivirus không nhận ra,
nhưng domain C2 của nó đã bị báo cáo từ hôm trước.

Thêm hai trường hợp antivirus gần như luôn thua: công cụ hợp pháp có chữ ký số bị lợi dụng
(`powershell.exe`, `certutil.exe`), và mã độc chỉ sống trong bộ nhớ. Phép thử của nhóm là ví dụ:
alert ghi `powershell.exe truy vấn domain độc hại telyvos.cc`, không có file độc nào.

Ngược lại, antivirus mạnh hơn ở ransomware mã hoá cục bộ không gọi C2, mã độc có C2 chưa ai báo,
và lây qua USB. Triển khai thật thì chạy cả hai.

**H: Đóng góp của nhóm là gì? Ba phần mềm kia đều có sẵn mà.**

Cài rời thì ba phần mềm không biết nhau. Nhóm nối chúng thành một vòng kín tự động, và viết ba phần không có sẵn:

1. **Tầng thực thi trên máy trạm.** Wazuh chỉ báo động, không tự chặn. Nhóm viết script Active Response:
   IP thì chặn bằng `netsh advfirewall` cả in và out; domain thì sinkhole `0.0.0.0` trong file hosts;
   tiến trình gây ra kết nối nếu chạy từ thư mục người dùng thì bị kill và cách ly file.
2. **Bộ lọc an toàn.** Phần quan trọng nhất về kỹ thuật. Chi tiết ở nhóm câu hỏi 2.
3. **Cơ chế tự gỡ chặn** sau 900 giây, để sai sót tự phục hồi mà không cần người can thiệp.

**H: Vì sao cần cả ba thành phần, sao không chỉ dùng Wazuh?**

Mỗi tầng trả lời một câu hỏi khác nhau và thay thế được độc lập. OpenCTI trả lời "mối nguy là gì,
dấu hiệu nào, theo kỹ thuật ATT&CK nào". Shuffle trả lời "ai đưa IOC xuống máy trạm, khi nào".
Wazuh trả lời "máy trạm có chạm vào IOC không, xử lý thế nào".

Chỉ dùng Wazuh thì phải gõ tay IOC vào từng lần, không có ngữ cảnh tình báo và không truy được nguồn.

---

## Nhóm 2. An toàn và sai sót

**H: Nếu một IOC sai bị đẩy xuống thì sao? Chặn nhầm `google.com` thì cả công ty mất mạng.**

Đây là rủi ro lớn nhất của mô hình này, và nhóm xử lý bằng ba lớp:

1. **Ngưỡng điểm tin cậy.** Chỉ indicator có score ≥ 70 mới được phân phối. Điểm tính theo độ tin cậy
   của nguồn, cộng thêm khi nhiều nguồn độc lập cùng báo một IOC.
2. **Bộ lọc allowlist** ở `server/shuffle/threatflow/sync_iocs.py:57`. Chỉ phân phối IP định tuyến được
   trên Internet, và loại ra các dịch vụ thiết yếu: IP của chính server, `8.8.8.8`, `1.1.1.1`,
   cùng các domain `google.com`, `microsoft.com`, `windowsupdate.com`, `wazuh.com`, `github.com`.
3. **Lớp bảo vệ thứ hai ngay trên máy trạm.** Script enforcement tự từ chối chặn dải mạng nội bộ
   (RFC1918), địa chỉ loopback, link-local và IP của Wazuh manager. Kể cả server có ra lệnh sai,
   máy trạm vẫn không tự cắt mạng của mình.

Ngoài ra chặn tự hết hạn sau 900 giây, nên một lần chặn sai gây ảnh hưởng tối đa 15 phút rồi tự phục hồi.
SOC cũng gỡ ngay được bằng `python3 tf.py unblock <agent_id> <ioc>`.

**H: Vì sao chặn chỉ giữ 900 giây mà không giữ mãi?**

Hai lý do. Thứ nhất, để sai sót tự phục hồi, không cần người vào sửa tay trên từng máy.
Thứ hai, hạ tầng C2 thay đổi liên tục; một IP hôm nay là C2 thì tuần sau có thể đã được cấp lại
cho dịch vụ hợp pháp. Giữ chặn vĩnh viễn sẽ tích tụ thành hàng nghìn luật firewall sai.
IOC còn trong danh sách thì lần máy chạm tới tiếp theo sẽ bị chặn lại ngay.

**H: Tiến trình nào bị diệt? Có diệt cả trình duyệt không?**

Chỉ diệt tiến trình chạy từ thư mục người dùng: `Downloads`, `Desktop`, `Documents`, `AppData`
hoặc `Temp`. Đó là nơi file tải về và mã độc thường nằm. Tiến trình trong `Program Files` và
`Windows` không bị đụng tới, nên trình duyệt và tiến trình hệ thống chỉ bị chặn domain chứ không bị diệt.
Quyết định này là có chủ ý: diệt `msedge.exe` hay một tiến trình hệ thống gây thiệt hại lớn hơn mối nguy.

---

## Nhóm 3. Giới hạn kỹ thuật (chủ động nói ra, đừng chờ bị hỏi)

**H: Việc so khớp IOC diễn ra ở đâu?**

Ở **Wazuh manager**, không phải trên máy trạm. Agent chỉ gửi log Sysmon lên, manager so với CDB list
rồi ra lệnh Active Response ngược về. Hệ quả: máy trạm mất kết nối tới server thì không có phát hiện
và không có chặn.

Nhóm đã gặp đúng tình huống này trong quá trình thử nghiệm: một bộ luật firewall trên máy chủ ảo hoá
đã cắt luôn đường của agent, và hệ thống im lặng hoàn toàn. Bài học rút ra: `lastKeepAlive` phải được
giám sát, vì trạng thái `active` của Wazuh còn giữ tới 10 phút sau khi agent đã mất kết nối.

**H: Mã độc hoàn toàn mới, chưa ai công bố IOC, thì sao?**

Không bắt được. Hệ thống dựa trên IOC nên chỉ bắt mối nguy đã biết. Đây là giới hạn bản chất của
mô hình tình báo, không phải lỗi cài đặt. Vì vậy nó là lớp bổ sung cho antivirus, không thay thế.

**H: Nếu mã độc kết nối thẳng bằng IP, không dùng DNS?**

Vẫn bắt được, bằng rule `100200` khớp `destinationIp` từ Sysmon event 3. Nhưng độ tin cậy thấp hơn
đường DNS: nếu kết nối bị chặn ở tầng dưới và không bao giờ thành lập, Sysmon có thể không ghi event 3.
Đường DNS (event 22, rule `100201`) thì chắc chắn được ghi kể cả khi truy vấn thất bại —
nhóm đã kiểm chứng điều này với `telyvos.cc`, một domain C2 đã chết: DNS trả về `SERVFAIL`
mà alert vẫn nổ.

**H: Nếu mã độc dùng DNS over HTTPS để tránh bị thấy?**

Script cài đặt đã đặt policy `DnsOverHttpsMode=off` cho Edge và Chrome, nên trình duyệt không che được
truy vấn DNS. Nhưng mã độc tự cài DoH client riêng thì vẫn vượt qua được đường DNS. Khi đó chỉ còn
dựa vào đường IP, và đó là một hạn chế còn mở.

**H: Đã thử với mã độc thật chưa?**

Rồi, bằng mẫu mã độc thật chạy trong VM Windows 10 cô lập (gateway INetSim, xem `lab-vm/`):

- **08/11/2026**, mẫu SHA-256 `ed91e797…f7943ae89` gọi C2 `203.202.232.26:14641`. Analyst nhập C2 đó vào OpenCTI.
  Máy DESKTOP-DU5Q8PB: Sysmon ghi kết nối lúc 16:10:54.071, alert 100200 sau **2,7 s**, chặn IP thành công sau
  thêm **2,9 s**, tự gỡ chặn đúng **900 s** sau. Máy DESKTOP-B90A8LN: phát hiện **0,8 s**, chặn sau 12,2 s
  (vượt chỉ tiêu 10 s ở lần này).
- **11/12/2026**, mẫu `8ae9be88…` và `ed91e797…` trên OPREKIN-PC và QUOCDAT: rule hành vi **100220**
  (tiến trình chạy từ Downloads/Desktop/Temp/Roaming/Public) bắn 9 lần, kể cả khi mẫu chưa gọi ra ngoài.

Trước đó, chuỗi phát hiện–chặn cũng đã được kiểm với **IOC thật** từ ThreatFox (`telyvos.cc`, C2 của ACR Stealer),
MTTD 4,3 giây.

**H: Bảo mật của chính hệ thống thì sao?**

Đây là điểm yếu còn tồn tại và nhóm đã ghi nhận trong `TESTPLAN.md` ở mục SEC-04, xếp loại chặn phát hành:
các cổng quản trị 55000, 8080, 3001 và 5601 đang mở ra Internet và chạy HTTP không mã hoá;
thông tin đăng nhập còn lưu dạng văn bản thường. Trong môi trường thật, bắt buộc đặt sau VPN hoặc
reverse proxy có TLS, và chuyển thông tin đăng nhập sang trình quản lý bí mật.

Bằng chứng cho thấy đây là rủi ro thật, không lý thuyết. Số đo trên máy chủ của nhóm trong 24 giờ
(2026-11-08 00:00 đến 2026-11-09 00:13), lấy từ `/var/log/auth.log` và log của Wazuh manager:

| Số đo | Giá trị |
|---|---|
| Lượt đăng nhập SSH thất bại | 7299 |
| IP tấn công nhiều nhất | `109.160.32.151`, 1197 lượt |
| Tài khoản bị thử nhiều nhất | `root` 3498, `ubuntu` 657, `admin` 306 |
| Lượt thử đăng ký agent Wazuh giả bằng mật khẩu sai | 2, từ `85.217.149.56` và `66.132.195.107` |
| Đăng nhập thành công từ IP lạ | 0 |

Hai dòng cuối đáng nhấn. Việc có kẻ thử đăng ký một agent giả vào hệ thống đúng là kịch bản tấn công
mà cơ chế mật khẩu đăng ký agent (`use_password yes`) sinh ra để chống, và nó đã chặn được.
Việc không có đăng nhập thành công nào từ địa chỉ lạ cho thấy máy chủ chưa bị xâm nhập.

Lệnh lấy lại số liệu khi báo cáo:

```
sudo grep -c "Failed password" /var/log/auth.log
sudo grep "Failed password" /var/log/auth.log | grep -oE "from [0-9.]+" | sort | uniq -c | sort -rn | head -5
sudo grep "Accepted" /var/log/auth.log | grep -oE "for [A-Za-z0-9_.-]+ from [0-9.]+" | sort | uniq -c | sort -rn
sudo docker exec wazuh-wazuh.manager-1 grep -ac "Invalid password provided" /var/ossec/logs/ossec.log
```

---

## Nhóm 4. Vận hành và số liệu

**H: Độ trễ bao nhiêu? Đo bằng cách nào?**

| Chặng | Số đo | Cách đo |
|---|---|---|
| OpenCTI tới máy trạm | 75–123 giây | Thời điểm tạo indicator, so với thời điểm IOC xuất hiện trong CDB list |
| Máy trạm chạm IOC tới alert (MTTD) | 4,3 giây | `utcTime` của Sysmon so với `timestamp` của alert, in bởi `tf.py alerts` |
| Alert tới chặn xong (MTTR) | khoảng 1 giây | Khoảng cách giữa alert `100201` và alert `100210` |

Toàn bộ đều đo từ log thật, không phải ước lượng. `tf.py alerts` tự in `[detect Xs]` cho từng alert.

**H: Mở rộng được bao nhiêu máy?**

Hiện kiểm thử với 2 máy trạm Windows thật. Giới hạn thực tế nằm ở Wazuh manager, không nằm ở thiết kế
của ThreatFlow: một manager xử lý được hàng nghìn agent, và CDB list là dạng tra cứu bảng băm nên
số lượng IOC gần như không ảnh hưởng tới tốc độ so khớp. Phần đồng bộ IOC cũng không phụ thuộc số máy,
vì Shuffle chỉ ghi vào danh sách trên manager một lần.

**H: Vì sao demo phải tắt Windows Defender?**

Không phải vì hai bên xung đột. Defender sẽ xoá mẫu trước khi ThreatFlow kịp thể hiện lớp của mình,
nên để nhìn thấy đúng chuỗi phát hiện và chặn thì phải tắt. Khi triển khai thật thì chạy cả hai:
Defender bắt phần lớn, ThreatFlow bắt phần Defender bỏ sót.

**H: Nếu Shuffle hoặc OpenCTI chết thì sao?**

IOC đã phân phối vẫn nằm trong CDB list trên Wazuh manager, nên phát hiện và chặn vẫn hoạt động bình thường;
chỉ mất khả năng cập nhật IOC mới. Shuffle cũng có hai đường kích hoạt, webhook và định kỳ 300 giây,
nên nếu webhook của OpenCTI lỗi thì lần đồng bộ theo lịch vẫn bắt được IOC bị bỏ sót.

**H: Nguồn IOC lấy từ đâu, có đáng tin không?**

Bốn nguồn công khai qua connector tự viết: Feodo Tracker, Emerging Threats, IPsum mức 7 và OpenPhish;
cộng MITRE ATT&CK cho phần kỹ thuật. Điểm tin cậy tính theo độ tin cậy của nguồn, cộng thêm khi nhiều
nguồn độc lập cùng báo. Ngưỡng phân phối là 70. IOC thử nghiệm trong báo cáo lấy từ ThreatFox,
là nguồn có liên kết trực tiếp giữa IOC và mẫu mã độc cụ thể.
