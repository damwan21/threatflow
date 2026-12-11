# ThreatFlow Enforcement Service (Wazuh Active Response, chạy bằng quyền SYSTEM trên máy trạm).
# Rule 100200 (IP)     -> chặn IP bằng Windows Defender Firewall (netsh advfirewall), in + out
# Rule 100201 (domain) -> sinkhole domain trong file hosts (0.0.0.0) + flush DNS cache
# Tiến trình gây ra kết nối nằm trong thư mục người dùng -> kill + cách ly file vào C:\ProgramData\ThreatFlow\quarantine
# Wazuh tự gửi lệnh "delete" sau timeout (900s) -> gỡ chặn. Kết quả ghi vào actions.log để báo về server.
$ErrorActionPreference = 'Stop'
$Manager = '__MANAGER__'
$LogFile = 'C:\ProgramData\ThreatFlow\actions.log'
$Hosts = "$env:windir\System32\drivers\etc\hosts"
$AllowDomains = @('google.com', 'microsoft.com', 'windowsupdate.com', 'wazuh.com', 'github.com')
$Utf8 = New-Object System.Text.UTF8Encoding $false

function Write-Result($action, $type, $value, $status, $reason, $alert) {
    $ed = $alert.data.win.eventdata
    $rec = [ordered]@{ threatflow = [ordered]@{
        action = $action; type = $type; value = $value; status = $status; reason = $reason
        rule_id = $alert.rule.id; process = $ed.image; pid = $ed.processId; user = $ed.user
        host = $env:COMPUTERNAME; timestamp = (Get-Date).ToUniversalTime().ToString('o') } }
    [IO.File]::AppendAllText($LogFile, ($rec | ConvertTo-Json -Compress -Depth 4) + "`n", $Utf8)
}

function Test-Protected($type, $value) {
    if ($type -eq 'ip') {
        $ip = [Net.IPAddress]::Parse($value)
        if ($value -eq $Manager -or [Net.IPAddress]::IsLoopback($ip)) { return $true }
        $b = $ip.GetAddressBytes()
        # RFC1918 / link-local: không bao giờ chặn mạng nội bộ
        return ($b[0] -eq 10) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
               ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254)
    }
    foreach ($d in $AllowDomains) { if ($value -eq $d -or $value.EndsWith(".$d")) { return $true } }
    return $false
}

# Diệt tiến trình gây ra kết nối độc + cách ly file, CHỈ khi nó chạy từ thư mục người dùng (nơi file tải về / malware
# hay nằm). Trình duyệt và tiến trình hệ thống (Program Files, Windows) không bị đụng tới.
function Stop-Offender($alert) {
    $ed = $alert.data.win.eventdata
    $img = [string]$ed.image
    if (-not $ed.processId -or $img -notmatch '\\Users\\[^\\]+\\(Downloads|Desktop|Documents|AppData)\\|\\Temp\\') { return }
    try {
        $p = Get-Process -Id ([int]$ed.processId) -ErrorAction SilentlyContinue
        if ($p -and $p.Path -ieq $img) { Stop-Process -Id $p.Id -Force; $p.WaitForExit(5000) | Out-Null }
        $q = 'C:\ProgramData\ThreatFlow\quarantine'
        New-Item -ItemType Directory -Force $q | Out-Null
        $dest = '{0}\{1}.{2:yyyyMMddHHmmss}.quarantine' -f $q, $img.Split('\')[-1], (Get-Date)
        if (Test-Path -LiteralPath $img) { Move-Item -LiteralPath $img -Destination $dest -Force }
        Write-Result 'kill+quarantine' 'process' $img 'success' "PID $($ed.processId) killed, file -> $dest" $alert
    } catch {
        Write-Result 'kill+quarantine' 'process' $img 'failed' $_.Exception.Message $alert
    }
}

$msg = [Console]::In.ReadLine() | ConvertFrom-Json
$alert = $msg.parameters.alert
$ed = $alert.data.win.eventdata
# Alert rule 100200/100201, hoặc lệnh khẩn cấp từ SOC qua Wazuh API (cùng định dạng data)
if ($ed.destinationIp) { $type = 'ip'; $value = $ed.destinationIp }
elseif ($ed.queryName) { $type = 'domain'; $value = $ed.queryName.ToLower().TrimEnd('.') }
else { exit 0 }
# Lệnh khẩn cấp "unblock" (extra_args) = gỡ chặn ngay, không chờ TTL
if ($msg.parameters.extra_args -contains 'unblock') { $msg.command = 'delete' }

if ($msg.command -eq 'add') {
    # Giao thức stateful của Wazuh: hỏi execd xem key này đã đang bị chặn chưa
    $check = @{ version = 1; origin = @{ name = 'threatflow-block'; module = 'active-response' }
                command = 'check_keys'; parameters = @{ keys = @($value) } } | ConvertTo-Json -Compress -Depth 4
    [Console]::Out.WriteLine($check); [Console]::Out.Flush()
    $answer = [Console]::In.ReadLine() | ConvertFrom-Json
    # IOC đã đang bị chặn: không chặn lại, nhưng vẫn xử lý tiến trình mới chạm vào nó
    if ($answer.command -eq 'abort') { Stop-Offender $alert; exit 0 }

    if (Test-Protected $type $value) {
        Write-Result 'block' $type $value 'skipped' 'protected asset / allowlist' $alert; exit 0
    }
    try {
        if ($type -eq 'ip') {
            netsh advfirewall firewall add rule name="ThreatFlow-Block-$value" dir=out action=block remoteip=$value | Out-Null
            netsh advfirewall firewall add rule name="ThreatFlow-Block-$value" dir=in action=block remoteip=$value | Out-Null
            if (-not (netsh advfirewall firewall show rule name="ThreatFlow-Block-$value" | Select-String 'Block')) { throw 'firewall rule not found after add' }
            $reason = "Windows Firewall rule ThreatFlow-Block-$value (in+out)"
        } else {
            if (-not (Select-String -Path $Hosts -Pattern "^0\.0\.0\.0\s+$([regex]::Escape($value))\s" -Quiet)) {
                [IO.File]::AppendAllText($Hosts, "`r`n0.0.0.0 $value # ThreatFlow", [Text.Encoding]::ASCII)
            }
            ipconfig /flushdns | Out-Null
            $reason = "hosts sinkhole 0.0.0.0 $value"
        }
        Write-Result 'block' $type $value 'success' $reason $alert
    } catch {
        Write-Result 'block' $type $value 'failed' $_.Exception.Message $alert
    }
    Stop-Offender $alert
} elseif ($msg.command -eq 'delete') {
    try {
        if ($type -eq 'ip') {
            netsh advfirewall firewall delete rule name="ThreatFlow-Block-$value" | Out-Null
        } else {
            $keep = Get-Content $Hosts | Where-Object { $_ -notmatch "^0\.0\.0\.0\s+$([regex]::Escape($value))\s+# ThreatFlow" }
            Set-Content -Path $Hosts -Value $keep -Encoding ASCII
            ipconfig /flushdns | Out-Null
        }
        $why = if ($msg.parameters.extra_args -contains 'unblock') { 'SOC emergency unblock' } else { 'TTL expired (Wazuh active-response timeout)' }
        Write-Result 'unblock' $type $value 'success' $why $alert
    } catch {
        Write-Result 'unblock' $type $value 'failed' $_.Exception.Message $alert
    }
}
