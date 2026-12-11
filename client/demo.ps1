# ThreatFlow demo trên máy trạm: tạo traffic tới IOC rồi theo dõi tới khi bị chặn.
#   .\demo.ps1 domain   -> S1: truy cập domain IOC (neverssl.com) -> Wazuh khớp DNS query -> sinkhole trong hosts
#   .\demo.ps1 ip       -> S2: kết nối IP IOC (188.184.67.127:80) -> Wazuh khớp Sysmon Event 3 -> Windows Firewall chặn
param(
    [ValidateSet('domain', 'ip')] [string]$Scenario = 'domain',
    [string]$Domain = 'neverssl.com',
    [string]$Ip = '188.184.67.127',
    [int]$TimeoutSec = 180
)
$ProgressPreference = 'SilentlyContinue'

function Test-Target {
    if ($Scenario -eq 'domain') {
        try { return (Invoke-WebRequest "http://$Domain" -UseBasicParsing -TimeoutSec 5).StatusCode -eq 200 } catch { return $false }
    }
    $c = New-Object Net.Sockets.TcpClient
    try { return $c.ConnectAsync($Ip, 80).Wait(3000) -and $c.Connected } catch { return $false } finally { $c.Dispose() }
}

$target = if ($Scenario -eq 'domain') { "http://$Domain" } else { "tcp://${Ip}:80" }
Write-Host "== ThreatFlow demo: $target ==" -ForegroundColor Cyan
$start = Get-Date
while (((Get-Date) - $start).TotalSeconds -lt $TimeoutSec) {
    $ok = Test-Target
    $t = '{0,5:N1}s' -f ((Get-Date) - $start).TotalSeconds
    if ($ok) {
        Write-Host "[$t] $target -> KET NOI DUOC (chua bi chan)" -ForegroundColor Yellow
    } else {
        Write-Host "[$t] $target -> BI CHAN" -ForegroundColor Red
        break
    }
    Start-Sleep 3
}

Write-Host "`n-- Bang chung tren may tram --" -ForegroundColor Cyan
if ($Scenario -eq 'domain') {
    Select-String -Path "$env:windir\System32\drivers\etc\hosts" -Pattern 'ThreatFlow' | ForEach-Object { $_.Line }
} else {
    netsh advfirewall firewall show rule name="ThreatFlow-Block-$Ip" | Select-String 'Rule Name|Direction|RemoteIP|Action'
}
Write-Host "`n-- actions.log (gui ve Wazuh Server) --" -ForegroundColor Cyan
Get-Content 'C:\ProgramData\ThreatFlow\actions.log' -Tail 3
