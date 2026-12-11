#Requires -RunAsAdministrator
# ThreatFlow Client: cài Sysmon (telemetry) + Wazuh Agent (sync/alert) + script chặn (enforcement) lên máy trạm Windows.
# Chạy: PowerShell (Run as Administrator) -> Set-ExecutionPolicy -Scope Process Bypass -> .\install-threatflow.ps1
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # thanh tiến trình làm Invoke-WebRequest chậm 10 lần trên PS 5.1
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Manager = '__MANAGER__'
$EnrollPassword = '__ENROLL__'
$WazuhVersion = '4.14.9-1'   # phải <= phiên bản Wazuh manager
$Here = $PSScriptRoot
$Tmp = Join-Path $env:TEMP 'threatflow'
$AgentDir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
New-Item -ItemType Directory -Force $Tmp | Out-Null

Write-Host '[1/5] Kiem tra ket noi toi ThreatFlow Server...' -ForegroundColor Cyan
foreach ($port in 1514, 1515) {
    if (-not (Test-NetConnection $Manager -Port $port -WarningAction SilentlyContinue).TcpTestSucceeded) {
        throw "Khong ket noi duoc $Manager`:$port (mang truong/cong ty chan port?)"
    }
}

Write-Host '[2/5] Cai Sysmon (telemetry: Event 3 ket noi mang, Event 22 DNS query)...' -ForegroundColor Cyan
Invoke-WebRequest 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile "$Tmp\Sysmon.zip" -UseBasicParsing
Expand-Archive "$Tmp\Sysmon.zip" "$Tmp\Sysmon" -Force
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    & "$Tmp\Sysmon\Sysmon64.exe" -c "$Here\sysmon-config.xml"
} else {
    & "$Tmp\Sysmon\Sysmon64.exe" -accepteula -i "$Here\sysmon-config.xml"
}

Write-Host '[3/5] Cai Wazuh Agent (nhom threatflow)...' -ForegroundColor Cyan
if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
    Invoke-WebRequest "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.msi" -OutFile "$Tmp\wazuh-agent.msi" -UseBasicParsing
    $msiArgs = "/i `"$Tmp\wazuh-agent.msi`" /q WAZUH_MANAGER=$Manager WAZUH_REGISTRATION_SERVER=$Manager " +
            "WAZUH_REGISTRATION_PASSWORD=$EnrollPassword WAZUH_AGENT_GROUP=threatflow WAZUH_AGENT_NAME=$env:COMPUTERNAME"
    $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "msiexec loi $($p.ExitCode)" }
}

Write-Host '[4/5] Cai Enforcement Service (Active Response threatflow-block)...' -ForegroundColor Cyan
Copy-Item "$Here\threatflow-block.cmd", "$Here\threatflow-block.ps1" "$AgentDir\active-response\bin\" -Force
New-Item -ItemType Directory -Force 'C:\ProgramData\ThreatFlow' | Out-Null
if (-not (Test-Path 'C:\ProgramData\ThreatFlow\actions.log')) {
    [IO.File]::WriteAllText('C:\ProgramData\ThreatFlow\actions.log', '')   # không BOM để Wazuh đọc JSON
}
# Chính sách doanh nghiệp: tắt DNS-over-HTTPS của Edge/Chrome để mọi truy vấn DNS đi qua Windows (Sysmon Event 22 thấy được)
foreach ($k in 'HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'HKLM:\SOFTWARE\Policies\Google\Chrome') {
    New-Item $k -Force | Out-Null
    Set-ItemProperty $k -Name DnsOverHttpsMode -Value 'off'
}
if (Get-NetFirewallProfile | Where-Object { -not $_.Enabled }) {
    Write-Warning 'Windows Defender Firewall dang TAT o 1 profile: rule chan IP se khong co tac dung. Hay bat lai.'
}

Write-Host '[5/5] Khoi dong Wazuh Agent...' -ForegroundColor Cyan
Restart-Service WazuhSvc
$log = Join-Path $AgentDir 'ossec.log'
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep 2
    if (Select-String -Path $log -Pattern 'Connected to the server' -Quiet) {
        Write-Host "OK: agent $env:COMPUTERNAME da ket noi ThreatFlow Server $Manager" -ForegroundColor Green
        exit 0
    }
}
Write-Warning "Chua thay 'Connected to the server'. Xem log: $log"
Get-Content $log -Tail 15
