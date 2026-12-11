#Requires -RunAsAdministrator
# Gỡ mọi chặn của ThreatFlow trên máy trạm để tập demo lại. -Uninstall: gỡ luôn Wazuh Agent + Sysmon.
param([switch]$Uninstall)

Get-NetFirewallRule -DisplayName 'ThreatFlow-Block-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$hosts = "$env:windir\System32\drivers\etc\hosts"
Set-Content $hosts -Value (Get-Content $hosts | Where-Object { $_ -notmatch '# ThreatFlow' }) -Encoding ASCII
ipconfig /flushdns | Out-Null

if ($Uninstall) {
    $app = Get-CimInstance Win32_Product -Filter "Name like 'Wazuh Agent%'"
    if ($app) { Start-Process msiexec.exe -ArgumentList "/x $($app.IdentifyingNumber) /q" -Wait }
    $sysmon = Get-Command Sysmon64.exe -ErrorAction SilentlyContinue
    if ($sysmon) { & $sysmon.Source -u force }
    Remove-Item 'C:\ProgramData\ThreatFlow' -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($k in 'HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'HKLM:\SOFTWARE\Policies\Google\Chrome') {
        Remove-ItemProperty $k -Name DnsOverHttpsMode -ErrorAction SilentlyContinue
    }
    Write-Host 'Da go ThreatFlow client.' -ForegroundColor Green
} else {
    # execd nhớ các IOC đang chặn tới khi hết timeout -> restart để chặn lại được ngay
    Restart-Service WazuhSvc
    Write-Host 'Da go chan, san sang demo lai.' -ForegroundColor Green
}
