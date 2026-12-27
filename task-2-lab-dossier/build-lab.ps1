# RabTech Task 2 lab builder
# Builds two isolated, deliberately vulnerable VMs in VirtualBox and saves the
# evidence listed in the lab dossier (E-01 to E-08).
#
#   LAB-01  DVWA web app       http://127.0.0.1:8080/dvwa/   (this computer only)
#   LAB-02  Metasploitable 2   192.168.56.20                 (host-only network)
#
# It only creates VMs named LAB-01 and LAB-02 and only writes to the folder below.
# It does not touch your other VMs, and it leaves both lab VMs switched off.

param(
    [string]$Root = (Join-Path $env:USERPROFILE 'RabTech-Lab'),
    [string]$VBoxManage = '',
    [double]$WaitScale = 1
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$ZipName   = 'metasploitable-linux-2.0.0.zip'
$ZipUrl    = 'https://downloads.sourceforge.net/project/metasploitable/Metasploitable2/metasploitable-linux-2.0.0.zip'
# MD5 values published for this file: SourceForge original, VulnHub mirror.
$KnownMd5  = @('abb0a95bd4422397ed235a7284e2ed7f', '8825f2509a9b9a58ec66bd65ef83167f')
$WebUrl    = 'http://127.0.0.1:8080/dvwa/login.php'
$Lab2Ip    = '192.168.56.20'
$HostIp    = '192.168.56.1'
$Raw       = Join-Path $Root 'evidence\raw'
$Redacted  = Join-Path $Root 'evidence\redacted'
$VmFolder  = Join-Path $Root 'vms'
$Downloads = Join-Path $Root 'download'
$Diag      = Join-Path $Root 'diagnostics'

function Say([string]$Text) { Write-Host ('[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Text) }
function Nap([double]$Seconds) { Start-Sleep -Milliseconds ([int]($Seconds * 1000 * $WaitScale)) }

# Runs VBoxManage and stops the script if it reports an error.
function VBox {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $out = & $script:VBoxManage @args 2>&1 | ForEach-Object { "$_" } }
    finally { $ErrorActionPreference = $old }
    if ($LASTEXITCODE -ne 0) { throw ("VBoxManage {0} failed:`n{1}" -f ($args -join ' '), ($out -join "`n")) }
    return $out
}

function Get-VmInfo([string]$Name) {
    $info = @{}
    foreach ($line in (VBox showvminfo $Name --machinereadable)) {
        if ($line -match '^"?([^"=]+)"?="?(.*?)"?$') { $info[$Matches[1]] = $Matches[2] }
    }
    return $info
}

function Test-VmExists([string]$Name) {
    return [bool](@(VBox list vms) | Where-Object { $_ -like ('"{0}" *' -f $Name) })
}

function Wait-Until([scriptblock]$Test, [int]$Seconds) {
    $tries = [math]::Ceiling($Seconds / 5)
    for ($i = 0; $i -lt $tries; $i++) {
        if (& $Test) { return $true }
        Nap 5
    }
    return $false
}

function Test-Web {
    try { return ((Invoke-WebRequest -Uri $WebUrl -UseBasicParsing -TimeoutSec 5).StatusCode -eq 200) }
    catch { return $false }
}

function Test-Lab2Ping {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $reply = (ping.exe -n 1 -w 1500 $Lab2Ip 2>&1 | Out-String) }
    finally { $ErrorActionPreference = $old }
    return ($reply -match 'TTL=')
}

function Send-Line([string]$Vm, [string]$Text) {
    if ($Text) { [void](VBox controlvm $Vm keyboardputstring $Text) }
    Nap 0.5
    [void](VBox controlvm $Vm keyboardputscancode 1c 9c)
    Nap 1.5
}

function Connect-Console([string]$Vm) {
    Send-Line $Vm ''
    Nap 2
    Send-Line $Vm 'msfadmin'
    Nap 2
    Send-Line $Vm 'msfadmin'
    Nap 5
}

# Gives the VM a fixed address with no gateway, so it has no route out.
function Set-FixedAddress([string]$Vm, [string]$Ip, [switch]$NoIPv6) {
    Connect-Console $Vm
    Send-Line $Vm 'sudo -v'
    Nap 1
    Send-Line $Vm 'msfadmin'
    Nap 2
    Send-Line $Vm 'echo auto lo > /tmp/net'
    Send-Line $Vm 'echo iface lo inet loopback >> /tmp/net'
    Send-Line $Vm 'echo auto eth0 >> /tmp/net'
    Send-Line $Vm 'echo iface eth0 inet static >> /tmp/net'
    Send-Line $Vm "echo address $Ip >> /tmp/net"
    Send-Line $Vm 'echo netmask 255.255.255.0 >> /tmp/net'
    if ($NoIPv6) {
        Send-Line $Vm "echo 'up echo 0 > /proc/sys/net/ipv6/conf/eth0/accept_ra || true' >> /tmp/net"
        Send-Line $Vm 'sudo sed -i s/net-pf-10.ipv6/net-pf-10\ off/ /etc/modprobe.d/aliases'
        Send-Line $Vm 'echo blacklist ipv6 | sudo tee -a /etc/modprobe.d/blacklist'
    }
    Send-Line $Vm 'sudo cp /tmp/net /etc/network/interfaces'
    Send-Line $Vm 'sudo reboot'
}

function Save-Console([string]$Vm, [string]$Path) {
    Connect-Console $Vm
    Send-Line $Vm 'clear'
    Send-Line $Vm '/sbin/ifconfig eth0'
    Send-Line $Vm '/sbin/route -n'
    Nap 2
    [void](VBox controlvm $Vm screenshotpng $Path)
    Send-Line $Vm 'clear'
    Send-Line $Vm '/sbin/route -A inet6 -n'
    Nap 2
    [void](VBox controlvm $Vm screenshotpng ($Path -replace '\.png$', '_ipv6.png'))
}

function Stop-Lab([string]$Vm) {
    if ((Get-VmInfo $Vm)['VMState'] -eq 'poweroff') { return }
    try {
        Send-Line $Vm 'sudo poweroff'
        Nap 1
        Send-Line $Vm 'msfadmin'
    } catch { Say "Clean shutdown command failed for $Vm, switching it off instead." }
    if (-not (Wait-Until { (Get-VmInfo $Vm)['VMState'] -eq 'poweroff' } 60)) {
        [void](VBox controlvm $Vm poweroff)
    }
    Nap 3
}

# Repeats a VirtualBox command while VirtualBox is still releasing a VM or a disk.
function Invoke-Retry([scriptblock]$Command, [int]$Tries = 10) {
    for ($i = 1; $i -lt $Tries; $i++) {
        try { return (& $Command) } catch { Nap 3 }
    }
    return (& $Command)
}

# Makes VirtualBox forget a disk file it remembers from an earlier run. The file itself is kept.
function Remove-DiskEntry([string]$Path) {
    $id = $null
    foreach ($line in (VBox list hdds)) {
        if ($line -match '^UUID:\s+(\S+)') { $id = $Matches[1] }
        if ($line -match '^Location:\s+(.+?)\s*$' -and $Matches[1] -eq $Path) {
            try { [void](VBox closemedium disk $id) } catch { Say "VirtualBox kept its old entry for $Path" }
        }
    }
}

function New-LabVm([string]$Vm, [string]$SourceDisk) {
    Say "Creating $Vm"
    [void](VBox createvm --name $Vm --ostype Ubuntu --basefolder $VmFolder --register)
    [void](VBox modifyvm $Vm --memory 512 --cpus 1 --pae on --ioapic off --boot1 disk)
    $disk = Join-Path (Join-Path $VmFolder $Vm) "$Vm.vdi"
    Remove-DiskEntry $disk
    if (Test-Path $disk) { Remove-Item $disk }
    # Clone from a copy with a new name, because VirtualBox rejects this disk file the second time it sees it.
    $copy = Join-Path $Downloads ('source-{0}-{1}.vmdk' -f $Vm, (Get-Date -Format 'yyyyMMddHHmmss'))
    Copy-Item $SourceDisk $copy
    try { [void](VBox clonemedium disk $copy $disk --format VDI) }
    finally {
        Remove-DiskEntry $copy
        Remove-Item $copy -ErrorAction SilentlyContinue
    }
    [void](VBox storagectl $Vm --name IDE --add ide --controller PIIX4)
    [void](VBox storageattach $Vm --storagectl IDE --port 0 --device 0 --type hdd --medium $disk)
}

function Get-HostOnlyNames {
    $names = foreach ($line in (VBox list hostonlyifs)) { if ($line -match '^Name:\s+(.+?)\s*$') { $Matches[1] } }
    return @($names)
}

# The local address Windows picks for traffic to LAB-02. Opening this kind of socket sends nothing.
function Get-SourceAddress {
    $socket = New-Object Net.Sockets.UdpClient
    try { $socket.Connect($Lab2Ip, 9); return $socket.Client.LocalEndPoint.Address.ToString() }
    catch { return $null }
    finally { $socket.Close() }
}

# The adapter behind that address. Direct means it sits on the 192.168.56.x network itself.
function Get-LabRoute {
    $source = Get-SourceAddress
    if (-not $source) { return $null }
    $ip = Get-NetIPAddress -IPAddress $source -ErrorAction SilentlyContinue | Select-Object -First 1
    $card = Get-NetAdapter -IncludeHidden -InterfaceIndex $ip.InterfaceIndex -ErrorAction SilentlyContinue
    return [pscustomobject]@{ Name = [string]$card.InterfaceDescription; Direct = ($source -like '192.168.56.*') }
}

function Test-LabRoute {
    $route = Get-LabRoute
    return ($route -and $route.Direct -and ((Get-HostOnlyNames) -contains $route.Name))
}

# Records only virtual adapters and the 192.168.56.x network, not the home network.
function Save-NetworkCheck([string]$When) {
    $lines = @("== $When, $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $lines += (VBox list hostonlyifs | Where-Object { $_ -match '^(Name|DHCP|IPAddress|NetworkMask|Status):' })
    foreach ($card in (Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -match 'VirtualBox|VMware|Hyper-V' })) {
        $ip = Get-NetIPAddress -InterfaceIndex $card.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $lines += ('{0} | {1} | {2}' -f $card.InterfaceDescription, $card.Status, (@($ip | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength) $($_.AddressState)" }) -join ', '))
    }
    $route = Get-LabRoute
    $lines += "Windows would reach $Lab2Ip through: $($route.Name), direct: $($route.Direct)"
    foreach ($entry in (Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.DestinationPrefix -like '192.168.56.*' -or $_.DestinationPrefix -match '^(0|128)\.0\.0\.0/' })) {
        $via = Get-NetAdapter -IncludeHidden -InterfaceIndex $entry.InterfaceIndex -ErrorAction SilentlyContinue
        $kind = if ($entry.NextHop -eq '0.0.0.0') { 'direct' } else { 'gateway' }
        $lines += ('Path {0} | {1} | {2} | metric {3} | {4}' -f $entry.DestinationPrefix, $kind, $via.InterfaceDescription, $entry.RouteMetric, $entry.Protocol)
    }
    [IO.File]::AppendAllText((Join-Path $Diag 'network-check.txt'), ($lines -join "`r`n") + "`r`n`r`n")
}

# Copies a text file with the Windows user name and computer name removed.
function Save-Redacted([string]$File) {
    $text = [IO.File]::ReadAllText((Join-Path $Raw $File))
    foreach ($secret in @($env:USERPROFILE, $env:USERNAME, $env:COMPUTERNAME)) {
        if ($secret) { $text = $text -replace [regex]::Escape($secret), '[removed]' }
    }
    [IO.File]::WriteAllText((Join-Path $Redacted $File), $text)
}

function Save-Text([string]$File, [string]$Command, $Lines) {
    $head = @("Captured: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')", "Command:  $Command", '')
    [IO.File]::WriteAllText((Join-Path $Raw $File), (($head + @($Lines)) -join "`r`n") + "`r`n")
    Save-Redacted $File
}

# ---------------------------------------------------------------- checks
if (-not $VBoxManage) {
    $folder = $env:VBOX_MSI_INSTALL_PATH
    if (-not $folder) { $folder = Join-Path $env:ProgramFiles 'Oracle\VirtualBox' }
    $VBoxManage = Join-Path $folder 'VBoxManage.exe'
}
$script:VBoxManage = $VBoxManage
if (-not (Test-Path $VBoxManage)) { throw "VirtualBox was not found at $VBoxManage" }

foreach ($dir in @($Raw, $Redacted, $VmFolder, $Downloads, $Diag)) { [void](New-Item -ItemType Directory -Force -Path $dir) }
$version = (VBox --version | Select-Object -Last 1)
Say "VirtualBox $version, working folder $Root"
Get-ChildItem $Raw, $Redacted -File |
    Where-Object { $_.Name -match '^(E-0\d|LAB-0\d_|problem_|SHA256)' } | Remove-Item

foreach ($vm in 'LAB-01', 'LAB-02') {
    if (Test-VmExists $vm) {
        $info = Get-VmInfo $vm
        if (-not (($info['CfgFile'] -replace '\\\\', '\').StartsWith($VmFolder, [StringComparison]::OrdinalIgnoreCase))) {
            throw "A VM called $vm already exists and was not made by this script. Rename it, then run this again."
        }
        Say "Removing the $vm left by an earlier run of this script"
        if ($info['VMState'] -ne 'poweroff' -and $info['VMState'] -ne 'aborted') { [void](VBox controlvm $vm poweroff); Nap 5 }
        [void](Invoke-Retry { VBox unregistervm $vm --delete })
    }
}
if (Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue) {
    throw 'Another program is already using port 8080. Close it, then run this again.'
}
if ((Get-Item $Root).PSDrive.Free -lt 9GB) { throw 'At least 9 GB of free disk space is needed.' }

# ---------------------------------------------------------------- download
$zip = Join-Path $Downloads $ZipName
if (-not (Test-Path $zip)) {
    Say 'Downloading Metasploitable 2 (865 MB) from SourceForge'
    & "$env:SystemRoot\System32\curl.exe" -L --fail --retry 5 -C - -o "$zip.part" $ZipUrl
    if ($LASTEXITCODE -ne 0) { throw 'The download failed. Run this again to resume it.' }
    Move-Item "$zip.part" $zip
}
$md5 = (Get-FileHash $zip -Algorithm MD5).Hash.ToLower()
$sha = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
if ($KnownMd5 -notcontains $md5) {
    throw "The download does not match a published checksum, so nothing was built. MD5 found: $md5"
}
Say 'Download matches a published checksum'

$vmdk = Get-ChildItem $Downloads -Recurse -Filter 'Metasploitable.vmdk' | Select-Object -First 1
if (-not $vmdk) {
    Say 'Unpacking'
    & "$env:SystemRoot\System32\tar.exe" -xf $zip -C $Downloads
    if ($LASTEXITCODE -ne 0) { throw 'Unpacking failed.' }
    $vmdk = Get-ChildItem $Downloads -Recurse -Filter 'Metasploitable.vmdk' | Select-Object -First 1
}
if (-not $vmdk) { throw 'The disk file was not found in the download.' }
Get-ChildItem $Downloads -Filter 'source-LAB-0*.vmdk' | Remove-Item
Remove-DiskEntry $vmdk.FullName

# ---------------------------------------------------------------- host-only network
Save-NetworkCheck 'before'
if (-not (Test-LabRoute)) {
    $route = Get-LabRoute
    if ($route -and $route.Direct) {
        throw "Another network on this PC already uses 192.168.56.x: $($route.Name). Nothing was built."
    }
    if ((Get-HostOnlyNames).Count -eq 0) {
        Say 'Creating a host-only network. Click Yes if Windows asks.'
        [void](VBox hostonlyif create)
    }
    # Use the newest host-only adapter, so one that your other VMs rely on is left alone.
    $newest = Get-HostOnlyNames |
        Sort-Object { if ($_ -match '#(\d+)$') { [int]$Matches[1] } else { 1 } } | Select-Object -Last 1
    $card = Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -eq $newest } | Select-Object -First 1
    if (-not $card) { throw "Windows does not list the adapter $newest." }
    if (-not (Test-LabRoute)) {
        Say "Repairing the private network on $newest. Click Yes when Windows asks about Windows PowerShell (Microsoft)."
        $n = $card.ifIndex
        $repair = @(
            "Get-NetRoute -DestinationPrefix '$Lab2Ip/32' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:`$false",
            "Restart-NetAdapter -InterfaceDescription '$newest'",
            "Start-Sleep 5",
            "netsh interface ipv4 set address name=$n static $HostIp 255.255.255.0",
            "Start-Sleep 5",
            "if (-not (Get-NetRoute -InterfaceIndex $n -DestinationPrefix '192.168.56.0/24' -ErrorAction SilentlyContinue)) { New-NetRoute -InterfaceIndex $n -DestinationPrefix '192.168.56.0/24' -NextHop '0.0.0.0' -PolicyStore ActiveStore }"
        ) -join '; '
        $log = Join-Path $Diag 'network-repair.txt'
        try {
            Start-Process powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"& { $repair } *> '$log'`""
        } catch { throw 'The Windows prompt was not approved. Run this again and click Yes.' }
    }
    $ready = Wait-Until { Test-LabRoute } 60
    Save-NetworkCheck 'after'
    if (-not $ready) {
        throw "Windows still sends 192.168.56.x traffic through '$((Get-LabRoute).Name)'. Nothing was built. Details are in $Diag"
    }
}
$adapter = (Get-LabRoute).Name
Say "Host-only network: $adapter"
if (Test-Lab2Ping) { throw "$Lab2Ip is already used by another machine. Switch off your other VMs, then run this again." }

$ok = $false
try {
    # ------------------------------------------------------------ LAB-02
    New-LabVm 'LAB-02' $vmdk.FullName
    [void](VBox modifyvm LAB-02 --nic1 hostonly --hostonlyadapter1 $adapter)
    foreach ($try in 1, 2) {
        $pause = 100 * $try
        Say "Starting LAB-02 (attempt $try). Waiting $pause seconds for it to boot."
        [void](Invoke-Retry { VBox startvm LAB-02 --type headless })
        Nap $pause
        Say 'Setting the LAB-02 address'
        Set-FixedAddress 'LAB-02' $Lab2Ip
        if (Wait-Until { Test-Lab2Ping } 150) { break }
        Save-Console 'LAB-02' (Join-Path $Diag "LAB-02_attempt$try.png")
        Save-NetworkCheck "LAB-02 attempt $try failed"
        if ($try -eq 2) { throw 'LAB-02 did not take its address. Details are in the diagnostics folder.' }
        [void](VBox controlvm LAB-02 poweroff)
        Nap 5
    }
    Nap 45
    Save-Console 'LAB-02' (Join-Path $Raw 'E-05_E-06_LAB-02_network.png')
    Save-Text 'E-07_LAB-02_ping.txt' "ping $Lab2Ip" (ping.exe $Lab2Ip)

    # ------------------------------------------------------------ LAB-01
    New-LabVm 'LAB-01' $vmdk.FullName
    [void](VBox modifyvm LAB-01 --nic1 nat --natpf1 'web,tcp,127.0.0.1,8080,10.0.2.15,80')
    Say 'Starting LAB-01'
    [void](Invoke-Retry { VBox startvm LAB-01 --type headless })
    if (-not (Wait-Until { Test-Web } 300)) { throw 'LAB-01 did not start its web app within 5 minutes.' }
    Nap 30
    Say 'Removing the route out of LAB-01'
    Set-FixedAddress 'LAB-01' '10.0.2.15' -NoIPv6
    Nap 30
    if (-not (Wait-Until { Test-Web } 300)) { throw 'LAB-01 did not come back after its network change.' }
    Nap 30
    Save-Console 'LAB-01' (Join-Path $Raw 'E-06_LAB-01_network.png')

    $page = Invoke-WebRequest -Uri $WebUrl -UseBasicParsing
    $title = if ($page.Content -match '(?is)<title>(.*?)</title>') { $Matches[1].Trim() } else { 'no title' }
    Save-Text 'E-02_LAB-01_web-response.txt' "GET $WebUrl" @("Status: $($page.StatusCode)", "Title:  $title", "Server: $($page.Headers['Server'])")
    $edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") |
        Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($edge) {
        $shot = Join-Path $Raw 'E-02_LAB-01_web.png'
        $profileDir = Join-Path $Root 'edge-temp'
        Start-Process $edge -Wait -ArgumentList @('--headless', '--disable-gpu', '--no-first-run', '--window-size=1100,800',
            "--user-data-dir=`"$profileDir`"", "--screenshot=`"$shot`"", $WebUrl)
        [void](Wait-Until { Test-Path $shot } 20)
        Remove-Item $profileDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    $listen = Get-NetTCPConnection -LocalPort 8080 -State Listen
    Save-Text 'E-03_LAB-01_netstat.txt' 'netstat -ano | findstr :8080 | findstr LISTENING' (netstat.exe -ano | Select-String ':8080 .*LISTENING' | ForEach-Object { $_.Line })
    if ($listen | Where-Object { $_.LocalAddress -ne '127.0.0.1' }) { throw 'LAB-01 is open to the network. Stopping.' }

    # ------------------------------------------------------------ switch off, snapshot, record
    Say 'Switching both VMs off and taking clean snapshots'
    $settings = @()
    $snapshots = @()
    foreach ($vm in 'LAB-01', 'LAB-02') {
        Stop-Lab $vm
        [void](Invoke-Retry { VBox snapshot $vm take clean-baseline })
        $settings += "$vm"
        $settings += (VBox showvminfo $vm | Where-Object { $_ -match '^NIC |Shared folders|Clipboard Mode|Drag and drop Mode' })
        $settings += ''
        $snapshots += "$vm"
        $snapshots += (VBox snapshot $vm list)
        $snapshots += ''
    }
    Save-Text 'E-01_source-image.txt' "Get-FileHash $ZipName" @("File:    $ZipName", "Source:  $ZipUrl", "MD5:     $md5", "SHA-256: $sha", "VirtualBox: $version")
    Save-Text 'E-04_network-settings.txt' 'VBoxManage showvminfo LAB-01; VBoxManage showvminfo LAB-02' $settings
    Save-Text 'E-08_snapshots.txt' 'VBoxManage snapshot LAB-01 list; VBoxManage snapshot LAB-02 list' $snapshots
    Get-ChildItem $Raw -Filter '*.png' | Copy-Item -Destination $Redacted -Force
    $ok = $true
}
finally {
    if (-not $ok) {
        Say 'Something went wrong. Switching the lab VMs off.'
        foreach ($vm in 'LAB-01', 'LAB-02') { try { [void](VBox controlvm $vm poweroff) } catch { } }
    }
    $hashes = Get-ChildItem $Raw -File | Where-Object { $_.Name -ne 'SHA256.txt' } |
        ForEach-Object { '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name }
    [IO.File]::WriteAllText((Join-Path $Raw 'SHA256.txt'), (@($hashes) -join "`r`n") + "`r`n")
}

Say "Finished. Both VMs are off. Evidence: $(Join-Path $Root 'evidence')"
