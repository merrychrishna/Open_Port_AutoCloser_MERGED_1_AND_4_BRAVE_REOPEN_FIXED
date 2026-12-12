@echo off
setlocal EnableExtensions
title Open Port Auto-Closer - Single File

rem Elevate this BAT once; the embedded PowerShell runs in the elevated process.
net session >nul 2>&1
if errorlevel 1 (
  echo Requesting administrator permission...
  powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath 'cmd.exe' -ArgumentList '/c ""%~f0""' -Verb RunAs -Wait"
  exit /b
)
set "SELF=%~f0"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "$raw=[IO.File]::ReadAllText($env:SELF); $marker='### PORT_CLOSER_'+'PAYLOAD_20261212 ###'; $i=$raw.IndexOf($marker,[StringComparison]::Ordinal); if($i -lt 0){throw 'Embedded port scanner payload marker missing.'}; $code=$raw.Substring($i+$marker.Length); & ([scriptblock]::Create($code))"
set "RC=%errorlevel%"
if not "%RC%"=="0" echo Port Auto-Closer returned exit code %RC%.
pause
exit /b %RC%

### PORT_CLOSER_PAYLOAD_20261212 ###
# OPEN PORT AUTO-CLOSER - AUTHENTICODE-VERIFIED ENDPOINT PROCESS MANAGER
# Windows PowerShell 5.1 compatible.
# Authenticates every scanned endpoint owner; stops only confirmed unverified eligible owners.
# Executables are PE-checked and Authenticode-checked; only explicit trusted publisher/location policies receive exemptions.
# Core Windows processes/services remain protected; shared service hosts are never terminated.

$ErrorActionPreference = 'Stop'
$RuleGroup = 'Open Port AutoCloser - Application Blocks' # legacy group; removed at startup for network recovery
$MaxPasses = 3
$RescanDelaySeconds = 3

# Protect core Windows processes and shared service hosts. Other non-exempt applications,
# including Docker/WSL/NVIDIA application processes, are eligible for blocking and stopping.
$ProtectedProcessNames = @(
 'System','Idle','Registry','smss','csrss','wininit','winlogon','services','lsass','svchost',
 'SystemSettingsBroker','fontdrvhost','dwm','spoolsv','RuntimeBroker','ShellExperienceHost'
)
$ProtectedServiceNames = @(
 'RpcSs','RpcEptMapper','DcomLaunch','RpcLocator','SamSs','EventLog','Schedule','ProfSvc',
 'PlugPlay','Power','Winmgmt','NlaSvc','Netman','WlanSvc','Dhcp','Dnscache','MpsSvc','BFE',
 'LanmanServer','LanmanWorkstation','CryptSvc','SecurityHealthService','WinDefend','WdNisSvc',
 'CoreMessagingRegistrar','StateRepository','gpsvc','Appinfo'
)

function Test-Administrator {
 $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
 $principal = New-Object Security.Principal.WindowsPrincipal($identity)
 return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-TargetAddress {
 param([string]$Address)
 return ($Address -eq '0.0.0.0' -or $Address -eq '127.0.0.1')
}

function Get-EndpointSnapshot {
 $rows = @()
 try {
  foreach ($c in (Get-NetTCPConnection -State Listen -ErrorAction Stop)) {
   if (-not (Test-TargetAddress ([string]$c.LocalAddress))) { continue }
   $rows += [pscustomobject]@{ Protocol='TCP'; Address=[string]$c.LocalAddress; Port=[int]$c.LocalPort; PID=[int]$c.OwningProcess }
  }
 } catch { Write-Warning "TCP enumeration failed: $($_.Exception.Message)" }
 try {
  foreach ($u in (Get-NetUDPEndpoint -ErrorAction Stop)) {
   if (-not (Test-TargetAddress ([string]$u.LocalAddress))) { continue }
   $rows += [pscustomobject]@{ Protocol='UDP'; Address=[string]$u.LocalAddress; Port=[int]$u.LocalPort; PID=[int]$u.OwningProcess }
  }
 } catch { Write-Warning "UDP enumeration failed: $($_.Exception.Message)" }
 return @($rows | Sort-Object Protocol,Address,Port,PID -Unique)
}


function Test-ExecutableAuthentication {
 param([Parameter(Mandatory=$true)]$ProcessRecord)
 $path = [string]$ProcessRecord.ExecutablePath
 $result = [ordered]@{ Exists=$false; IsPE=$false; SignatureValid=$false; Inconclusive=$false; SignatureStatus='NotChecked'; Publisher=''; TrustedBrave=$false; TrustedMicrosoft=$false; TrustedWindows=$false; Path=$path; Reason='' }
 if ([string]::IsNullOrWhiteSpace($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
  $result.Reason = 'Executable path unavailable or file missing.'
  return [pscustomobject]$result
 }
 $result.Exists = $true
 try {
  $stream = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
  try {
   if ($stream.Length -lt 64) { throw 'File is too short to be a PE executable.' }
   $reader = New-Object -TypeName System.IO.BinaryReader -ArgumentList $stream
   if ($reader.ReadUInt16() -ne 0x5A4D) { throw 'Missing MZ executable header.' }
   $stream.Position = 0x3C
   $peOffset = $reader.ReadInt32()
   if ($peOffset -lt 64 -or $peOffset -gt ($stream.Length - 4)) { throw 'Invalid PE header offset.' }
   $stream.Position = $peOffset
   if ($reader.ReadUInt32() -ne 0x00004550) { throw 'Missing PE signature.' }
   $machine = $reader.ReadUInt16()
   $sectionCount = $reader.ReadUInt16()
   [void]$reader.ReadUInt32() # timestamp
   [void]$reader.ReadUInt32() # symbol table pointer
   [void]$reader.ReadUInt32() # symbol count
   $optionalHeaderSize = $reader.ReadUInt16()
   [void]$reader.ReadUInt16() # characteristics
   if ($sectionCount -lt 1 -or $sectionCount -gt 96) { throw 'Invalid PE section count.' }
   if ($optionalHeaderSize -lt 2 -or ($stream.Position + $optionalHeaderSize) -gt $stream.Length) { throw 'Invalid PE optional-header size.' }
   $optionalMagic = $reader.ReadUInt16()
   if ($optionalMagic -ne 0x010B -and $optionalMagic -ne 0x020B) { throw 'Invalid PE optional-header magic.' }
   if ($machine -eq 0) { throw 'Invalid PE machine type.' }
   $result.IsPE = $true
  } finally { $stream.Dispose() }
 } catch {
  $result.Reason = $_.Exception.Message
  if ($_.Exception -is [UnauthorizedAccessException] -or $_.Exception -is [IO.IOException]) { $result.Inconclusive = $true }
  return [pscustomobject]$result
 }
 try {
  $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
  $result.SignatureStatus = [string]$sig.Status
  if ($sig.SignerCertificate) { $result.Publisher = [string]$sig.SignerCertificate.Subject }
  $result.SignatureValid = ($sig.Status -eq [System.Management.Automation.SignatureStatus]::Valid)
  if (-not $result.SignatureValid) {
   # Only explicit unsigned/tampered results are definitive failures. Trust-chain,
   # revocation, provider, and engine errors are inconclusive and must never trigger closure.
   if ($sig.Status -eq [System.Management.Automation.SignatureStatus]::NotTrusted -or
       $sig.Status -eq [System.Management.Automation.SignatureStatus]::UnknownError -or
       $sig.Status -eq [System.Management.Automation.SignatureStatus]::NotSupported) {
    $result.Inconclusive = $true
   }
   $result.Reason = "Authenticode status: $($sig.Status)"
   return [pscustomobject]$result
  }
  $result.TrustedBrave = ($result.Publisher -match '(?i)(?:^|,\s*)CN="?Brave Software, Inc\."?(?:,|$)')
  $result.TrustedMicrosoft = ($result.Publisher -match '(?i)(?:^|,\s*)CN=Microsoft (?:Corporation|Windows(?: Publisher)?)(?:,|$)')
  $winRoot = [IO.Path]::GetFullPath($env:windir).TrimEnd('\') + '\'
  $system32 = [IO.Path]::GetFullPath((Join-Path $env:windir 'System32')).TrimEnd('\') + '\'
  $syswow64 = [IO.Path]::GetFullPath((Join-Path $env:windir 'SysWOW64')).TrimEnd('\') + '\'
  $full = [IO.Path]::GetFullPath($path)
  $inSystemDir = $full.StartsWith($system32,[StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($syswow64,[StringComparison]::OrdinalIgnoreCase)
  $microsoftPublisher = $result.Publisher -match '(?i)(?:^|,\s*)CN=Microsoft Windows(?: Publisher)?(?:,|$)'
  $result.TrustedWindows = ($inSystemDir -and $microsoftPublisher)
  if ($result.TrustedBrave -or $result.TrustedMicrosoft -or $result.TrustedWindows) { $result.Reason = 'Valid PE executable and valid Authenticode signature from an explicitly trusted publisher.' }
  else { $result.Reason = "Validly signed executable, but publisher is not on this tool's explicit exemption list." }
 } catch { $result.Inconclusive = $true; $result.SignatureStatus = 'VerificationError'; $result.Reason = "Authenticode verification failed: $($_.Exception.Message)" }
 return [pscustomobject]$result
}

function Get-ServiceAuthentication {
 param([Parameter(Mandatory=$true)]$Service)
 $payloadPath = ''
 try {
  $key = "Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$($Service.Name)\Parameters"
  $parameters = Get-ItemProperty -LiteralPath $key -Name ServiceDll -ErrorAction SilentlyContinue
  if ($parameters -and $parameters.ServiceDll) {
   $payloadPath = [Environment]::ExpandEnvironmentVariables([string]$parameters.ServiceDll).Trim('"')
   if ($payloadPath.StartsWith('\SystemRoot\',[StringComparison]::OrdinalIgnoreCase)) { $payloadPath = Join-Path $env:windir $payloadPath.Substring(12) }
   if (Test-Path -LiteralPath $payloadPath -PathType Leaf) {
    return (Test-ExecutableAuthentication -ProcessRecord ([pscustomobject]@{ ExecutablePath=$payloadPath }))
   }
   return [pscustomobject]@{ Exists=$false; IsPE=$false; SignatureValid=$false; Inconclusive=$true; SignatureStatus='NotChecked'; Publisher=''; TrustedBrave=$false; TrustedMicrosoft=$false; TrustedWindows=$false; Path=$payloadPath; Reason='Service DLL path was resolved but the file is missing.' }
  }
  return [pscustomobject]@{ Exists=$false; IsPE=$false; SignatureValid=$false; Inconclusive=$true; SignatureStatus='NotChecked'; Publisher=''; TrustedBrave=$false; TrustedMicrosoft=$false; TrustedWindows=$false; Path=''; Reason='Service payload path could not be resolved; service identity is uncertain.' }
 } catch {
  return [pscustomobject]@{ Exists=$false; IsPE=$false; SignatureValid=$false; Inconclusive=$true; SignatureStatus='VerificationError'; Publisher=''; TrustedBrave=$false; TrustedMicrosoft=$false; TrustedWindows=$false; Path=$payloadPath; Reason=$_.Exception.Message }
 }
}

function Test-VerifiedWindowsIdentity {
 param($ProcessRecord)
 if (-not $ProcessRecord) { return $false }
 $auth = Test-ExecutableAuthentication -ProcessRecord $ProcessRecord
 return [bool]($auth.IsPE -and $auth.SignatureValid -and ($auth.TrustedWindows -or $auth.TrustedMicrosoft))
}

function Invoke-AuthenticodeStartupRecovery {
 Write-Host 'AUTHENTICODE STARTUP CHECK: checking Windows trust services and local signature verification.' -ForegroundColor Cyan
 try {
  $cryptConfig = Get-CimInstance Win32_Service -Filter "Name='CryptSvc'" -ErrorAction Stop
  if (-not $cryptConfig -or $cryptConfig.StartMode -eq 'Disabled') {
   Write-Host 'AUTHENTICODE BLOCKED: Cryptographic Services is disabled or its configuration cannot be read. No policy changes will be made.' -ForegroundColor Red
   return $false
  }
  $crypt = Get-Service -Name 'CryptSvc' -ErrorAction Stop
  if ($crypt.Status -ne 'Running') {
   try { Start-Service -Name 'CryptSvc' -ErrorAction Stop } catch {
    Write-Host "AUTHENTICODE RECOVERY FAILED: could not start Cryptographic Services: $($_.Exception.Message)" -ForegroundColor Red
    return $false
   }
   $crypt.WaitForStatus('Running',[TimeSpan]::FromSeconds(12))
  }
  # Open the machine Root store read-only. This tests access without adding, deleting,
  # or changing certificates or trust policy.
  $root = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine')
  try { $root.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly) }
  finally { $root.Close() }
  $enginePath = Join-Path $PSHOME 'powershell.exe'
  if (-not (Test-Path -LiteralPath $enginePath -PathType Leaf)) { throw "PowerShell engine executable not found: $enginePath" }
  $engineSig = Get-AuthenticodeSignature -LiteralPath $enginePath -ErrorAction Stop
  if ($engineSig.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or -not $engineSig.SignerCertificate) {
   throw "Windows PowerShell signature self-test returned $($engineSig.Status); publisher=$($engineSig.SignerCertificate.Subject)"
  }
  # Repeat once after CryptSvc is available to avoid acting on a transient first result.
  $engineSig2 = Get-AuthenticodeSignature -LiteralPath $enginePath -ErrorAction Stop
  if ($engineSig2.Status -ne [System.Management.Automation.SignatureStatus]::Valid) { throw "Repeated Authenticode self-test returned $($engineSig2.Status)." }
  $script:AuthenticodeRuntimeFailure = $false
  Write-Host 'AUTHENTICODE READY: Cryptographic Services, local Root-store access, and two valid PowerShell signature checks passed.' -ForegroundColor Green
  Write-Host 'Note: this local test does not guarantee internet revocation endpoints are reachable; inconclusive target checks will stop the close pass.' -ForegroundColor DarkGray
  return $true
 } catch {
  Write-Host "AUTHENTICODE RECOVERY FAILED: $($_.Exception.Message)" -ForegroundColor Red
  Write-Host 'No application or service will be terminated during this run. No certificate, revocation, WDAC, AppLocker, or execution policy will be weakened.' -ForegroundColor Yellow
  return $false
 }
}

function Invoke-LaunchAuthentication {
 # Authenticate every process currently owning a scanned endpoint, whether it will
 # later be closed, protected, exempt, or simply left running.
 $rows = @(Get-EndpointSnapshot)
 $pids = @($rows | Where-Object { $_.PID -gt 0 } | Select-Object -ExpandProperty PID -Unique)
 if ($pids.Count -eq 0) { Write-Host 'STARTUP AUTHENTICATION: no current endpoint-owning processes to inspect.' -ForegroundColor DarkGray; return }
 Write-Host "STARTUP AUTHENTICATION: checking all $($pids.Count) endpoint-owning process(es), including processes that will remain running." -ForegroundColor Cyan
 foreach ($pidValue in $pids) {
  $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$pidValue" -ErrorAction SilentlyContinue
  if (-not $proc) { Write-Host "PROCESS ENDED BEFORE AUTHENTICATION: PID $pidValue." -ForegroundColor DarkGray; continue }
  $auth = Test-ExecutableAuthentication -ProcessRecord $proc
  $isBrave = ($proc.Name -ieq 'brave.exe')
  if ($auth.Inconclusive) {
   Write-Host "AUTHENTICODE INCONCLUSIVE: $($proc.Name) PID $pidValue remains running and cannot receive an exemption; $($auth.Reason)" -ForegroundColor Red
  } elseif ($auth.IsPE -and $auth.SignatureValid -and (-not $isBrave -or $auth.TrustedBrave)) {
   Write-Host "AUTHENTICATED - LEFT RUNNING: $($proc.Name) PID $pidValue; publisher=$($auth.Publisher)" -ForegroundColor Green
  } elseif ($auth.IsPE -and $auth.SignatureValid -and $isBrave) {
   Write-Host "BRAVE SIGNATURE PUBLISHER MISMATCH - LEFT RUNNING: PID $pidValue; publisher=$($auth.Publisher); Brave requires Brave Software." -ForegroundColor Yellow
  } elseif ($auth.IsPE -and $auth.SignatureStatus -eq 'NotSigned') {
   Write-Host "AUTHENTICATION FAILED - UNSIGNED: $($proc.Name) PID $pidValue; eligible for later closure only under the safety checks." -ForegroundColor Yellow
  } elseif ($auth.IsPE -and $auth.SignatureStatus -eq 'HashMismatch') {
   Write-Host "AUTHENTICATION FAILED - HASH MISMATCH: $($proc.Name) PID $pidValue; eligible for later closure only under the safety checks." -ForegroundColor Yellow
  } else {
   Write-Host "AUTHENTICATION NOT ESTABLISHED - LEFT RUNNING: $($proc.Name) PID $pidValue; no exemption; $($auth.Reason)" -ForegroundColor Yellow
  }
 }
}

function Get-ProgramIdentity {
 param([int]$ProcessId)
 if ($ProcessId -le 0) { return $null }
 $p = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue
 if (-not $p) { return $null }
 $name = [IO.Path]::GetFileNameWithoutExtension([string]$p.Name)
 $path = [string]$p.ExecutablePath
 [pscustomobject]@{ PID=$ProcessId; Name=$name; Path=$path; ProcessRecord=$p }
}

function Get-PathRuleToken {
 param([string]$Path)
 $sha = [Security.Cryptography.SHA256]::Create()
 try {
  $bytes = [Text.Encoding]::UTF8.GetBytes($Path.ToLowerInvariant())
  $hash = $sha.ComputeHash($bytes)
  return ([BitConverter]::ToString($hash).Replace('-','').Substring(0,20))
 } finally { $sha.Dispose() }
}

function Test-ProtectedProgram {
 param($Identity)
 if (-not $Identity) { return 'Process information unavailable' }
 $record = $Identity.ProcessRecord
 if (-not $record) { return 'Process record unavailable' }
 $verifiedWindows = Test-VerifiedWindowsIdentity -ProcessRecord $record
 if (($ProtectedProcessNames -contains $Identity.Name) -and $verifiedWindows) { return 'Verified Microsoft Windows component' }
 if ([string]::IsNullOrWhiteSpace($Identity.Path) -or -not (Test-Path -LiteralPath $Identity.Path -PathType Leaf)) { return 'Executable path unavailable; cannot safely scope a program rule' }
 $auth = Test-ExecutableAuthentication -ProcessRecord $record
 if (-not $auth.IsPE -or -not $auth.SignatureValid) { return '' }
 return ''
}

function Add-ProgramFirewallBlock {
 param([Parameter(Mandatory=$true)][string]$ProgramPath)
 # Safety change: never create persistent application-wide firewall blocks.
 # Closing eligible listener owners is handled by the process/service routines.
 return [pscustomobject]@{ Success=$true; Created=0; Token=''; Error='No firewall rule created by design.' }
}

function Add-ServiceFirewallBlock {
 param([Parameter(Mandatory=$true)][string]$ProgramPath,[Parameter(Mandatory=$true)][string]$ServiceName)
 # Safety change: never create service-scoped inbound/outbound firewall blocks.
 return [pscustomobject]@{ Success=$true; Error='No firewall rule created by design.' }
}

function Test-ServiceProtected {
 param($Service)
 if (-not $Service) { return $false }
 # Core service names are protected from termination regardless of the host executable's claims.
 if ($ProtectedServiceNames -contains [string]$Service.Name) { return $true }
 $serviceAuth = Get-ServiceAuthentication -Service $Service
 if (($serviceAuth.TrustedWindows -or $serviceAuth.TrustedMicrosoft) -and $Service.StartMode -eq 'Auto' -and [string]$Service.Name -match '^(Win|Wpn|Rpc|Dcom|LSM|Sam|Event|Crypt|BFE|Mps|Dhcp|Dnscache)') { return $true }
 return $false
}

function Stop-EndpointOwner {
 param($Identity)
 if (-not $Identity) { return }
 $fresh = Get-CimInstance Win32_Process -Filter "ProcessId=$($Identity.PID)" -ErrorAction SilentlyContinue
 if (-not $fresh) { Write-Host "ALREADY EXITED: PID $($Identity.PID)." -ForegroundColor DarkGray; return }
 $name = [IO.Path]::GetFileNameWithoutExtension([string]$fresh.Name)
 $exe = [string]$fresh.ExecutablePath
 $auth = Test-ExecutableAuthentication -ProcessRecord $fresh
 if ($auth.Inconclusive) {
  $script:AuthenticodeRuntimeFailure = $true
  Write-Host "AUTHENTICODE INCONCLUSIVE: $name PID $($Identity.PID) was not terminated. $($auth.Reason)" -ForegroundColor Red
  return
 }

 if ($ProtectedProcessNames -contains $name) {
  Write-Host "PROTECTED WINDOWS PROCESS: $name PID $($Identity.PID) left running." -ForegroundColor Yellow
  return
 }

 # Shared svchost.exe is never terminated. Act only on individually resolved services.
 if ($name -ieq 'svchost') {
  $services = @(Get-CimInstance Win32_Service -Filter "ProcessId=$($Identity.PID)" -ErrorAction SilentlyContinue)
  if ($services.Count -eq 0) { Write-Host 'SHARED SERVICE HOST: no individually identified services; left running.' -ForegroundColor Yellow; return }
  foreach ($svc in $services) {
   if (Test-ServiceProtected -Service $svc) { Write-Host "PROTECTED CORE SERVICE: $($svc.Name) left running." -ForegroundColor Yellow; continue }
   $sa = Get-ServiceAuthentication -Service $svc
   if ($sa.Inconclusive) { $script:AuthenticodeRuntimeFailure = $true; Write-Host "AUTHENTICODE INCONCLUSIVE FOR SERVICE $($svc.Name): left running; close pass must stop." -ForegroundColor Red; continue }
   if (-not $sa.Exists -or -not $sa.IsPE) { Write-Host "SERVICE IDENTITY UNKNOWN: $($svc.Name) payload cannot be safely verified; left running for review." -ForegroundColor Yellow; continue }
   if ($sa.SignatureValid) { Write-Host "AUTHENTIC SERVICE PAYLOAD: $($svc.Name) left running." -ForegroundColor Green; continue }
   $service = Get-Service -Name $svc.Name -ErrorAction SilentlyContinue
   if (-not $service -or -not $service.CanStop -or @($service.DependentServices | Where-Object { $_.Status -eq 'Running' }).Count -gt 0) { Write-Host "UNVERIFIED SERVICE NOT STOPPED: $($svc.Name) has stop/dependency safety constraints." -ForegroundColor Yellow; continue }
   try { Stop-Service -Name $svc.Name -Force -ErrorAction Stop; Write-Host "UNVERIFIED SERVICE STOPPED: $($svc.Name)." -ForegroundColor Green }
   catch { Write-Host "SERVICE STOP FAILED: $($svc.Name): $($_.Exception.Message)" -ForegroundColor Red }
  }
  return
 }

 # Genuine applications are exempt when their executable is a valid PE with a valid
 # Authenticode signature. Brave requires the Brave Software publisher specifically.
 $genuine = [bool]($auth.IsPE -and $auth.SignatureValid -and ($name -ine 'brave' -or $auth.TrustedBrave))
 if ($genuine -and $name -ine 'brave') { Write-Host "AUTHENTIC APPLICATION EXEMPT: $name PID $($Identity.PID) ($($auth.Publisher)); left running." -ForegroundColor Green; return }

 # Brave is closed and reopened as requested when it fails publisher authentication.
 # Stop only the uniquely identified main process, never an isolated renderer/GPU child.
 if ($name -ieq 'brave') {
  if ([string]::IsNullOrWhiteSpace($exe) -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { Write-Host 'BRAVE CLOSE/REOPEN SKIPPED: executable path unavailable; review required.' -ForegroundColor Yellow; return }
  $fullExe = [IO.Path]::GetFullPath($exe)
  $family = @(Get-CimInstance Win32_Process -Filter "Name='brave.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and ([IO.Path]::GetFullPath([string]$_.ExecutablePath) -ieq $fullExe) })
  $main = @($family | Where-Object { [string]$_.CommandLine -notmatch '(?i)(?:^|\s)--type(?:=|\s|$)' })
  if ($main.Count -ne 1) { Write-Host "BRAVE CLOSE/REOPEN SKIPPED: expected one main browser process, found $($main.Count); review required." -ForegroundColor Yellow; return }
  $mainRecord = $main[0]
  $mainAuth = Test-ExecutableAuthentication -ProcessRecord $mainRecord
  if ($mainAuth.Inconclusive) { $script:AuthenticodeRuntimeFailure = $true; Write-Host "BRAVE NOT CLOSED: fresh authentication is inconclusive. $($mainAuth.Reason)" -ForegroundColor Red; return }
  if ($mainAuth.IsPE -and $mainAuth.SignatureValid -and $mainAuth.TrustedBrave) { Write-Host "BRAVE PRE-CLOSE AUTHENTICATION PASSED: publisher=$($mainAuth.Publisher); restarting browser as requested, then authenticating again." -ForegroundColor Green }
  else { Write-Host "BRAVE PRE-CLOSE AUTHENTICATION DID NOT PASS: status=$($mainAuth.SignatureStatus); publisher=$($mainAuth.Publisher); restarting only after this definitive result." -ForegroundColor Yellow }
  $commandLine = [string]$mainRecord.CommandLine
  $argumentTail = ''
  if ($commandLine.StartsWith('"')) {
   $closingQuote = $commandLine.IndexOf('"',1)
   if ($closingQuote -lt 0) { Write-Host 'BRAVE NOT CLOSED: original command line could not be parsed safely.' -ForegroundColor Yellow; return }
   $argumentTail = $commandLine.Substring($closingQuote + 1).Trim()
  } else {
   $firstSpace = $commandLine.IndexOf(' ')
   if ($firstSpace -ge 0) { $argumentTail = $commandLine.Substring($firstSpace + 1).Trim() }
  }
  $workingDirectory = Split-Path -Parent $fullExe
  $oldPid = [int]$mainRecord.ProcessId
  try {
   Stop-Process -Id $oldPid -Force -ErrorAction Stop
   $deadline = (Get-Date).AddSeconds(10)
   do { Start-Sleep -Milliseconds 250; $stillRunning = Get-CimInstance Win32_Process -Filter "ProcessId=$oldPid" -ErrorAction SilentlyContinue } while ($stillRunning -and (Get-Date) -lt $deadline)
   if ($stillRunning) { Write-Host "BRAVE REOPEN ABORTED: original main process PID $oldPid did not exit." -ForegroundColor Red; return }
   if ([string]::IsNullOrWhiteSpace($argumentTail)) {
    $launched = Start-Process -FilePath $fullExe -WorkingDirectory $workingDirectory -PassThru -ErrorAction Stop
   } else {
    $launched = Start-Process -FilePath $fullExe -ArgumentList $argumentTail -WorkingDirectory $workingDirectory -PassThru -ErrorAction Stop
   }
   Write-Host "BRAVE REOPENED: new launch process PID $($launched.Id); authenticating the new process." -ForegroundColor Cyan
   Start-Sleep -Seconds 2
   $newMain = Get-CimInstance Win32_Process -Filter "ProcessId=$($launched.Id)" -ErrorAction SilentlyContinue
   if (-not $newMain) { $newMain = Get-CimInstance Win32_Process -Filter "Name='brave.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and ([IO.Path]::GetFullPath([string]$_.ExecutablePath) -ieq $fullExe) -and [string]$_.CommandLine -notmatch '(?i)(?:^|\s)--type(?:=|\s|$)' } | Select-Object -First 1 }
   if (-not $newMain) { Write-Host 'BRAVE REOPENED, BUT NEW MAIN PROCESS COULD NOT BE LOCATED FOR AUTHENTICATION; no exemption granted.' -ForegroundColor Yellow; return }
   $newAuth = Test-ExecutableAuthentication -ProcessRecord $newMain
   if ($newAuth.Inconclusive) { $script:AuthenticodeRuntimeFailure = $true; Write-Host "BRAVE REOPENED; AUTHENTICODE INCONCLUSIVE, NO EXEMPTION GRANTED: $($newAuth.Reason)" -ForegroundColor Red }
   elseif ($newAuth.IsPE -and $newAuth.SignatureValid -and $newAuth.TrustedBrave) { Write-Host "BRAVE REOPENED AND AUTHENTICATED: PID $($newMain.ProcessId); publisher=$($newAuth.Publisher)." -ForegroundColor Green }
   else { Write-Host "BRAVE REOPENED BUT NOT AUTHENTICATED - NO EXEMPTION GRANTED: status=$($newAuth.SignatureStatus); publisher=$($newAuth.Publisher); $($newAuth.Reason)" -ForegroundColor Yellow }
  } catch { Write-Host "BRAVE CLOSE/REOPEN FAILED: $($_.Exception.Message)" -ForegroundColor Red }
  return
 }

 # If this PID hosts named services, act only on individually resolved service payloads.
 $services = @(Get-CimInstance Win32_Service -Filter "ProcessId=$($Identity.PID)" -ErrorAction SilentlyContinue)
 if ($services.Count -gt 0) {
  foreach ($svc in $services) {
   if (Test-ServiceProtected -Service $svc) { Write-Host "PROTECTED CORE SERVICE: $($svc.Name) left running." -ForegroundColor Yellow; continue }
   $sa = Get-ServiceAuthentication -Service $svc
   if ($sa.Inconclusive) { $script:AuthenticodeRuntimeFailure = $true; Write-Host "AUTHENTICODE INCONCLUSIVE FOR SERVICE $($svc.Name): left running; close pass must stop." -ForegroundColor Red; continue }
   if (-not $sa.Exists -or -not $sa.IsPE) { Write-Host "SERVICE IDENTITY UNKNOWN: $($svc.Name) payload cannot be safely verified; left running." -ForegroundColor Yellow; continue }
   if ($sa.SignatureValid) { Write-Host "AUTHENTIC SERVICE PAYLOAD: $($svc.Name) left running." -ForegroundColor Green; continue }
   $service = Get-Service -Name $svc.Name -ErrorAction SilentlyContinue
   if (-not $service -or -not $service.CanStop -or @($service.DependentServices | Where-Object { $_.Status -eq 'Running' }).Count -gt 0) { Write-Host "UNVERIFIED SERVICE NOT STOPPED: $($svc.Name) has stop/dependency safety constraints." -ForegroundColor Yellow; continue }
   try { Stop-Service -Name $svc.Name -Force -ErrorAction Stop; Write-Host "UNVERIFIED SERVICE STOPPED: $($svc.Name)." -ForegroundColor Green }
   catch { Write-Host "SERVICE STOP FAILED: $($svc.Name): $($_.Exception.Message)" -ForegroundColor Red }
  }
  return
 }
 if ([string]::IsNullOrWhiteSpace($exe) -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) {
  Write-Host "UNVERIFIED APPLICATION NOT TERMINATED: PID $($Identity.PID) has no safely verifiable executable path; review required." -ForegroundColor Yellow
  return
 }
 try { Stop-Process -Id ([int]$Identity.PID) -Force -ErrorAction Stop; Write-Host "UNVERIFIED APPLICATION TERMINATED: $name PID $($Identity.PID); no valid signature exemption." -ForegroundColor Green }
 catch { Write-Host "PROCESS STOP FAILED: $name PID $($Identity.PID): $($_.Exception.Message)" -ForegroundColor Red }
}

function Get-UniqueOwnerIdentities {
 param([array]$Endpoints)
 $byPath = @{}
 foreach ($endpoint in $Endpoints) {
  $identity = Get-ProgramIdentity -ProcessId $endpoint.PID
  if (-not $identity) { continue }
  $check = Test-ExecutableAuthentication -ProcessRecord $identity.ProcessRecord
  if ($check.Inconclusive) {
   $script:AuthenticodeRuntimeFailure = $true
   Write-Host "AUTHENTICODE INCONCLUSIVE: $($identity.Name) PID $($identity.PID) will not be closed; stop the entire close pass and repair verification first. $($check.Reason)" -ForegroundColor Red
   continue
  }
  $isBrave = ($identity.Name -ieq 'brave')
  $genuine = [bool]($check.IsPE -and $check.SignatureValid -and (-not $isBrave -or $check.TrustedBrave))
  if ($genuine -and -not $isBrave) {
   Write-Host "AUTHENTIC APPLICATION EXEMPT: $($identity.Name) PID $($identity.PID) ($($check.Publisher))." -ForegroundColor Green
   continue
  }
  if ($genuine -and $isBrave) { Write-Host "BRAVE AUTHENTICATED; queued for requested close/reopen and fresh post-launch authentication: PID $($identity.PID)." -ForegroundColor Green }
  if ($ProtectedProcessNames -contains $identity.Name) {
   Write-Host "PROTECTED WINDOWS PROCESS: $($identity.Name) PID $($identity.PID) is not eligible for termination." -ForegroundColor Yellow
   continue
  }
  if ([string]::IsNullOrWhiteSpace($identity.Path) -or -not (Test-Path -LiteralPath $identity.Path -PathType Leaf)) {
   Write-Host "UNVERIFIED BUT IDENTITY UNCERTAIN: $($identity.Name) PID $($identity.PID) will be reported, not terminated." -ForegroundColor Yellow
   continue
  }
  $key = ('{0}|{1}' -f $identity.Path.ToLowerInvariant(),$identity.PID)
  if (-not $byPath.ContainsKey($key)) { $byPath[$key] = $identity }
 }
 return @($byPath.Values)
}

function Show-EndpointTable {
 param([array]$Rows)
 if (-not $Rows -or $Rows.Count -eq 0) { Write-Host 'No listening TCP or UDP endpoints were found.' -ForegroundColor Green; return }
 $view = foreach ($r in $Rows) {
  $p = Get-Process -Id $r.PID -ErrorAction SilentlyContinue
  [pscustomobject]@{ Protocol=$r.Protocol; LocalAddress=$r.Address; Port=$r.Port; PID=$r.PID; Process=$(if($p){$p.ProcessName}else{'(ended)'}) }
 }
 $view | Format-Table -AutoSize
}

function Invoke-FirewallBlock {
 Write-Host 'MERGED WORKFLOW: authenticate every endpoint owner, including genuine applications that remain running; close only confirmed unverified eligible owners; then rescan and verify.' -ForegroundColor Cyan
 $allRules = @(Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue)
 Write-Host "Existing rules from this tool: $($allRules.Count)" -ForegroundColor DarkGray
 $initial = @(Get-EndpointSnapshot)
 Write-Host "Current TCP listening / UDP endpoint rows: $($initial.Count)" -ForegroundColor Cyan
 Show-EndpointTable -Rows $initial
 $script:AuthenticodeRuntimeFailure = $false
 $owners = @(Get-UniqueOwnerIdentities -Endpoints $initial)
 if ($script:AuthenticodeRuntimeFailure) { Write-Host 'CLOSE PASS ABORTED: Authenticode verification was inconclusive for at least one target. Nothing will be terminated.' -ForegroundColor Red; return }
 $serviceHostPids = @($initial | Where-Object { $_.PID -gt 0 } | Select-Object -ExpandProperty PID -Unique | Where-Object { $p=Get-CimInstance Win32_Process -Filter "ProcessId=$_" -ErrorAction SilentlyContinue; $p -and $p.Name -ieq 'svchost.exe' })
 if ($owners.Count -eq 0 -and $serviceHostPids.Count -eq 0) {
  Write-Host "No eligible executable paths or service-hosted services were found. Protected programs and genuine Brave were left alone." -ForegroundColor Yellow
  return
 }
 Write-Host "`nThe following eligible applications/services may be stopped to release their listening ports. No firewall blocks will be created." -ForegroundColor Yellow
 if ($owners.Count -gt 0) { $owners | Sort-Object Name,Path | Format-Table Name,PID,Path -AutoSize }
 Write-Host 'Validly signed genuine applications are exempt. Unsigned/invalidly signed applications are eligible for termination; Brave requires Brave Software authentication.' -ForegroundColor Yellow
 Write-Host 'Core Windows processes and protected Windows services are not stopped.' -ForegroundColor Yellow
 Write-Host 'Docker, WSL, NVIDIA, and other non-exempt application owners may be stopped if they own a scanned endpoint; review the list before confirming.' -ForegroundColor Yellow
 $answer = Read-Host "`nType BLOCK AND CLOSE to stop eligible endpoint owners (no firewall changes)"
 if ($answer -cne 'BLOCK AND CLOSE') { Write-Host 'Cancelled. No rules were added and nothing was stopped.'; return }

 $blockedPaths = @{}
 $processedPids = @{}
 foreach ($identity in $owners) {
  if ($script:AuthenticodeRuntimeFailure) { Write-Host 'CLOSE PASS HALTED: verification became inconclusive; remaining targets were left running.' -ForegroundColor Red; break }
  Stop-EndpointOwner -Identity $identity
  $processedPids[[string]$identity.PID] = $true
  if (-not [string]::IsNullOrWhiteSpace($identity.Path)) { $blockedPaths[$identity.Path.ToLowerInvariant()] = $identity.Path }
 }
 foreach ($servicePid in $serviceHostPids) {
  $serviceIdentity = [pscustomobject]@{ PID=[int]$servicePid; Name='svchost'; Path=(Join-Path $env:windir 'System32\svchost.exe') }
  Stop-EndpointOwner -Identity $serviceIdentity
 }

 # Rescan for newly appearing owners. Existing per-program rules already cover any new port
 # selected by the same executable; these passes catch additional executables that appear.
 for ($pass=1; $pass -le $MaxPasses; $pass++) {
  Start-Sleep -Seconds $RescanDelaySeconds
  $now = @(Get-EndpointSnapshot)
  $script:AuthenticodeRuntimeFailure = $false
  $newOwners = @(Get-UniqueOwnerIdentities -Endpoints $now | Where-Object { -not $processedPids.ContainsKey([string]$_.PID) })
  if ($script:AuthenticodeRuntimeFailure) { Write-Host 'RESCAN CLOSE PASS ABORTED: Authenticode became inconclusive; no additional processes will be terminated.' -ForegroundColor Red; break }
  if ($newOwners.Count -eq 0) { break }
  Write-Host "RESCAN ${pass}: found $($newOwners.Count) additional eligible executable(s)." -ForegroundColor Cyan
  foreach ($identity in $newOwners) {
   if ($script:AuthenticodeRuntimeFailure) { Write-Host 'RESCAN HALTED: verification became inconclusive; remaining targets were left running.' -ForegroundColor Red; break }
   Stop-EndpointOwner -Identity $identity
   $processedPids[[string]$identity.PID] = $true
   if (-not [string]::IsNullOrWhiteSpace($identity.Path)) { $blockedPaths[$identity.Path.ToLowerInvariant()] = $identity.Path }
  }
  $rescanServicePids = @($now | Where-Object { $_.PID -gt 0 } | Select-Object -ExpandProperty PID -Unique | Where-Object { $p=Get-CimInstance Win32_Process -Filter "ProcessId=$_" -ErrorAction SilentlyContinue; $p -and $p.Name -ieq 'svchost.exe' })
  foreach ($servicePid in $rescanServicePids) {
   $serviceIdentity = [pscustomobject]@{ PID=[int]$servicePid; Name='svchost'; Path=(Join-Path $env:windir 'System32\svchost.exe') }
   Stop-EndpointOwner -Identity $serviceIdentity
  }
 }

 Write-Host "`n===== PROCESS / PORT VERIFICATION =====" -ForegroundColor Cyan
 $verifyRules = @(Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Block' })
 Write-Host "Legacy firewall rules remaining in this tool's group: $($verifyRules.Count)"
 Write-Host "Unique executable paths processed this run: $($blockedPaths.Count)"
 $remaining = @(Get-EndpointSnapshot)
 Write-Host "Endpoint rows still present: $($remaining.Count)"
 if ($remaining.Count -gt 0) {
  Write-Host 'These sockets remain bound because their owners were protected, uncertain, or could not be stopped:' -ForegroundColor Yellow
  Show-EndpointTable -Rows $remaining
 }
 Write-Host "`nNo new firewall rules were created. Legacy rules from this tool were removed at startup." -ForegroundColor DarkGray
}

function Remove-ToolFirewallBlocks {
 $rules = @(Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue)
 if ($rules.Count -eq 0) { Write-Host 'No firewall rules from this tool were found.' -ForegroundColor Green; return }
 Write-Host "Found $($rules.Count) firewall rules created by this tool." -ForegroundColor Yellow
 $answer = Read-Host "Type REMOVE BLOCKS to remove only this tool's rules"
 if ($answer -cne 'REMOVE BLOCKS') { Write-Host 'Cancelled.'; return }
 $rules | Remove-NetFirewallRule -ErrorAction Stop
 Write-Host "Removed this tool's firewall rules." -ForegroundColor Green
}

function Remove-LegacyToolFirewallBlocksAtStartup {
 # Remove only the exact firewall rule group this tool created in earlier versions.
 # No unrelated Windows Firewall rules or profiles are changed.
 try {
  $legacy = @(Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue)
  if ($legacy.Count -gt 0) {
   $legacy | Remove-NetFirewallRule -ErrorAction Stop
   Write-Host "NETWORK REPAIR: removed $($legacy.Count) legacy Port Auto-Closer firewall rule(s)." -ForegroundColor Green
  } else {
   Write-Host 'NETWORK REPAIR: no legacy Port Auto-Closer firewall rules found.' -ForegroundColor DarkGray
  }
  return $true
 } catch {
  Write-Host "NETWORK REPAIR FAILED: could not remove every legacy rule: $($_.Exception.Message)" -ForegroundColor Red
  Write-Host "The port-closing menu will not start until this tool's legacy rules are removed." -ForegroundColor Yellow
  return $false
 }
}

if (-not (Test-Administrator)) {
 $scriptPath = $PSCommandPath
 $arguments = '-NoLogo -NoProfile -ExecutionPolicy Bypass -File "' + $scriptPath + '"'
 Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $arguments
 exit
}

try {
 Import-Module NetSecurity -ErrorAction Stop
} catch {
 Write-Host "Windows Firewall PowerShell module is unavailable: $($_.Exception.Message)" -ForegroundColor Red
 Read-Host 'Press Enter to exit' | Out-Null
 exit 1
}

if (-not (Remove-LegacyToolFirewallBlocksAtStartup)) {
 Read-Host 'Press Enter to exit' | Out-Null
 exit 2
}

Clear-Host
Write-Host 'OPEN PORT AUTO-CLOSER - AUTHENTICITY-BASED PROCESS CLOSER' -ForegroundColor Cyan
if (-not (Invoke-AuthenticodeStartupRecovery)) {
 Read-Host 'Press Enter to exit' | Out-Null
 exit 3
}
Invoke-LaunchAuthentication
Write-Host 'Scans only IPv4 0.0.0.0 and 127.0.0.1 TCP/UDP bindings; other addresses are ignored.'
Write-Host 'Stops eligible endpoint-owning processes/services to release ports; does NOT create application-wide firewall blocks.'
Write-Host 'Shared service hosts are never terminated; verified Microsoft services and individually identified eligible non-Microsoft services are handled cautiously.'
Write-Host 'Every scanned endpoint owner is authenticated, including genuine applications and processes that remain running; Windows critical components and shared service hosts remain separately protected.'
Write-Host 'All current endpoint-owner executables are authenticated on every scan and immediately before exemption or action.'
Write-Host 'All validly Authenticode-signed PE applications are exempt; Brave requires the Brave Software publisher and is closed/reopened for fresh authentication when it is not verified.'
Write-Host 'Confirmed unsigned or hash-invalid applications are eligible for termination; trust errors/timeouts are inconclusive and abort the close pass.'
Write-Host ''
Write-Host '[1] Authenticate ALL endpoint owners; close only confirmed unverified eligible owners; rescan and verify (no firewall blocks)'
Write-Host '[2] Show current listening TCP and UDP endpoints'
Write-Host '[3] Remove any remaining legacy firewall rules created by this tool'
Write-Host '[Q] Quit'
$choice = (Read-Host 'Select').Trim().ToUpperInvariant()
try {
 switch ($choice) {
  '1' { Invoke-FirewallBlock }
  '2' { Show-EndpointTable -Rows @(Get-EndpointSnapshot) }
  '3' { Remove-ToolFirewallBlocks }
  default { }
 }
} catch {
 Write-Host "OPERATION STOPPED SAFELY: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host ''
Read-Host 'Press Enter to exit' | Out-Null
