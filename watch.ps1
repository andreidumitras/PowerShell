<#
  Watch-ServiceTestExecuter.ps1
  Logs process starts/stops for ServiceTestExecuter.exe with:
  Timestamp, Event, ProcessName, PID, Status, Elevated, UserName, CommandLine
#>

param(
  [string]$ProcessName = 'ServiceTestExecuter.exe',
  [string]$LogPath = 'C:\Temp\ServiceTestExecuter_events.csv'
)

# Ensure log directory exists and write CSV header if new
$logDir = Split-Path -Path $LogPath -Parent
if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir | Out-Null }
if (-not (Test-Path $LogPath)) {
  'Timestamp,Event,ProcessName,PID,Status,Elevated,UserName,CommandLine' | Out-File -FilePath $LogPath -Encoding UTF8
}

# --- Native P/Invoke to query TOKEN_ELEVATION for a given PID ---
Add-Type -Namespace TokUtil -Name Native -MemberDefinition @"
using System;
using System.Runtime.InteropServices;
using System.ComponentModel;
using Microsoft.Win32.SafeHandles;

public static class Native
{
    public const int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const int PROCESS_QUERY_INFORMATION = 0x0400;
    public const uint TOKEN_QUERY = 0x0008;
    public enum TOKEN_INFORMATION_CLASS { TokenUser = 1, TokenElevation = 20 }
    [StructLayout(LayoutKind.Sequential)]
    public struct TOKEN_ELEVATION { public int TokenIsElevated; }

    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr OpenProcess(int access, bool inherit, int pid);

    [DllImport("advapi32.dll", SetLastError=true)]
    public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError=true)]
    public static extern bool GetTokenInformation(IntPtr TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass, 
        IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);

    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr hObject);

    public static bool IsProcessElevated(int pid)
    {
        IntPtr hProc = IntPtr.Zero;
        IntPtr hTok  = IntPtr.Zero;
        try
        {
            hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_QUERY_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) return false;

            if (!OpenProcessToken(hProc, TOKEN_QUERY, out hTok)) return false;

            int sz = Marshal.SizeOf(typeof(TOKEN_ELEVATION));
            IntPtr buf = Marshal.AllocHGlobal(sz);
            try
            {
                int ret;
                if (!GetTokenInformation(hTok, TOKEN_INFORMATION_CLASS.TokenElevation, buf, sz, out ret)) return false;
                TOKEN_ELEVATION te = (TOKEN_ELEVATION)Marshal.PtrToStructure(buf, typeof(TOKEN_ELEVATION));
                return te.TokenIsElevated != 0;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        finally
        {
            if (hTok  != IntPtr.Zero) CloseHandle(hTok);
            if (hProc != IntPtr.Zero) CloseHandle(hProc);
        }
    }
}
"@

function Get-ProcOwnerAndCmdLine {
  param([int]$Pid)
  # Pull CommandLine and (via CIM method) Owner
  try {
    $p = Get-CimInstance Win32_Process -Filter "ProcessId=$Pid" -ErrorAction Stop
    # GetOwner() returns Domain/User separately
    $owner = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction SilentlyContinue
    $user = if ($owner.ReturnValue -eq 0) { "{0}\{1}" -f $owner.Domain, $owner.User } else { "" }
    [pscustomobject]@{
      CommandLine = $p.CommandLine
      UserName    = $user
    }
  } catch {
    [pscustomobject]@{ CommandLine = ""; UserName = "" }
  }
}

# Helpers to write a CSV line safely
function Write-Log {
  param([string]$Event,[string]$ProcName,[int]$Pid,[string]$Status,[bool]$Elevated,[string]$User,[string]$Cmd)
  $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff')
  # Simple CSV escaping for quotes
  $esc = { param($s) if ($null -eq $s) { "" } else { '"{0}"' -f ($s -replace '"','""') } }
  $line = '{0},{1},{2},{3},{4},{5},{6},{7}' -f `
    $ts, ($esc.Invoke($Event)), ($esc.Invoke($ProcName)), $Pid, `
    ($esc.Invoke($Status)), $Elevated, ($esc.Invoke($User)), ($esc.Invoke($Cmd))
  Add-Content -Path $LogPath -Value $line
}

# Register process START event
$startAction = {
  param($EventArgs, $ProcessName, $LogPath)
  # WMI event provides ProcessName & ProcessID
  $name = $EventArgs.NewEvent.ProcessName
  if ($name -ne $ProcessName) { return }
  $pid  = [int]$EventArgs.NewEvent.ProcessID

  # Enrich with Owner + CommandLine + Elevated
  $info = & Get-ProcOwnerAndCmdLine -Pid $pid
  $elev = [TokUtil.Native]::IsProcessElevated($pid)

  & Write-Log -Event 'Start' -ProcName $name -Pid $pid -Status 'Started' `
              -Elevated $elev -User $info.UserName -Cmd $info.CommandLine
}

# Register process STOP event
$stopAction = {
  param($EventArgs, $ProcessName, $LogPath)
  $name = $EventArgs.NewEvent.ProcessName
  if ($name -ne $ProcessName) { return }
  $pid  = [int]$EventArgs.NewEvent.ProcessID

  # Owner/CmdLine might already be gone; still try
  $info = & Get-ProcOwnerAndCmdLine -Pid $pid
  # Elevation no longer queryable reliably after exit; leave last known or false
  $elev = $false 

  & Write-Log -Event 'Stop' -ProcName $name -Pid $pid -Status 'Stopped' `
              -Elevated $elev -User $info.UserName -Cmd $info.CommandLine
}

# Create event subscriptions
$global:STX_StartSub = Register-WmiEvent -Class Win32_ProcessStartTrace -SourceIdentifier ProcStartTrace `
  -Action { param($Sender,$E) & $startAction $E $using:ProcessName $using:LogPath }

$global:STX_StopSub = Register-WmiEvent -Class Win32_ProcessStopTrace  -SourceIdentifier ProcStopTrace  `
  -Action { param($Sender,$E) & $stopAction  $E $using:ProcessName $using:LogPath }

Write-Host "Monitoring '$ProcessName' start/stop events. Logging to: $LogPath"
Write-Host "Press Ctrl+C to stop. Or run: Unregister-Event -SourceIdentifier ProcStartTrace/ProcStopTrace"

# Keep the session alive to process events
while ($true) { Start-Sleep -Seconds 1 }