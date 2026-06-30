# ZTL Complete Removal Script for Windows
# Run as Administrator: powershell -ExecutionPolicy Bypass -File remove_ztl.ps1

$ErrorActionPreference = "Continue"

Write-Host "===========================================" -ForegroundColor Cyan
Write-Host "  ZTL Complete Removal Script (Windows)   " -ForegroundColor Cyan
Write-Host "===========================================" -ForegroundColor Cyan
Write-Host ""

# Check if running as administrator
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host "[!] WARNING: Not running as Administrator. Some operations may fail." -ForegroundColor Yellow
    Write-Host "    Run: powershell -ExecutionPolicy Bypass -File remove_ztl.ps1" -ForegroundColor Yellow
    Write-Host ""
}

# Possible names used by ZTL persistence
$Names = @(
    "ztl", "ZTL", "updater", "Updater",
    "MicrosoftEdgeUpdate", "OneDriveStandaloneUpdater", 
    "WindowsDefenderScheduler", "SystemTelemetryClient",
    "EdgeWebView2Runtime", "OfficeClickToRun",
    "GoogleUpdateTaskMachine", "WindowsUpdateAssistant",
    "MicrosoftUpdateService", "SystemMaintenanceTool",
    "BackgroundTasksManager", "NetworkConfigurationHelper",
    "WindowsUpdateService", "SystemMaintenanceService",
    "SecurityUpdateService", "TelemetryService", "DiagnosticsService"
)

# ============= STEP 1: Kill Processes =============
Write-Host "[1/8] Killing ZTL processes..." -ForegroundColor Yellow
foreach ($name in $Names) {
    Get-Process -Name $name -ErrorAction SilentlyContinue | ForEach-Object {
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
        Write-Host "  - Killed: $($_.Name) (PID: $($_.Id))" -ForegroundColor Green
    }
}
# Also kill by path pattern
Get-Process | Where-Object { $_.Path -like "*ztl*" -or $_.Path -like "*updater*" } | ForEach-Object {
    Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    Write-Host "  - Killed by path: $($_.Path)" -ForegroundColor Green
}
Write-Host "  [OK] Processes terminated" -ForegroundColor Green
Write-Host ""

# ============= STEP 2: Registry Run (HKCU) =============
Write-Host "[2/8] Removing Registry Run entries (HKCU)..." -ForegroundColor Yellow
$regPath = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
foreach ($name in $Names) {
    try {
        if (Get-ItemProperty -Path $regPath -Name $name -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -Path $regPath -Name $name -Force -ErrorAction SilentlyContinue
            Write-Host "  - Removed: $name" -ForegroundColor Green
        }
    } catch {}
}
Write-Host "  [OK] HKCU Run cleaned" -ForegroundColor Green
Write-Host ""

# ============= STEP 3: Registry Run (HKLM) =============
if ($isAdmin) {
    Write-Host "[3/8] Removing Registry Run entries (HKLM)..." -ForegroundColor Yellow
    $regPathLM = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    foreach ($name in $Names) {
        try {
            if (Get-ItemProperty -Path $regPathLM -Name $name -ErrorAction SilentlyContinue) {
                Remove-ItemProperty -Path $regPathLM -Name $name -Force -ErrorAction SilentlyContinue
                Write-Host "  - Removed: $name" -ForegroundColor Green
            }
        } catch {}
    }
    Write-Host "  [OK] HKLM Run cleaned" -ForegroundColor Green
} else {
    Write-Host "[3/8] Skipping HKLM (requires Admin)..." -ForegroundColor DarkGray
}
Write-Host ""

# ============= STEP 4: Startup Folder =============
Write-Host "[4/8] Removing Startup folder shortcuts..." -ForegroundColor Yellow
$startupFolder = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
foreach ($name in $Names) {
    $lnkPath = Join-Path $startupFolder "$name.lnk"
    if (Test-Path $lnkPath) {
        Remove-Item -Path $lnkPath -Force -ErrorAction SilentlyContinue
        Write-Host "  - Removed: $name.lnk" -ForegroundColor Green
    }
}
# Remove any .exe in startup
Get-ChildItem $startupFolder -Filter "*.exe" -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-Item -Path $_.FullName -Force -ErrorAction SilentlyContinue
    Write-Host "  - Removed exe: $($_.Name)" -ForegroundColor Green
}
Write-Host "  [OK] Startup folder cleaned" -ForegroundColor Green
Write-Host ""

# ============= STEP 5: Scheduled Tasks =============
if ($isAdmin) {
    Write-Host "[5/8] Removing Scheduled Tasks..." -ForegroundColor Yellow
    foreach ($name in $Names) {
        try {
            $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            if ($task) {
                Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
                Write-Host "  - Removed task: $name" -ForegroundColor Green
            }
        } catch {}
    }
    # Also search for tasks with ztl in path
    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { 
        $_.Actions.Execute -like "*ztl*" -or $_.Actions.Execute -like "*updater*" 
    } | ForEach-Object {
        Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "  - Removed task (by path): $($_.TaskName)" -ForegroundColor Green
    }
    Write-Host "  [OK] Scheduled tasks cleaned" -ForegroundColor Green
} else {
    Write-Host "[5/8] Skipping Scheduled Tasks (requires Admin)..." -ForegroundColor DarkGray
}
Write-Host ""

# ============= STEP 6: Windows Services =============
if ($isAdmin) {
    Write-Host "[6/8] Removing Windows Services..." -ForegroundColor Yellow
    foreach ($name in $Names) {
        try {
            $service = Get-Service -Name $name -ErrorAction SilentlyContinue
            if ($service) {
                Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
                & sc.exe delete $name 2>$null
                Write-Host "  - Removed service: $name" -ForegroundColor Green
            }
        } catch {}
    }
    Write-Host "  [OK] Services cleaned" -ForegroundColor Green
} else {
    Write-Host "[6/8] Skipping Services (requires Admin)..." -ForegroundColor DarkGray
}
Write-Host ""

# ============= STEP 7: Hidden Executables =============
Write-Host "[7/8] Removing hidden executables..." -ForegroundColor Yellow
$locations = @(
    "$env:LOCALAPPDATA\Microsoft\Windows\Update",
    "$env:LOCALAPPDATA\Microsoft\Edge\Application",
    "$env:LOCALAPPDATA\Microsoft\OneDrive\Update",
    "$env:APPDATA\Microsoft\Windows\Update",
    "$env:TEMP",
    "$env:LOCALAPPDATA\Temp",
    "$env:USERPROFILE",
    "$env:APPDATA",
    "$env:LOCALAPPDATA",
    "C:\Windows\Temp"
)

foreach ($location in $locations) {
    if (Test-Path $location) {
        # Remove by name
        foreach ($name in $Names) {
            $exePath = Join-Path $location "$name.exe"
            if (Test-Path $exePath) {
                Remove-Item -Path $exePath -Force -ErrorAction SilentlyContinue
                Write-Host "  - Removed: $exePath" -ForegroundColor Green
            }
        }
        # Find any ztl-related files
        Get-ChildItem $location -Filter "*ztl*" -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item -Path $_.FullName -Force -Recurse -ErrorAction SilentlyContinue
            Write-Host "  - Removed: $($_.FullName)" -ForegroundColor Green
        }
    }
}
Write-Host "  [OK] Hidden executables cleaned" -ForegroundColor Green
Write-Host ""

# ============= STEP 8: Config Directories =============
Write-Host "[8/8] Removing config directories..." -ForegroundColor Yellow
$configPaths = @(
    "$env:APPDATA\ztl",
    "$env:LOCALAPPDATA\ztl",
    "$env:APPDATA\ZTL",
    "$env:LOCALAPPDATA\ZTL",
    "$env:APPDATA\updater",
    "$env:LOCALAPPDATA\updater"
)

foreach ($path in $configPaths) {
    if (Test-Path $path) {
        Remove-Item -Path $path -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  - Removed: $path" -ForegroundColor Green
    }
}

# Also check for config in standard locations
foreach ($name in $Names) {
    $configPath = Join-Path $env:APPDATA $name
    if (Test-Path $configPath) {
        Remove-Item -Path $configPath -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  - Removed: $configPath" -ForegroundColor Green
    }
    $configPathLocal = Join-Path $env:LOCALAPPDATA $name
    if (Test-Path $configPathLocal) {
        Remove-Item -Path $configPathLocal -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  - Removed: $configPathLocal" -ForegroundColor Green
    }
}
Write-Host "  [OK] Config directories cleaned" -ForegroundColor Green
Write-Host ""

# ============= FINAL REPORT =============
Write-Host "===========================================" -ForegroundColor Cyan
Write-Host "  ZTL Removal Complete!" -ForegroundColor Green
Write-Host "===========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "ZTL has been removed from this system." -ForegroundColor White
Write-Host "Recommended: Restart your computer." -ForegroundColor Yellow
Write-Host ""

# Offer to restart
$restart = Read-Host "Restart now? (y/N)"
if ($restart -eq "y" -or $restart -eq "Y") {
    Write-Host "Restarting in 5 seconds..." -ForegroundColor Yellow
    Start-Sleep -Seconds 5
    Restart-Computer -Force
}
