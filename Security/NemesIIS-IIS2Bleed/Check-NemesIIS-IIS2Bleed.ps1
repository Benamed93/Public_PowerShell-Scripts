
# ============================================================
# Security Check - NemesIIS & IIS2Bleed
# CVE-2026-142748 / CVE-2026-145705
# Patchstand: 09.12.2026
# Windows Server 2016 / 2019 / 2022 / 2025
# ============================================================

$ErrorActionPreference = 'Stop'

# --- Systeminformationen ---

$OS = Get-ItemProperty `
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

$Build = [int]$OS.CurrentBuild
$UBR = [int]$OS.UBR
$OSBuild = "$Build.$UBR"

$OSInfo = Get-CimInstance Win32_OperatingSystem
$LastBoot = $OSInfo.LastBootUpTime

$Net = Get-ItemProperty `
    'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' `
    -ErrorAction SilentlyContinue

$Release = [int]$Net.Release

# --- Neustart ausstehend? ---

$PendingReboot = (
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
)

# --- IIS und ASP.NET pruefen ---

$FeaturesKnown = $false
$IIS = $false
$ASP35 = $false
$ASP45 = $false
$Net35 = $false

try {
    Import-Module ServerManager -ErrorAction Stop

    $Features = Get-WindowsFeature `
        Web-Server, Web-Asp-Net, Web-Asp-Net45, NET-Framework-Core

    $IIS = [bool]($Features |
        Where-Object { $_.Name -eq 'Web-Server' -and $_.Installed })

    $ASP35 = [bool]($Features |
        Where-Object { $_.Name -eq 'Web-Asp-Net' -and $_.Installed })

    $ASP45 = [bool]($Features |
        Where-Object { $_.Name -eq 'Web-Asp-Net45' -and $_.Installed })

    $Net35 = [bool]($Features |
        Where-Object { $_.Name -eq 'NET-Framework-Core' -and $_.Installed })

    $FeaturesKnown = $true
}
catch {
    Write-Warning 'Windows-Rollen konnten nicht ermittelt werden.'
}

# --- Patchreferenzen ---

$Reference = @{
    14393 = @{
        Server = 'Windows Server 2016'
        IISBuild = 0
        IISKB = 'Nicht gelistet'
        Net48KB = 'KB5137295'
        Net47KB = 'KB5134786'
        Net481KB = ''
        Net35KB = 'KB5134786'
        Net35Version = '2.0.50727.8990'
    }
    17763 = @{
        Server = 'Windows Server 2019'
        IISBuild = 9623
        IISKB = 'KB5134640'
        Net48KB = 'KB5137289'
        Net47KB = 'KB5137290'
        Net481KB = ''
        Net35KB = 'KB5137289 / KB5137290'
        Net35Version = '2.0.50727.9077'
    }
    20348 = @{
        Server = 'Windows Server 2022'
        IISBuild = 6016
        IISKB = 'KB5133464'
        Net48KB = 'KB5137287'
        Net47KB = ''
        Net481KB = 'KB5137284'
        Net35KB = 'KB5137287 / KB5137284'
        Net35Version = '2.0.50727.9192'
    }
    26100 = @{
        Server = 'Windows Server 2025'
        IISBuild = 34029
        IISKB = 'KB5134635'
        Net48KB = ''
        Net47KB = ''
        Net481KB = 'KB5137282'
        Net35KB = 'KB5137282'
        Net35Version = '2.0.50727.9192'
    }
}

$Ref = $Reference[$Build]

if (-not $Ref -or $OSInfo.ProductType -eq 1) {
    Write-Host 'UNBEKANNT: Betriebssystem nicht im Pruefumfang.' `
        -ForegroundColor Yellow
    return
}

# --- .NET Framework Version bestimmen ---

$NetName = 'Unbekannt'
$NetTarget = $null
$NetKB = ''

if ($Release -ge 533320) {
    $NetName = '4.8.1'
    $NetTarget = [version]'4.8.9366.0'
    $NetKB = $Ref.Net481KB
}
elseif ($Release -ge 528040) {
    $NetName = '4.8'
    $NetTarget = [version]'4.8.4813.0'
    $NetKB = $Ref.Net48KB
}
elseif ($Release -ge 394802) {
    $NetName = '4.6.2 - 4.7.2'
    $NetTarget = [version]'4.7.4152.0'
    $NetKB = $Ref.Net47KB
}

function Show-Result {
    param(
        [string]$Status,
        [string]$Message,
        [string]$Color
    )

    Write-Host "Status:   $Status" -ForegroundColor $Color
    Write-Host "Massnahme: $Message"
}

# --- Dateiversionen von System.Web.dll pruefen ---

function Test-SystemWeb {
    param(
        [string]$Runtime,
        [version]$Minimum
    )

    $Paths = @(
        "$env:windir\Microsoft.NET\Framework\$Runtime\System.Web.dll"
        "$env:windir\Microsoft.NET\Framework64\$Runtime\System.Web.dll"
    )

    # Zusaetzlich relevante GAC-Verzeichnisse pruefen
    if ($Runtime -eq 'v4.0.30319') {
        $GacRoot = "$env:windir\Microsoft.NET\assembly"
    }
    else {
        $GacRoot = "$env:windir\assembly"
    }

    $GacPaths = @('GAC_MSIL', 'GAC_32', 'GAC_64') |
        ForEach-Object {
            Join-Path $GacRoot "$_\System.Web"
        }

    foreach ($Gac in $GacPaths) {
        if (Test-Path -LiteralPath $Gac) {
            $Paths += Get-ChildItem -LiteralPath $Gac `
                -Filter System.Web.dll -Recurse -File |
                Select-Object -ExpandProperty FullName
        }
    }

    foreach ($Path in ($Paths | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $Path) {
            $Info = (Get-Item -LiteralPath $Path).VersionInfo

            $Version = [version](
                '{0}.{1}.{2}.{3}' -f
                $Info.FileMajorPart,
                $Info.FileMinorPart,
                $Info.FileBuildPart,
                $Info.FilePrivatePart
            )

            [PSCustomObject]@{
                Datei   = $Path
                Version = $Version
                Minimum = $Minimum
                Status  = if ($Version -ge $Minimum) {
                    'OK'
                } else {
                    'VERALTET'
                }
            }
        }
        else {
            [PSCustomObject]@{
                Datei   = $Path
                Version = $null
                Minimum = $Minimum
                Status  = 'FEHLT'
            }
        }
    }
}

# --- Systemuebersicht ---

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host ' SECURITY CHECK - NEMESIIS / IIS2BLEED'
Write-Host "========================================" -ForegroundColor Cyan

Write-Host "Computer:          $env:COMPUTERNAME"
Write-Host "Betriebssystem:    $($Ref.Server)"
Write-Host "OS-Build:          $OSBuild"
Write-Host ".NET Framework:    $NetName"
Write-Host ".NET Release:      $Release"

if ($FeaturesKnown) {
    Write-Host "IIS installiert:   $IIS"
    Write-Host "ASP.NET 3.5:       $ASP35"
    Write-Host "ASP.NET 4.x:       $ASP45"
    Write-Host ".NET 3.5:          $Net35"
}
else {
    Write-Host 'IIS / ASP.NET:     UNBEKANNT'
}

Write-Host "Letzter Neustart:  $LastBoot"
Write-Host "Reboot ausstehend: $PendingReboot"

# ============================================================
# CHECK 1 - IIS2BLEED
# ============================================================

Write-Host "`n[IIS2Bleed - CVE-2026-145705]" -ForegroundColor Cyan

if ($Build -eq 14393) {
    Show-Result 'NICHT GELISTET' `
        'Server 2016 nicht offiziell als betroffen gelistet. Aktuell patchen und Advisory beachten.' `
        Yellow
}
else {
    $TargetOS = "$Build.$($Ref.IISBuild)"
    $RequiredKB = $Ref.IISKB
    $Hotpatch = $false
    $AmbiguousBuild = $false

    # Bekannte Server-2025-Hotpatch-Builds
    if ($Build -eq 26100 -and $UBR -in @(33917, 33919)) {
        $Hotpatch = $true
        $TargetOS = '26100.33917 (Hotpatch)'
        $RequiredKB = 'KB5134633'
    }
    elseif ($Build -eq 26100 -and
            $UBR -gt 33917 -and $UBR -lt 34029) {
        $AmbiguousBuild = $true
    }

    Write-Host "Ist-Build:  $OSBuild"
    Write-Host "Soll-Build: $TargetOS"
    Write-Host "Update:     $RequiredKB"

    if ($AmbiguousBuild) {
        Show-Result 'MANUELLE PRUEFUNG' `
            'Wartungskanal und Hotpatch-Version kontrollieren.' Yellow
    }
    elseif ($UBR -ge $Ref.IISBuild -or $Hotpatch) {
        if ($PendingReboot) {
            Show-Result 'NEUSTART / PRUEFUNG ERFORDERLICH' `
                'Patchstand erreicht. Ausstehenden Neustart klaeren und erneut pruefen.' Yellow
        }
        else {
            Show-Result 'GEPATCHT' `
                'Erforderlicher Windows-Patchstand erreicht.' Green
        }
    }
    else {
        Show-Result 'BETROFFEN / PATCH FEHLT' `
            "$RequiredKB oder neueres passendes kumulatives Windows-Sicherheitsupdate installieren." Red
    }
}

# ============================================================
# CHECK 2 - NEMESIIS
# ============================================================

Write-Host "`n[NemesIIS - CVE-2026-142748]" -ForegroundColor Cyan

if (-not $NetTarget -or -not $NetKB) {
    Show-Result 'UNBEKANNT' `
        '.NET-Version nicht eindeutig zuordenbar. Patchstand manuell pruefen.' Yellow
}
else {
    Write-Host ".NET-Version: $NetName"
    Write-Host "Soll-Version: $NetTarget"
    Write-Host "Update:       $NetKB"

    try {
        $Checks = @(
            Test-SystemWeb -Runtime 'v4.0.30319' `
                -Minimum $NetTarget
        )

        $RequiredUpdates = @($NetKB)

        # .NET Framework 3.5 separat pruefen
        if ($Net35 -or $ASP35) {
            $Checks += Test-SystemWeb `
                -Runtime 'v2.0.50727' `
                -Minimum ([version]$Ref.Net35Version)

            $RequiredUpdates += $Ref.Net35KB
        }

        $Checks |
            Format-Table Version, Minimum, Status, Datei -AutoSize |
            Out-Host

        $Outdated = @($Checks |
            Where-Object { $_.Status -eq 'VERALTET' })

        $Missing = @($Checks |
            Where-Object { $_.Status -eq 'FEHLT' })

        if ($Outdated.Count -gt 0) {
            $UpdateText = ($RequiredUpdates |
                Select-Object -Unique) -join ', '

            Show-Result 'BETROFFEN / PATCH FEHLT' `
                "$UpdateText bzw. passende neuere .NET-Updates installieren und Server neu starten." Red
        }
        elseif ($Missing.Count -gt 0 -or -not $FeaturesKnown) {
            Show-Result 'MANUELLE PRUEFUNG' `
                'Dateien oder Rollenstatus konnten nicht vollstaendig geprueft werden.' Yellow
        }
        elseif ($PendingReboot -or
                $LastBoot -lt [datetime]'2026-12-08') {
            Show-Result 'NEUSTART / PRUEFUNG ERFORDERLICH' `
                'Dateiversionen korrekt. Neustart durchfuehren bzw. bestaetigen und erneut pruefen.' Yellow
        }
        else {
            Show-Result 'GEPATCHT' `
                'Gepruefte System.Web.dll-Dateien entsprechen dem erforderlichen Patchstand.' Green
        }
    }
    catch {
        Show-Result 'MANUELLE PRUEFUNG' `
            "Dateipruefung fehlgeschlagen: $($_.Exception.Message)" Yellow
    }
}

# --- Angriffsoberflaeche ---

Write-Host "`n[Angriffsoberflaeche]" -ForegroundColor Cyan

if (-not $FeaturesKnown) {
    Write-Host 'IIS-/ASP.NET-Konfiguration manuell pruefen.' `
        -ForegroundColor Yellow
}
elseif ($IIS -and ($ASP35 -or $ASP45)) {
    Write-Host 'IIS mit klassischem ASP.NET installiert.' `
        -ForegroundColor Yellow
}
elseif ($IIS) {
    Write-Host 'IIS installiert. HTTP.sys und Anwendungen pruefen.' `
        -ForegroundColor Yellow
}
else {
    Write-Host 'Keine regulaere IIS-Rolle erkannt.'
    Write-Host 'Andere HTTP.sys-/ASP.NET-Anwendungen nicht ausgeschlossen.'
}

Write-Host 'Externe Erreichbarkeit separat kontrollieren.'
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host ' Pruefung abgeschlossen.'
Write-Host "========================================" -ForegroundColor Cyan
