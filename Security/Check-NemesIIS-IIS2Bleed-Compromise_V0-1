
# ============================================================
# NemesIIS / IIS2Bleed - Compromise Check
# CVE-2026-142748 / CVE-2026-145705
# Version: 0.1
# Stand: 09.12.2026
# Windows PowerShell 5.1
# Read-only / keine Systemaenderungen
# ============================================================

param(
    [ValidateRange(1,3650)]
    [int]$Days = 30,

    [ValidateRange(1,1440)]
    [int]$CorrelationMinutes = 10
)

$ErrorActionPreference = 'Stop'
$Since = (Get-Date).AddDays(-$Days)
$SinceUTC = $Since.ToUniversalTime()

$Findings = New-Object System.Collections.Generic.List[object]
$Gaps = New-Object System.Collections.Generic.List[string]

$LogRoots = @()
$WebRoots = @()
$ProbeHistory = @{}

$LogFilesChecked = 0
$LogLinesChecked = 0
$OldestRequest = $null

function Add-Finding {
    param(
        [string]$Severity,
        [string]$Category,
        [datetime]$Time,
        [string]$Source,
        [string]$Details
    )

    $Findings.Add([PSCustomObject]@{
        Severity = $Severity
        Category = $Category
        Time     = $Time
        Source   = $Source
        Details  = $Details
    })
}

function Add-Gap {
    param([string]$Message)

    $Gaps.Add($Message)
    Write-Warning $Message
}

function Show-Step {
    param([string]$Message)

    Write-Host "`n$Message" -ForegroundColor Cyan
}

function Get-LocalPath {
    param([string]$Path)

    if ($Path) {
        $Expanded = [Environment]::ExpandEnvironmentVariables($Path)

        # Keine Netzwerkfreigaben untersuchen
        if ($Expanded -match '^[A-Za-z]:\\') {
            return $Expanded
        }
    }
}

# ============================================================
# SYSTEMINFORMATIONEN
# ============================================================

Write-Host '============================================' -ForegroundColor Cyan
Write-Host ' NEMESIIS / IIS2BLEED - COMPROMISE CHECK'
Write-Host '============================================' -ForegroundColor Cyan

Write-Host "Computer:    $env:COMPUTERNAME"
Write-Host "Zeitraum ab: $Since"
Write-Host "Prueftage:   $Days"

# ============================================================
# 1. IIS- UND EXCHANGE-PFADE ERMITTELN
# ============================================================

Show-Step '[1/5] Ermittle IIS- und Exchange-Pfade ...'

$LogRoots += "$env:SystemDrive\inetpub\logs\LogFiles"
$LogRoots += "$env:windir\System32\LogFiles\HTTPERR"

$WebRoots += "$env:SystemDrive\inetpub\wwwroot"
$WebRoots += "$env:windir\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files"
$WebRoots += "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files"
$WebRoots += "$env:windir\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files"
$WebRoots += "$env:windir\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files"

# IIS-Konfiguration direkt lesen
$ConfigPath = "$env:windir\System32\inetsrv\config\applicationHost.config"

if (Test-Path -LiteralPath $ConfigPath) {
    try {
        [xml]$Config = Get-Content -LiteralPath $ConfigPath -Raw

        $DefaultLog = $Config.SelectSingleNode(
            '//sites/siteDefaults/logFile'
        )

        if ($DefaultLog) {
            $LogRoots += Get-LocalPath (
                $DefaultLog.GetAttribute('directory')
            )
        }

        foreach ($Site in $Config.SelectNodes('//sites/site')) {
            $Log = $Site.SelectSingleNode('logFile')

            if ($Log) {
                $LogRoots += Get-LocalPath (
                    $Log.GetAttribute('directory')
                )
            }

            foreach ($VDir in $Site.SelectNodes(
                'application/virtualDirectory'
            )) {
                $WebRoots += Get-LocalPath (
                    $VDir.GetAttribute('physicalPath')
                )
            }
        }
    }
    catch {
        Add-Gap "IIS-Konfiguration nicht lesbar: $_"
    }
}
else {
    Add-Gap 'Lokale IIS-Konfigurationsdatei nicht gefunden.'
}

# Benutzerdefinierten HTTPERR-Pfad beruecksichtigen
try {
    $HttpParameters = Get-ItemProperty `
        'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'

    if ($HttpParameters.ErrorLoggingDir) {
        $HttpPath = Get-LocalPath $HttpParameters.ErrorLoggingDir

        if ($HttpPath) {
            $LogRoots += Join-Path $HttpPath 'HTTPERR'
            $LogRoots += $HttpPath
        }
    }
}
catch {
    Add-Gap 'HTTP.sys-Konfiguration nicht vollstaendig lesbar.'
}

# Exchange-Installationspfad
$ExchangePath = $env:ExchangeInstallPath

if (-not $ExchangePath) {
    $ExchangePath = (
        Get-ItemProperty `
            'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' `
            -ErrorAction SilentlyContinue
    ).MsiInstallPath
}

if ($ExchangePath) {
    $WebRoots += Join-Path $ExchangePath 'FrontEnd\HttpProxy'
    $WebRoots += Join-Path $ExchangePath 'ClientAccess'

    Write-Host "Exchange: $ExchangePath"
}
else {
    Add-Gap 'Exchange-Installationspfad nicht ermittelt.'
}

$LogRoots = @(
    $LogRoots | Where-Object {
        $_ -and (Test-Path -LiteralPath $_)
    } | Sort-Object -Unique
)

$WebRoots = @(
    $WebRoots | Where-Object {
        $_ -and (Test-Path -LiteralPath $_)
    } | Sort-Object -Unique
)

# ============================================================
# 2. IIS / HTTPERR LOG HUNTING
# ============================================================

Show-Step '[2/5] Untersuche IIS- und HTTPERR-Logs ...'

# Verdaechtige URL-Merkmale gemaess CERT-EU.
# Keine vollstaendigen Exploit-Payloads erforderlich.

$TraversalPattern = '(?i)(/\.\.\./|\\\.\.\\)'
$CookielessPattern = '(?i)\(X\(A\)\)'
$EncodedPattern = '(?i)(%e2%80%a[89]|%22|%u202[89])'
$UnicodePattern = '[\u2028\u2029]'
$ShortNamePattern = '(?i)[a-z0-9_]{1,6}~[0-9]+(?:\.[a-z0-9]{1,3})?'

$LogFiles = @()

foreach ($Root in $LogRoots) {
    $EnumerationErrors = @()

    $LogFiles += Get-ChildItem `
        -LiteralPath $Root `
        -Recurse -File -Filter '*.log' `
        -ErrorAction SilentlyContinue `
        -ErrorVariable EnumerationErrors |
        Where-Object {
            $_.LastWriteTimeUtc -ge $SinceUTC
        }

    if ($EnumerationErrors.Count -gt 0) {
        Add-Gap "Logverzeichnis teilweise nicht lesbar: $Root"
    }
}

$LogFiles = @(
    $LogFiles | Sort-Object FullName -Unique
)

if ($LogFiles.Count -eq 0) {
    Add-Gap 'Keine auswertbaren IIS-/HTTPERR-Logs gefunden.'
}

foreach ($File in $LogFiles) {

    Write-Host "Untersuche: $($File.FullName)"

    $Stream = $null
    $Reader = $null
    $Fields = @()
    $LineNumber = 0

    try {
        # Aktive IIS-Logs lesend oeffnen
        $Share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete

        $Stream = [IO.File]::Open(
            $File.FullName,
            [IO.FileMode]::Open,
            [IO.FileAccess]::Read,
            $Share
        )

        $Reader = New-Object IO.StreamReader($Stream)

        while (-not $Reader.EndOfStream) {

            $Line = $Reader.ReadLine()
            $LineNumber++

            if ($Line -match '^#Fields:\s*(.+)$') {
                $Fields = $Matches[1] -split '\s+'
                continue
            }

            if (-not $Line -or $Line.StartsWith('#')) {
                continue
            }

            $LogLinesChecked++

            if ($Fields.Count -eq 0) {
                continue
            }

            $Values = $Line -split '\s+'

            if ($Values.Count -ne $Fields.Count) {
                continue
            }

            $Entry = @{}

            for ($i = 0; $i -lt $Fields.Count; $i++) {
                $Entry[$Fields[$i]] = $Values[$i]
            }

            # IIS W3C-Zeitstempel sind UTC
            $Timestamp = [datetime]::MinValue
            $DateString = "$($Entry['date']) $($Entry['time'])"

            $ValidDate = [datetime]::TryParseExact(
                $DateString,
                'yyyy-MM-dd HH:mm:ss',
                [Globalization.CultureInfo]::InvariantCulture,
                (
                    [Globalization.DateTimeStyles]::AssumeUniversal -bor
                    [Globalization.DateTimeStyles]::AdjustToUniversal
                ),
                [ref]$Timestamp
            )

            if (-not $ValidDate -or $Timestamp -lt $SinceUTC) {
                continue
            }

            if (-not $OldestRequest -or $Timestamp -lt $OldestRequest) {
                $OldestRequest = $Timestamp
            }

            $Uri = [string]$Entry['cs-uri-stem']

            if (-not $Uri) {
                $Uri = [string]$Entry['cs-uri']
            }

            $IP = [string]$Entry['c-ip']
            $Status = [string]$Entry['sc-status']
            $Location = "$($File.FullName):$LineNumber"

            # URL zusaetzlich einmal dekodieren
            $Decoded = $Uri

            try {
                $Decoded = [Uri]::UnescapeDataString($Uri)
            }
            catch {}

            # -----------------------------------------------
            # NemesIIS - auffaellige Request-Pfade
            # -----------------------------------------------

            $Indicators = @()

            if ($Decoded -match $TraversalPattern) {
                $Indicators += 'Ungewoehnliche Pfadsequenz'
            }

            if ($Decoded -match $CookielessPattern) {
                $Indicators += 'Auffaelliger Cookieless-Token'
            }

            if ($Uri -match $EncodedPattern -or
                $Decoded -match $UnicodePattern) {
                $Indicators += 'Verdaechtige URL-Kodierung'
            }

            if ($Uri.Length -gt 1000) {
                $Indicators += 'Ungewoehnlich langer URL-Pfad'
            }

            if ($Indicators.Count -gt 0) {

                $Severity = if ($Indicators.Count -ge 2) {
                    'HIGH'
                }
                else {
                    'MEDIUM'
                }

                Add-Finding `
                    -Severity $Severity `
                    -Category 'NemesIIS - HTTP-Hunting' `
                    -Time $Timestamp.ToLocalTime() `
                    -Source $Location `
                    -Details (
                        "IP=$IP; HTTP=$Status; " +
                        ($Indicators -join ', ')
                    )
            }

            # -----------------------------------------------
            # IIS2Bleed - 404 Shortname / 206 Korrelation
            # -----------------------------------------------

            if ($IP -and $IP -ne '-') {

                $Key = "$($File.DirectoryName)|$IP"

                if ($Status -eq '404' -and
                    $Decoded -match $ShortNamePattern) {

                    $ProbeHistory[$Key] = $Timestamp

                    Add-Finding `
                        -Severity 'LOW' `
                        -Category 'IIS2Bleed - Shortname Probe' `
                        -Time $Timestamp.ToLocalTime() `
                        -Source $Location `
                        -Details "IP=$IP; HTTP 404 auf 8.3-Dateinamen"
                }

                if ($Status -eq '206' -and
                    $ProbeHistory.ContainsKey($Key)) {

                    $Delta = (
                        $Timestamp - $ProbeHistory[$Key]
                    ).TotalMinutes

                    if ($Delta -ge 0 -and
                        $Delta -le $CorrelationMinutes) {

                        Add-Finding `
                            -Severity 'HIGH' `
                            -Category 'IIS2Bleed - HTTP-Korrelation' `
                            -Time $Timestamp.ToLocalTime() `
                            -Source $Location `
                            -Details (
                                "IP=$IP; HTTP 206 nach Shortname-404; " +
                                "Abstand=$([math]::Round($Delta,2)) Min."
                            )
                    }
                }
            }
        }

        if ($Fields.Count -eq 0 -or
            ($Fields -notcontains 'cs-uri-stem' -and
             $Fields -notcontains 'cs-uri')) {

            Add-Gap "Keine auswertbaren URI-Felder: $($File.Name)"
        }

        $LogFilesChecked++
    }
    catch {
        Add-Gap "Logdatei nicht vollstaendig lesbar: $($File.FullName)"
    }
    finally {
        if ($Reader) { $Reader.Dispose() }
        if ($Stream) { $Stream.Dispose() }
    }
}

# ============================================================
# 3. VERDAECHTIGE IIS-KINDPROZESSE
# ============================================================

Show-Step '[3/5] Untersuche Prozessereignisse ...'

$SuspiciousProcess = '(?i)\\(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|curl|net|net1|whoami|schtasks)\.exe$'

function Get-AuditEvents {
    param(
        [string]$LogName,
        [int]$EventID
    )

    try {
        $Meta = Get-WinEvent -ListLog $LogName

        if (-not $Meta.IsEnabled) {
            Add-Gap "Eventlog deaktiviert: $LogName"
            return
        }

        try {
            $Oldest = Get-WinEvent `
                -LogName $LogName `
                -Oldest -MaxEvents 1

            Write-Host "Aeltestes Event ($LogName): $($Oldest.TimeCreated)"
        }
        catch {
            Add-Gap "Aufbewahrungszeitraum unklar: $LogName"
        }

        Get-WinEvent -FilterHashtable @{
            LogName   = $LogName
            ID        = $EventID
            StartTime = $Since
        }
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            Add-Gap "Keine Events ID $EventID in $LogName. Audit-Abdeckung unklar."
        }
        else {
            Add-Gap "Eventlog nicht auswertbar: $LogName"
        }
    }
}

$AuditSources = @(
    @{
        Log = 'Security'
        ID  = 4688
    },
    @{
        Log = 'Microsoft-Windows-Sysmon/Operational'
        ID  = 1
    }
)

foreach ($Audit in $AuditSources) {

    Write-Host "Pruefe: $($Audit.Log)"

    Get-AuditEvents `
        -LogName $Audit.Log `
        -EventID $Audit.ID |
    ForEach-Object {

        $Event = $_
        [xml]$XML = $Event.ToXml()
        $Data = @{}

        foreach ($Field in $XML.Event.EventData.Data) {
            $Data[[string]$Field.Name] = [string]$Field.'#text'
        }

        if ($Audit.ID -eq 4688) {
            $Parent = [string]$Data['ParentProcessName']
            $Child = [string]$Data['NewProcessName']
        }
        else {
            $Parent = [string]$Data['ParentImage']
            $Child = [string]$Data['Image']
        }

        if ($Parent -match '(?i)\\w3wp\.exe$' -and
            $Child -match $SuspiciousProcess) {

            Add-Finding `
                -Severity 'HIGH' `
                -Category 'Post-Exploitation - IIS Child Process' `
                -Time $Event.TimeCreated `
                -Source "$($Audit.Log) / Record $($Event.RecordId)" `
                -Details "Parent=$Parent; Child=$Child"
        }
    }
}

# Zusaetzlich aktuell laufende Prozesse untersuchen
try {
    $Processes = @(Get-CimInstance Win32_Process)
    $Workers = @(
        $Processes | Where-Object { $_.Name -eq 'w3wp.exe' }
    )

    foreach ($Worker in $Workers) {

        $Children = $Processes | Where-Object {
            $_.ParentProcessId -eq $Worker.ProcessId -and
            $_.CreationDate -ge $Worker.CreationDate
        }

        foreach ($Child in $Children) {

            if ($Child.ExecutablePath -match $SuspiciousProcess) {

                Add-Finding `
                    -Severity 'HIGH' `
                    -Category 'Post-Exploitation - Live Process' `
                    -Time $Child.CreationDate `
                    -Source "PID $($Child.ProcessId)" `
                    -Details "w3wp.exe -> $($Child.ExecutablePath)"
            }
        }
    }
}
catch {
    Add-Gap 'Laufende Prozesse konnten nicht vollstaendig geprueft werden.'
}

# ============================================================
# 4. AUFFAELLIGE DATEIAENDERUNGEN
# ============================================================

Show-Step '[4/5] Untersuche Exchange- und IIS-Webverzeichnisse ...'

$Extensions = @(
    '.aspx',
    '.ashx',
    '.asmx',
    '.ascx',
    '.svc',
    '.dll',
    '.exe',
    '.ps1',
    '.config'
)

$SeenFiles = @{}

foreach ($Root in $WebRoots) {

    Write-Host "Pruefe: $Root"

    $EnumerationErrors = @()

    Get-ChildItem `
        -LiteralPath $Root `
        -Recurse -File `
        -ErrorAction SilentlyContinue `
        -ErrorVariable EnumerationErrors |
    Where-Object {
        $_.Extension -in $Extensions -and
        (
            $_.CreationTimeUtc -ge $SinceUTC -or
            $_.LastWriteTimeUtc -ge $SinceUTC
        )
    } |
    ForEach-Object {

        $File = $_

        if (-not $SeenFiles.ContainsKey($File.FullName)) {

            $SeenFiles[$File.FullName] = $true

            $Changed = if (
                $File.CreationTime -gt $File.LastWriteTime
            ) {
                $File.CreationTime
            }
            else {
                $File.LastWriteTime
            }

            # Dateiaenderungen allein sind kein Malware-Nachweis.
            # Exchange-Updates koennen viele Treffer verursachen.

            Add-Finding `
                -Severity 'INFO' `
                -Category 'Dateiaenderung - manuelle Bewertung' `
                -Time $Changed `
                -Source $File.FullName `
                -Details "Dateigroesse=$($File.Length) Bytes"
        }
    }

    if ($EnumerationErrors.Count -gt 0) {
        Add-Gap "Webverzeichnis teilweise nicht lesbar: $Root"
    }
}

# ============================================================
# 5. SYSTEMABSTUERZE
# ============================================================

Show-Step '[5/5] Untersuche Systemabstuerze ...'

try {
    Get-WinEvent -FilterHashtable @{
        LogName   = 'System'
        ID        = 1001
        StartTime = $Since
    } |
    Where-Object {
        $_.ProviderName -match 'WER-SystemErrorReporting|BugCheck'
    } |
    ForEach-Object {

        Add-Finding `
            -Severity 'LOW' `
            -Category 'IIS2Bleed - moeglicher Systemabsturz' `
            -Time $_.TimeCreated `
            -Source "System / Record $($_.RecordId)" `
            -Details 'Bugcheck festgestellt. Ursache separat analysieren.'
    }
}
catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
        Add-Gap 'System-Eventlog nicht vollstaendig auswertbar.'
    }
}

# ============================================================
# ERGEBNIS
# ============================================================

Write-Host "`n============================================" -ForegroundColor Cyan
Write-Host ' ERGEBNIS DER KOMPROMITTIERUNGSPRUEFUNG'
Write-Host '============================================' -ForegroundColor Cyan

$High = @($Findings | Where-Object Severity -eq 'HIGH')
$Medium = @($Findings | Where-Object Severity -eq 'MEDIUM')
$Low = @($Findings | Where-Object Severity -eq 'LOW')
$Info = @($Findings | Where-Object Severity -eq 'INFO')

Write-Host "Gepruefte Logdateien: $LogFilesChecked"
Write-Host "Gelesene Logzeilen:   $LogLinesChecked"
Write-Host "HIGH:                $($High.Count)" -ForegroundColor Red
Write-Host "MEDIUM:              $($Medium.Count)" -ForegroundColor Yellow
Write-Host "LOW:                 $($Low.Count)"
Write-Host "INFO:                $($Info.Count)"
Write-Host "Pruefeinschraenkungen: $($Gaps.Count)"

if ($OldestRequest) {
    Write-Host "Aeltester ausgewerteter Request (UTC): $OldestRequest"
}

foreach ($Level in @('HIGH','MEDIUM','LOW','INFO')) {

    $Hits = @(
        $Findings | Where-Object Severity -eq $Level
    )

    if ($Hits.Count -gt 0) {

        Write-Host "`n[$Level - Treffer: $($Hits.Count)]"

        $Hits |
            Sort-Object Time -Descending |
            Select-Object -First 50 |
            Format-List Time, Category, Source, Details |
            Out-Host

        if ($Hits.Count -gt 50) {
            Write-Host 'Konsolenausgabe auf 50 Treffer begrenzt.'
        }
    }
}

if ($Gaps.Count -gt 0) {

    Write-Host "`n[Pruefeinschraenkungen]" -ForegroundColor Yellow

    $Gaps | Sort-Object -Unique |
        ForEach-Object { Write-Host "- $_" }
}

Write-Host "`n[Gesamtbewertung]" -ForegroundColor Cyan

if ($High.Count -gt 0) {

    Write-Host 'STATUS: DRINGENDER UNTERSUCHUNGSBEDARF' `
        -ForegroundColor Red

    Write-Host 'Verdaechtige Angriffs- oder Post-Exploitation-Indikatoren gefunden.'
    Write-Host 'Logs und Beweise sichern. Treffer mit EDR-/Firewall-Daten korrelieren.'
    Write-Host 'Bei begruendetem Kompromittierungsverdacht Incident Response einleiten.'
}
elseif ($Medium.Count -gt 0 -or $Low.Count -gt 0) {

    Write-Host 'STATUS: AUFFAELLIGKEITEN GEFUNDEN' `
        -ForegroundColor Yellow

    Write-Host 'Treffer manuell untersuchen. Fehlalarme sind moeglich.'
}
elseif ($Gaps.Count -gt 0 -or $Info.Count -gt 0) {

    Write-Host 'STATUS: MANUELLE NACHPRUEFUNG ERFORDERLICH' `
        -ForegroundColor Yellow

    Write-Host 'Keine spezifischen Treffer, aber Dateiaenderungen oder Pruefluecken vorhanden.'
}
else {

    Write-Host 'STATUS: KEINE INDIKATOREN GEFUNDEN' `
        -ForegroundColor Green

    Write-Host 'Keine Treffer innerhalb der geprueften Datenquellen.'
}

Write-Host "`nWICHTIG:"
Write-Host 'Keine Treffer bedeuten nicht, dass keine Kompromittierung vorliegt.'
Write-Host 'Das Skript ersetzt keine vollstaendige forensische Untersuchung.'

Write-Host "`nPruefung abgeschlossen." -ForegroundColor Cyan
