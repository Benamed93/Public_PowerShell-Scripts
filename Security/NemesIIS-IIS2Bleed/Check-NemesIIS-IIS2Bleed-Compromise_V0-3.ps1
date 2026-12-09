
#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    NemesIIS and IIS2Bleed Compromise Check

.DESCRIPTION
    Read-only threat hunting script for Microsoft IIS and Exchange.

    CVE-2026-142748 - NemesIIS
    CVE-2026-145705 - IIS2Bleed

    Searches local logs, processes and file metadata for
    exploitation attempts and potential post-exploitation activity.

    No configuration changes, remediation, exploit execution,
    downloads or external data transfers.

.VERSION
    0.3 - Experimental

.DATE
    2026-12-09

.CHANGELOG
    0.3:
    - Improved Event ID 104 analysis.
    - Added cleared log name, user, domain and backup path.
    - Downgraded known Exchange ThrottlingConfig log clearing
      by SYSTEM to INFO.
    - Increased severity for clearing security-relevant logs.
    - Improved vulnerability-specific finding counters.
    - Retained all detection areas from version 0.2.

.REFERENCES
    https://www.cert.europa.eu/publications/security-advisories/2026-024/
    https://www.circl.lu/pub/tr-106/
    https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
    https://corelight.com/blog/nemesiis-cve-2026-142748-iis-aspnet-detections
    https://www.microsoft.com/en-us/security/blog/2022/12/12/iis-modules-the-evolution-of-web-shells-and-how-to-detect-them/
    https://learn.microsoft.com/en-us/answers/questions/630331/trying-to-find-out-more-on-microsoft-exchange-mana
    https://learn.microsoft.com/en-us/answers/questions/1292295/the-microsoft-exchange-managedavailability-throttl

.NOTES
    Windows PowerShell 5.1 (64-bit)
    Run as Administrator.

    Findings are heuristic indicators, not proof of compromise.
    No findings do not guarantee that the server is clean.
#>

param(
    [ValidateRange(1,3650)]
    [int]$Days = 30,

    [ValidateRange(1,1440)]
    [int]$CorrelationMinutes = 10,

    [ValidateRange(100,10000000)]
    [int]$MaxEventsPerQuery = 250000,

    [ValidateRange(10,10000)]
    [int]$MaxFindingsPerCategory = 200,

    [ValidateRange(1,10000)]
    [int]$MaxConsoleFindings = 50,

    [switch]$IncludeDefenderHistory
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if (-not [Environment]::Is64BitProcess) {
    throw 'Please use 64-bit Windows PowerShell.'
}

$StartTime = Get-Date
$Since = $StartTime.AddDays(-$Days)
$SinceUTC = $Since.ToUniversalTime()
$UntilUTC = $StartTime.ToUniversalTime()

$Findings = New-Object System.Collections.Generic.List[object]
$Gaps = New-Object System.Collections.Generic.List[string]
$HTTPHits = New-Object System.Collections.Generic.List[object]

$Counts = @{
    HIGH   = 0
    MEDIUM = 0
    LOW    = 0
    INFO   = 0
}

$ScopeCounts = @{}
$CategoryCounts = @{}
$ProbeHistory = @{}
$CompilerHistory = @{}
$LogCoverage = @{}
$SeenFiles = @{}

$State = @{
    LogFiles       = 0
    LogLines       = 0
    ParsedRequests = 0
    InvalidLines   = 0
    Events         = 0
    WebFiles       = 0
    Omitted        = 0
    HTTPTruncated  = $false
}

$LogRoots = @()
$WebRoots = @()
$ModuleInventory = @()

# ============================================================
# HELPER FUNCTIONS
# ============================================================

function Show-Step {
    param([string]$Message)

    Write-Host "`n$Message" -ForegroundColor Cyan
}

function Add-Gap {
    param([string]$Message)

    if (-not $Gaps.Contains($Message)) {
        $Gaps.Add($Message)
        Write-Warning $Message
    }
}

function Add-Finding {
    param(
        [ValidateSet('HIGH','MEDIUM','LOW','INFO')]
        [string]$Severity,

        [string]$Category,
        [datetime]$Time,
        [string]$Source,
        [string]$Details,

        [string]$Scope = 'General IIS / Post-Exploitation'
    )

    $Counts[$Severity]++

    if (-not $ScopeCounts.ContainsKey($Scope)) {
        $ScopeCounts[$Scope] = @{
            HIGH   = 0
            MEDIUM = 0
            LOW    = 0
            INFO   = 0
        }
    }

    $ScopeCounts[$Scope][$Severity]++

    $Key = "$Severity|$Category"

    if (-not $CategoryCounts.ContainsKey($Key)) {
        $CategoryCounts[$Key] = 0
    }

    $CategoryCounts[$Key]++

    if ($CategoryCounts[$Key] -gt $MaxFindingsPerCategory) {
        $State.Omitted++
        return
    }

    $Findings.Add([PSCustomObject]@{
        Severity = $Severity
        Scope    = $Scope
        Category = $Category
        Time     = $Time
        Source   = $Source
        Details  = $Details
    })
}

function Get-LocalPath {
    param([string]$Path)

    if (-not $Path) {
        return
    }

    try {
        $Expanded = [Environment]::ExpandEnvironmentVariables(
            $Path.Trim('"')
        )

        # Only local drive-letter paths.
        if ($Expanded -notmatch '^[A-Za-z]:\\') {
            Add-Gap 'Non-local or unresolved configured path skipped.'
            return
        }

        $FullPath = [IO.Path]::GetFullPath($Expanded)
        $DriveRoot = [IO.Path]::GetPathRoot($FullPath)
        $Drive = New-Object IO.DriveInfo($DriveRoot)

        if ($Drive.DriveType -ne [IO.DriveType]::Fixed) {
            Add-Gap "Non-fixed drive skipped: $DriveRoot"
            return
        }

        # Do not follow junctions or symbolic links.
        $CurrentPath = $FullPath

        while ($CurrentPath) {

            if (Test-Path -LiteralPath $CurrentPath) {

                $Item = Get-Item `
                    -LiteralPath $CurrentPath -Force

                if ($Item.Attributes -band
                    [IO.FileAttributes]::ReparsePoint) {

                    Add-Gap "Reparse point skipped: $CurrentPath"
                    return
                }
            }

            $Parent = [IO.Directory]::GetParent($CurrentPath)

            if (-not $Parent) {
                break
            }

            $CurrentPath = $Parent.FullName
        }

        return $FullPath
    }
    catch {
        Add-Gap 'Configured path could not be resolved safely.'
    }
}

function Get-SafeFiles {
    param(
        [string]$Root,
        [string]$Filter = '*',
        [switch]$NoRecurse
    )

    if (-not (
        Test-Path -LiteralPath $Root -PathType Container
    )) {
        return
    }

    $Stack = New-Object `
        System.Collections.Generic.Stack[string]

    $Stack.Push($Root)

    while ($Stack.Count -gt 0) {

        $Directory = $Stack.Pop()

        try {

            Get-ChildItem `
                -LiteralPath $Directory `
                -File -Filter $Filter -Force |
            Where-Object {
                -not (
                    $_.Attributes -band
                    [IO.FileAttributes]::ReparsePoint
                )
            }

            if (-not $NoRecurse) {

                Get-ChildItem `
                    -LiteralPath $Directory `
                    -Directory -Force |
                ForEach-Object {

                    if ($_.Attributes -band
                        [IO.FileAttributes]::ReparsePoint) {

                        Add-Gap "Directory link skipped: $($_.FullName)"
                    }
                    else {
                        $Stack.Push($_.FullName)
                    }
                }
            }
        }
        catch {
            Add-Gap "Directory not fully readable: $Directory"
        }
    }
}

function Get-EventData {
    param($Event)

    [xml]$XML = $Event.ToXml()
    $Data = @{}

    foreach ($Field in $XML.Event.EventData.Data) {

        if ($Field.Name) {
            $Data[[string]$Field.Name] = [string]$Field.'#text'
        }
    }

    return $Data
}

function Get-EventSource {
    param($Event)

    return (
        "$($Event.LogName) / ID $($Event.Id) / " +
        "Record $($Event.RecordId)"
    )
}

function Get-AuditEvents {
    param(
        [string]$LogName,
        [int[]]$EventIDs
    )

    try {
        $Metadata = Get-WinEvent -ListLog $LogName

        if (-not $Metadata.IsEnabled) {
            Add-Gap "Event log disabled: $LogName"
            return
        }

        if ($Metadata.RecordCount -eq 0) {
            Add-Gap "Event log empty: $LogName"
            return
        }

        try {
            $Oldest = Get-WinEvent `
                -LogName $LogName `
                -Oldest -MaxEvents 1

            Write-Host "Oldest event: $($Oldest.TimeCreated)"

            if ($Oldest.TimeCreated -gt $Since) {
                Add-Gap "Requested retention period not covered: $LogName"
            }
        }
        catch {
            Add-Gap "Retention period unknown: $LogName"
        }

        $QueryCount = 0

        Get-WinEvent -FilterHashtable @{
            LogName   = $LogName
            ID        = $EventIDs
            StartTime = $Since
            EndTime   = $StartTime
        } -MaxEvents ($MaxEventsPerQuery + 1) |
        ForEach-Object {

            $QueryCount++

            if ($QueryCount -le $MaxEventsPerQuery) {
                $State.Events++
                $_
            }
        }

        if ($QueryCount -gt $MaxEventsPerQuery) {
            Add-Gap "Event query limit reached: $LogName"
        }
    }
    catch {

        if ($_.FullyQualifiedErrorId -like
            'NoMatchingEventsFound*') {

            Write-Host (
                "No matching events: $LogName; " +
                "IDs=$($EventIDs -join ',')"
            )

            # Missing process telemetry may indicate
            # that process auditing was not enabled.

            if (
                ($LogName -eq 'Security' -and
                 $EventIDs -contains 4688) -or

                ($LogName -eq
                 'Microsoft-Windows-Sysmon/Operational') -or

                ($EventIDs -contains 4104)
            ) {
                Add-Gap "Audit coverage uncertain: $LogName"
            }
        }
        else {
            Add-Gap "Event query failed: $LogName"
        }
    }
}

function Add-HTTPHit {
    param(
        [datetime]$Time,
        [string]$IP,
        [string]$Scope,
        [string]$Source
    )

    if ($HTTPHits.Count -ge 10000) {

        if (-not $State.HTTPTruncated) {
            Add-Gap 'HTTP correlation buffer limit reached.'
            $State.HTTPTruncated = $true
        }

        return
    }

    $HTTPHits.Add([PSCustomObject]@{
        Time   = $Time
        IP     = $IP
        Scope  = $Scope
        Source = $Source
    })
}

function Find-HTTPCorrelation {
    param(
        [datetime]$Time,
        [string]$Source
    )

    $Related = $HTTPHits |
        Where-Object {

            $Difference = ($Time - $_.Time).TotalMinutes

            $Difference -ge 0 -and
            $Difference -le $CorrelationMinutes
        } |
        Sort-Object Time -Descending |
        Select-Object -First 1

    if ($Related) {

        Add-Finding `
            -Severity 'MEDIUM' `
            -Category 'HTTP / Process correlation' `
            -Time $Time `
            -Source $Source `
            -Scope $Related.Scope `
            -Details (
                "Suspicious HTTP request before process event. " +
                "Client=$($Related.IP); " +
                "HTTP source=$($Related.Source). " +
                "Temporal correlation only."
            )
    }
}

# ============================================================
# SYSTEM INFORMATION
# ============================================================

Write-Host '====================================================' `
    -ForegroundColor Cyan

Write-Host ' NEMESIIS / IIS2BLEED - COMPROMISE CHECK v0.3'
Write-Host ' READ-ONLY / EXPERIMENTAL'

Write-Host '====================================================' `
    -ForegroundColor Cyan

Write-Host "Computer:     $env:COMPUTERNAME"
Write-Host "Start:        $StartTime"
Write-Host "Search since: $Since"
Write-Host "Days:         $Days"
Write-Host "Correlation:  $CorrelationMinutes minutes"

# ============================================================
# 1/10 - DISCOVER IIS AND EXCHANGE PATHS
# ============================================================

Show-Step '[1/10] Discovering IIS and Exchange paths ...'

$LogRoots += "$env:SystemDrive\inetpub\logs\LogFiles"
$LogRoots += "$env:windir\System32\LogFiles\HTTPERR"

$WebRoots += "$env:SystemDrive\inetpub\wwwroot"

foreach ($Framework in @('Framework','Framework64')) {

    foreach ($Runtime in @('v4.0.30319','v2.0.50727')) {

        $WebRoots += (
            "$env:windir\Microsoft.NET\$Framework\" +
            "$Runtime\Temporary ASP.NET Files"
        )
    }
}

$ConfigPath = (
    "$env:windir\System32\inetsrv\config\applicationHost.config"
)

$Config = $null

if (Test-Path -LiteralPath $ConfigPath) {

    try {

        $Config = New-Object System.Xml.XmlDocument
        $Config.XmlResolver = $null

        $Config.LoadXml(
            (Get-Content -LiteralPath $ConfigPath -Raw)
        )

        $DefaultLog = $Config.SelectSingleNode(
            '//sites/siteDefaults/logFile'
        )

        if ($DefaultLog) {

            $LogRoots += $DefaultLog.GetAttribute('directory')

            if ($DefaultLog.GetAttribute('enabled') -eq 'false') {
                Add-Gap 'IIS default logging is disabled.'
            }
        }

        foreach ($Site in $Config.SelectNodes('//sites/site')) {

            $SiteName = $Site.GetAttribute('name')
            $Log = $Site.SelectSingleNode('logFile')

            if ($Log) {

                $LogRoots += $Log.GetAttribute('directory')

                if ($Log.GetAttribute('enabled') -eq 'false') {
                    Add-Gap "IIS logging disabled: $SiteName"
                }

                if ($Log.GetAttribute('logFormat') -and
                    $Log.GetAttribute('logFormat') -ne 'W3C') {

                    Add-Gap "Non-W3C log format: $SiteName"
                }
            }

            foreach ($VDir in $Site.SelectNodes(
                'application/virtualDirectory'
            )) {
                $WebRoots += $VDir.GetAttribute('physicalPath')
            }
        }

        foreach ($Node in $Config.SelectNodes(
            '//system.web/compilation'
        )) {
            $WebRoots += $Node.GetAttribute('tempDirectory')
        }
    }
    catch {
        $Config = $null
        Add-Gap 'IIS configuration could not be fully parsed.'
    }
}
else {
    Add-Gap 'Local IIS configuration not found.'
}

# Custom HTTPERR logging path.

try {

    $HTTPParameters = Get-ItemProperty `
        'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'

    if ($HTTPParameters.ErrorLoggingDir) {

        $CustomHttpPath = Get-LocalPath `
            $HTTPParameters.ErrorLoggingDir

        if ($CustomHttpPath) {

            $LogRoots += Join-Path `
                $CustomHttpPath 'HTTPERR'

            $LogRoots += $CustomHttpPath
        }
    }

    if ($HTTPParameters.EnableErrorLogging -eq 0) {
        Add-Gap 'HTTP.sys error logging is disabled.'
    }
}
catch {
    Add-Gap 'HTTP.sys logging configuration unavailable.'
}

# Exchange installation path.

$ExchangePath = $env:ExchangeInstallPath

if (-not $ExchangePath) {

    $ExchangePath = (
        Get-ItemProperty `
            'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' `
            -ErrorAction SilentlyContinue
    ).MsiInstallPath
}

if ($ExchangePath) {

    $ExchangePath = Get-LocalPath $ExchangePath

    if ($ExchangePath) {

        Write-Host "Exchange path: $ExchangePath"

        $WebRoots += Join-Path `
            $ExchangePath 'FrontEnd\HttpProxy'

        $WebRoots += Join-Path `
            $ExchangePath 'ClientAccess'
    }
}
else {
    Add-Gap 'Exchange installation path not detected.'
}

$LogRoots = @(
    $LogRoots |
    ForEach-Object { Get-LocalPath $_ } |
    Where-Object {
        $_ -and (
            Test-Path -LiteralPath $_ -PathType Container
        )
    } |
    Sort-Object -Unique
)

$WebRoots = @(
    $WebRoots |
    ForEach-Object { Get-LocalPath $_ } |
    Where-Object {
        $_ -and (
            Test-Path -LiteralPath $_ -PathType Container
        )
    } |
    Sort-Object -Unique
)

Write-Host "Log directories: $($LogRoots.Count)"
Write-Host "Web directories: $($WebRoots.Count)"

if ($LogRoots.Count -eq 0) {
    Add-Gap 'No local HTTP log directories found.'
}

if ($WebRoots.Count -eq 0) {
    Add-Gap 'No local web directories found.'
}

# ============================================================
# 2/10 - IIS AND HTTPERR LOG HUNTING
# ============================================================

Show-Step '[2/10] Analysing IIS and HTTPERR logs ...'

# Heuristic detection patterns.
# Individual patterns may occur in legitimate requests.

$TraversalPattern = '(?i)(/\.\.\./|\\\.\.\\)'
$CookielessPattern = '(?i)\(X\(A\)\)'

$EncodingPattern = '(?i)(%e2%80%(?:a8|a9|9c|9d)|%ef%bc%82|%u202[89]|%u201[cd]|%uff02|%22)'

$UnicodePattern = '[\u2028\u2029\u201C\u201D\uFF02]'

$ShortNamePattern = '(?i)[a-z0-9_]{1,6}~[0-9]+(?:\.[a-z0-9]{1,3})?'

$ConfigShortNamePattern = '(?i)web~[0-9]+\.con'

$TempArtifactPattern = '(?i)(?:^|[/\\])o_[a-z0-9]{6}\.txt(?:$|[?])'

$LogFiles = @(
    foreach ($Root in $LogRoots) {

        Get-SafeFiles -Root $Root -Filter '*.log' |
        Where-Object {
            $_.LastWriteTimeUtc -ge $SinceUTC
        }
    }
)

# Process rolling log files in directory/name order.

$LogFiles = @(
    $LogFiles |
    Sort-Object DirectoryName, Name -Unique
)

if ($LogFiles.Count -eq 0) {
    Add-Gap 'No HTTP log files found for requested period.'
}

$FileIndex = 0

foreach ($File in $LogFiles) {

    $FileIndex++

    Write-Host (
        "[$FileIndex/$($LogFiles.Count)] " +
        $File.FullName
    )

    $Stream = $null
    $Reader = $null

    $Fields = @()
    $FieldIndex = @{}
    $LineNumber = 0
    $MalformedRows = 0

    try {

        $Share = [IO.FileShare]::ReadWrite -bor
                 [IO.FileShare]::Delete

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
                $FieldIndex = @{}

                for ($i = 0; $i -lt $Fields.Count; $i++) {
                    $FieldIndex[$Fields[$i]] = $i
                }

                continue
            }

            if (-not $Line -or $Line.StartsWith('#')) {
                continue
            }

            $State.LogLines++

            if ($Fields.Count -eq 0) {
                $MalformedRows++
                continue
            }

            $Values = $Line -split '\s+'

            if ($Values.Count -ne $Fields.Count) {
                $MalformedRows++
                continue
            }

            if (-not $FieldIndex.ContainsKey('date') -or
                -not $FieldIndex.ContainsKey('time')) {

                $MalformedRows++
                continue
            }

            $DateString = (
                $Values[$FieldIndex['date']] + ' ' +
                $Values[$FieldIndex['time']]
            )

            $Timestamp = [datetime]::MinValue

            $DateStyles = (
                [Globalization.DateTimeStyles]::AssumeUniversal -bor
                [Globalization.DateTimeStyles]::AdjustToUniversal
            )

            $ValidDate = [datetime]::TryParseExact(
                $DateString,
                'yyyy-MM-dd HH:mm:ss',
                [Globalization.CultureInfo]::InvariantCulture,
                $DateStyles,
                [ref]$Timestamp
            )

            if (-not $ValidDate) {
                $MalformedRows++
                continue
            }

            # Record actual observed log coverage.

            $CoverageKey = $File.DirectoryName

            if (-not $LogCoverage.ContainsKey($CoverageKey)) {

                $LogCoverage[$CoverageKey] = @{
                    Oldest = $Timestamp
                    Newest = $Timestamp
                }
            }
            else {

                if ($Timestamp -lt
                    $LogCoverage[$CoverageKey].Oldest) {

                    $LogCoverage[$CoverageKey].Oldest = $Timestamp
                }

                if ($Timestamp -gt
                    $LogCoverage[$CoverageKey].Newest) {

                    $LogCoverage[$CoverageKey].Newest = $Timestamp
                }
            }

            if ($Timestamp -lt $SinceUTC -or
                $Timestamp -gt $UntilUTC) {

                continue
            }

            $Uri = ''

            if ($FieldIndex.ContainsKey('cs-uri-stem')) {
                $Uri = $Values[$FieldIndex['cs-uri-stem']]
            }
            elseif ($FieldIndex.ContainsKey('cs-uri')) {
                $Uri = $Values[$FieldIndex['cs-uri']]
            }

            if (-not $Uri -or $Uri -eq '-') {
                continue
            }

            $IP = ''
            $Status = ''

            if ($FieldIndex.ContainsKey('c-ip')) {
                $IP = $Values[$FieldIndex['c-ip']]
            }

            if ($FieldIndex.ContainsKey('sc-status')) {
                $Status = $Values[$FieldIndex['sc-status']]
            }

            $State.ParsedRequests++

            $Location = "$($File.FullName):$LineNumber"
            $LocalTime = $Timestamp.ToLocalTime()

            # Remove query strings.
            # Do not print raw request data.

            $Uri = ($Uri -split '\?', 2)[0]
            $Decoded = $Uri

            try {
                $Decoded = [System.Uri]::UnescapeDataString($Uri)
            }
            catch {}

            # -----------------------------------------------
            # NEMESIIS HTTP INDICATORS
            # -----------------------------------------------

            $Indicators = @()

            if ($Decoded -match $TraversalPattern) {
                $Indicators += 'Unusual traversal sequence'
            }

            if ($Decoded -match $CookielessPattern) {
                $Indicators += 'Unusual cookieless token'
            }

            if ($Uri -match $EncodingPattern -or
                $Decoded -match $UnicodePattern) {

                $Indicators += 'Suspicious character encoding'
            }

            if ($Uri.Length -gt 1000) {
                $Indicators += 'Abnormally long request path'
            }

            if ($Indicators.Count -gt 0) {

                $Severity = if ($Indicators.Count -ge 2) {
                    'HIGH'
                }
                else {
                    'LOW'
                }

                Add-Finding `
                    -Severity $Severity `
                    -Category 'NemesIIS - HTTP indicators' `
                    -Time $LocalTime `
                    -Source $Location `
                    -Scope 'NemesIIS' `
                    -Details (
                        "Client=$IP; HTTP=$Status; " +
                        "Length=$($Uri.Length); " +
                        ($Indicators -join ', ')
                    )

                if ($Severity -eq 'HIGH') {

                    Add-HTTPHit `
                        -Time $LocalTime `
                        -IP $IP `
                        -Scope 'NemesIIS' `
                        -Source $Location
                }
            }

            # Potential command-output filename.

            if ($Decoded -match $TempArtifactPattern) {

                Add-Finding `
                    -Severity 'MEDIUM' `
                    -Category 'NemesIIS - Output artifact request' `
                    -Time $LocalTime `
                    -Source $Location `
                    -Scope 'NemesIIS' `
                    -Details (
                        "Client=$IP; HTTP=$Status; suspicious filename"
                    )
            }

            # -----------------------------------------------
            # IIS2BLEED HTTP CORRELATION
            # -----------------------------------------------

            if ($IP -and $IP -ne '-') {

                $Key = "$($File.DirectoryName)|$IP"

                if ($Status -eq '404' -and
                    $Decoded -match $ShortNamePattern) {

                    $ConfigProbe = (
                        $Decoded -match $ConfigShortNamePattern
                    )

                    $ProbeHistory[$Key] = @{
                        Time   = $Timestamp
                        Source = $Location
                        Config = $ConfigProbe
                    }

                    $Severity = if ($ConfigProbe) {
                        'MEDIUM'
                    }
                    else {
                        'LOW'
                    }

                    Add-Finding `
                        -Severity $Severity `
                        -Category 'IIS2Bleed - Shortname probe' `
                        -Time $LocalTime `
                        -Source $Location `
                        -Scope 'IIS2Bleed' `
                        -Details (
                            "Client=$IP; HTTP 404 shortname request"
                        )
                }

                if ($Status -eq '206' -and
                    $ProbeHistory.ContainsKey($Key)) {

                    $Probe = $ProbeHistory[$Key]

                    $Delta = (
                        $Timestamp - $Probe.Time
                    ).TotalMinutes

                    if ($Delta -ge 0 -and
                        $Delta -le $CorrelationMinutes) {

                        $Severity = if ($Probe.Config) {
                            'HIGH'
                        }
                        else {
                            'MEDIUM'
                        }

                        Add-Finding `
                            -Severity $Severity `
                            -Category 'IIS2Bleed - HTTP correlation' `
                            -Time $LocalTime `
                            -Source $Location `
                            -Scope 'IIS2Bleed' `
                            -Details (
                                "Client=$IP; HTTP 206 after shortname 404; " +
                                "Interval=$([math]::Round($Delta,2)) min; " +
                                "Previous=$($Probe.Source)"
                            )

                        Add-HTTPHit `
                            -Time $LocalTime `
                            -IP $IP `
                            -Scope 'IIS2Bleed' `
                            -Source $Location
                    }
                }
            }
        }

        if ($Fields.Count -eq 0 -or
            ($Fields -notcontains 'cs-uri-stem' -and
             $Fields -notcontains 'cs-uri')) {

            Add-Gap "HTTP URI fields unavailable: $($File.FullName)"
        }

        if ($Fields -notcontains 'c-ip' -or
            $Fields -notcontains 'sc-status') {

            Add-Gap "HTTP correlation fields unavailable: $($File.FullName)"
        }

        if ($MalformedRows -gt 0) {

            $State.InvalidLines += $MalformedRows

            Add-Gap (
                "Unparsed rows ($MalformedRows): " +
                $File.FullName
            )
        }

        $State.LogFiles++
    }
    catch {
        Add-Gap "Log file not fully readable: $($File.FullName)"
    }
    finally {

        if ($Reader) {
            $Reader.Dispose()
        }

        if ($Stream) {
            $Stream.Dispose()
        }
    }
}

if ($State.ParsedRequests -eq 0) {
    Add-Gap 'No HTTP requests parsed within the requested period.'
}

# ============================================================
# 3/10 - PROCESS CREATION AND COMPILER ACTIVITY
# ============================================================

Show-Step '[3/10] Analysing process creation events ...'

$SuspiciousProcess = '(?i)(?:^|\\)(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|curl|net|net1|whoami|hostname|ipconfig|tasklist|netstat|route|schtasks)\.exe$'

function Test-ProcessEvent {
    param($Event)

    $Data = Get-EventData $Event
    $Source = Get-EventSource $Event

    if ($Event.Id -eq 4688) {

        $Parent = [string]$Data['ParentProcessName']
        $Child = [string]$Data['NewProcessName']
        $Command = [string]$Data['CommandLine']
        $ParentID = [string]$Data['ProcessId']
    }
    else {

        $Parent = [string]$Data['ParentImage']
        $Child = [string]$Data['Image']
        $Command = [string]$Data['CommandLine']
        $ParentID = [string]$Data['ParentProcessGuid']

        if (-not $ParentID) {
            $ParentID = [string]$Data['ParentProcessId']
        }
    }

    if (-not $Parent) {
        return
    }

    if ($Parent -notmatch '(?i)(?:^|\\)w3wp\.exe$') {
        return
    }

    if ($Child -match $SuspiciousProcess) {

        Add-Finding `
            -Severity 'HIGH' `
            -Category 'IIS - Suspicious child process' `
            -Time $Event.TimeCreated `
            -Source $Source `
            -Details "Parent=$Parent; Child=$Child"

        Find-HTTPCorrelation `
            -Time $Event.TimeCreated `
            -Source $Source
    }

    # VB.NET compiler activity reported by Huntress.
    # A compiler launch alone may be legitimate.

    if ($Child -match '(?i)(?:^|\\)vbc\.exe$') {

        Add-Finding `
            -Severity 'LOW' `
            -Category 'NemesIIS - VB.NET compiler launch' `
            -Time $Event.TimeCreated `
            -Source $Source `
            -Scope 'NemesIIS' `
            -Details "Parent=$Parent; Compiler=$Child"

        if ($ParentID) {

            $CompilerKey = "$($Event.LogName)|$ParentID"

            if ($CompilerHistory.ContainsKey($CompilerKey)) {

                $Previous = $CompilerHistory[$CompilerKey]

                $Interval = [math]::Abs(
                    ($Event.TimeCreated - $Previous).TotalSeconds
                )

                if ($Interval -le 10) {

                    Add-Finding `
                        -Severity 'MEDIUM' `
                        -Category 'NemesIIS - Repeated compiler launch' `
                        -Time $Event.TimeCreated `
                        -Source $Source `
                        -Scope 'NemesIIS' `
                        -Details (
                            "Two compiler launches from same worker; " +
                            "Interval=$([math]::Round($Interval,2)) seconds"
                        )

                    Find-HTTPCorrelation `
                        -Time $Event.TimeCreated `
                        -Source $Source
                }
            }

            $CompilerHistory[$CompilerKey] = $Event.TimeCreated
        }
    }

    # Do not output command-line contents.

    if ($Command -match '(?i)\\temp\\o_[a-z0-9]{6}\.txt') {

        Add-Finding `
            -Severity 'HIGH' `
            -Category 'NemesIIS - Command output artifact' `
            -Time $Event.TimeCreated `
            -Source $Source `
            -Scope 'NemesIIS' `
            -Details (
                'IIS child command references known artifact pattern.'
            )
    }
}

Write-Host 'Checking Security Event ID 4688 ...'

Get-AuditEvents `
    -LogName 'Security' `
    -EventIDs @(4688) |
ForEach-Object {
    Test-ProcessEvent $_
}

Write-Host 'Checking Sysmon Event ID 1 ...'

Get-AuditEvents `
    -LogName 'Microsoft-Windows-Sysmon/Operational' `
    -EventIDs @(1) |
ForEach-Object {
    Test-ProcessEvent $_
}

# Currently running processes.

try {

    $Processes = @(Get-CimInstance Win32_Process)

    $Workers = @(
        $Processes | Where-Object Name -eq 'w3wp.exe'
    )

    foreach ($Worker in $Workers) {

        $Children = $Processes |
            Where-Object {

                $_.ParentProcessId -eq $Worker.ProcessId -and
                $_.CreationDate -and
                $Worker.CreationDate -and
                $_.CreationDate -ge $Worker.CreationDate
            }

        foreach ($Child in $Children) {

            $Image = if ($Child.ExecutablePath) {
                $Child.ExecutablePath
            }
            else {
                $Child.Name
            }

            if ($Image -match $SuspiciousProcess) {

                Add-Finding `
                    -Severity 'HIGH' `
                    -Category 'IIS - Suspicious live process' `
                    -Time $Child.CreationDate `
                    -Source "PID $($Child.ProcessId)" `
                    -Details "w3wp.exe -> $Image"
            }

            if ($Image -match '(?i)(?:^|\\)vbc\.exe$') {

                Add-Finding `
                    -Severity 'LOW' `
                    -Category 'NemesIIS - Live compiler process' `
                    -Time $Child.CreationDate `
                    -Source "PID $($Child.ProcessId)" `
                    -Scope 'NemesIIS' `
                    -Details 'Active compiler process under IIS worker.'
            }
        }
    }
}
catch {
    Add-Gap 'Live process inspection failed.'
}

# ============================================================
# 4/10 - WEB FILE AND COMPILATION ARTIFACTS
# ============================================================

Show-Step '[4/10] Checking web files and ASP.NET artifacts ...'

$Extensions = @(
    '.aspx',
    '.ashx',
    '.asmx',
    '.ascx',
    '.svc',
    '.dll',
    '.exe',
    '.ps1',
    '.bat',
    '.cmd',
    '.vbs',
    '.vb',
    '.cs',
    '.config'
)

foreach ($Root in $WebRoots) {

    Write-Host "Checking: $Root"

    Get-SafeFiles -Root $Root |
    ForEach-Object {

        $File = $_

        if ($SeenFiles.ContainsKey($File.FullName)) {
            return
        }

        $SeenFiles[$File.FullName] = $true
        $State.WebFiles++

        if ($File.Extension -notin $Extensions) {
            return
        }

        if ($File.CreationTimeUtc -lt $SinceUTC -and
            $File.LastWriteTimeUtc -lt $SinceUTC) {

            return
        }

        $Changed = if (
            $File.CreationTime -gt $File.LastWriteTime
        ) {
            $File.CreationTime
        }
        else {
            $File.LastWriteTime
        }

        $Category = if (
            $File.FullName -match '(?i)Temporary ASP\.NET Files'
        ) {
            'ASP.NET compilation artifact'
        }
        elseif ($File.Name -eq 'web.config') {
            'Web configuration changed'
        }
        else {
            'Web file changed'
        }

        Add-Finding `
            -Severity 'INFO' `
            -Category $Category `
            -Time $Changed `
            -Source $File.FullName `
            -Details (
                "Size=$($File.Length) bytes; " +
                "Metadata only; compare with updates/deployments."
            )
    }
}

# Potential command-output files.
# File content is deliberately not read.

Write-Host 'Checking Windows TEMP for known artifact names ...'

$TempPath = Get-LocalPath "$env:windir\Temp"

if ($TempPath) {

    Get-SafeFiles `
        -Root $TempPath `
        -Filter 'o_*.txt' `
        -NoRecurse |
    Where-Object {

        $_.Name -match '(?i)^o_[a-z0-9]{6}\.txt$' -and
        (
            $_.CreationTimeUtc -ge $SinceUTC -or
            $_.LastWriteTimeUtc -ge $SinceUTC
        )
    } |
    ForEach-Object {

        Add-Finding `
            -Severity 'MEDIUM' `
            -Category 'NemesIIS - Potential output file' `
            -Time $_.LastWriteTime `
            -Source $_.FullName `
            -Scope 'NemesIIS' `
            -Details (
                "Filename matches artifact pattern; " +
                "Size=$($_.Length) bytes."
            )
    }
}

# Sysmon file creation telemetry, when available.

Get-AuditEvents `
    -LogName 'Microsoft-Windows-Sysmon/Operational' `
    -EventIDs @(11) |
ForEach-Object {

    $Data = Get-EventData $_
    $Image = [string]$Data['Image']
    $Target = [string]$Data['TargetFilename']

    if ($Image -match '(?i)\\w3wp\.exe$' -and
        $Target -match '(?i)\.(aspx|ashx|asmx|ps1|exe|dll|config)$') {

        Add-Finding `
            -Severity 'MEDIUM' `
            -Category 'IIS - File creation event' `
            -Time $_.TimeCreated `
            -Source (Get-EventSource $_) `
            -Details "Image=$Image; Target=$Target"
    }

    if ($Target -match '(?i)\\temp\\o_[a-z0-9]{6}\.txt$') {

        Add-Finding `
            -Severity 'MEDIUM' `
            -Category 'NemesIIS - Historical output artifact' `
            -Time $_.TimeCreated `
            -Source (Get-EventSource $_) `
            -Scope 'NemesIIS' `
            -Details "Image=$Image; Target=$Target"
    }
}

# ============================================================
# 5/10 - MICROSOFT DEFENDER
# ============================================================

Show-Step '[5/10] Checking Microsoft Defender events ...'

$DefenderLog = 'Microsoft-Windows-Windows Defender/Operational'

Get-AuditEvents `
    -LogName $DefenderLog `
    -EventIDs @(1116,1117,1118,1119,5001,5007) |
ForEach-Object {

    $Event = $_
    $Source = Get-EventSource $Event
    $Data = Get-EventData $Event

    $EventText = ($Data.Values -join ' ')

    $IISRelated = $EventText -match (
        '(?i)(w3wp\.exe|webshell|web.shell|nemesiis|' +
        'iis2bleed|inetpub|Temporary ASP\.NET Files|' +
        'Microsoft\\Exchange Server)'
    )

    switch ($Event.Id) {

        1116 {

            $Severity = if ($IISRelated) {
                'HIGH'
            }
            else {
                'MEDIUM'
            }

            Add-Finding `
                -Severity $Severity `
                -Category 'Defender - Threat detected' `
                -Time $Event.TimeCreated `
                -Source $Source `
                -Details "Malware detection; IIS-related=$IISRelated"
        }

        1117 {

            Add-Finding `
                -Severity 'INFO' `
                -Category 'Defender - Action recorded' `
                -Time $Event.TimeCreated `
                -Source $Source `
                -Details 'Review action outcome in original event.'
        }

        { $_ -in @(1118,1119) } {

            Add-Finding `
                -Severity 'MEDIUM' `
                -Category 'Defender - Remediation error' `
                -Time $Event.TimeCreated `
                -Source $Source `
                -Details 'Defender remediation error; investigate.'
        }

        5001 {

            Add-Finding `
                -Severity 'MEDIUM' `
                -Category 'Defender - Real-time protection disabled' `
                -Time $Event.TimeCreated `
                -Source $Source `
                -Details 'Review whether this was an authorised change.'
        }

        5007 {

            Add-Finding `
                -Severity 'INFO' `
                -Category 'Defender - Configuration changed' `
                -Time $Event.TimeCreated `
                -Source $Source `
                -Details 'Configuration change; manual verification.'
        }
    }
}

# Optional Defender provider query.
# Does not start a scan or perform remediation.

if ($IncludeDefenderHistory) {

    Write-Host 'Reading Defender detection history ...'

    try {

        if (Get-Command Get-MpThreatDetection `
            -ErrorAction SilentlyContinue) {

            Get-MpThreatDetection |
            Where-Object {

                $_.InitialDetectionTime -and
                $_.InitialDetectionTime -ge $Since
            } |
            ForEach-Object {

                $Resources = $_.Resources -join ' '

                $Related = $Resources -match (
                    '(?i)(w3wp|inetpub|webshell|' +
                    'Temporary ASP\.NET Files|Exchange Server)'
                )

                $Severity = if ($Related) {
                    'HIGH'
                }
                else {
                    'MEDIUM'
                }

                Add-Finding `
                    -Severity $Severity `
                    -Category 'Defender - Detection history' `
                    -Time $_.InitialDetectionTime `
                    -Source "Threat ID $($_.ThreatID)" `
                    -Details "IIS-related resource=$Related"
            }
        }
        else {
            Add-Gap 'Defender detection history cmdlet unavailable.'
        }
    }
    catch {
        Add-Gap 'Defender detection history could not be queried.'
    }
}
else {
    Write-Host 'Defender provider query skipped (optional).'
}

# ============================================================
# 6/10 - POWERSHELL SCRIPT BLOCK LOGGING
# ============================================================

Show-Step '[6/10] Checking PowerShell Script Block Logging ...'

$PowerShellLogs = @(
    'Microsoft-Windows-PowerShell/Operational',
    'PowerShellCore/Operational'
)

foreach ($PSLog in $PowerShellLogs) {

    Write-Host "Checking: $PSLog"

    Get-AuditEvents `
        -LogName $PSLog `
        -EventIDs @(4104) |
    ForEach-Object {

        $Event = $_
        $Data = Get-EventData $Event
        $ScriptText = [string]$Data['ScriptBlockText']

        # Ignore identifiable blocks from this hunting script.

        if (
            $ScriptText -match
                'NEMESIIS / IIS2BLEED - COMPROMISE CHECK' -or
            $ScriptText -match 'function Add-Finding'
        ) {
            return
        }

        $Indicators = @()

        if ($ScriptText -match
            '(?i)FromBase64String|EncodedCommand') {

            $Indicators += 'Encoded content'
        }

        if ($ScriptText -match
            '(?i)Invoke-Expression|\bIEX\b') {

            $Indicators += 'Dynamic script execution'
        }

        if ($ScriptText -match
            '(?i)DownloadString|DownloadFile|Invoke-WebRequest|Invoke-RestMethod') {

            $Indicators += 'Network retrieval capability'
        }

        if ($ScriptText -match
            '(?i)(Set-MpPreference|Add-MpPreference)') {

            $Indicators += 'Defender configuration commands'
        }

        if ($ScriptText -match
            '(?i)(Clear-EventLog|wevtutil\s+cl)') {

            $Indicators += 'Event log clearing commands'
        }

        if ($ScriptText -match
            '(?i)\\temp\\o_[a-z0-9]{6}\.txt') {

            $Indicators += 'Output artifact pattern'
        }

        if ($Indicators.Count -gt 0) {

            $Severity = if ($Indicators.Count -ge 2) {
                'MEDIUM'
            }
            else {
                'LOW'
            }

            Add-Finding `
                -Severity $Severity `
                -Category 'PowerShell - Suspicious script content' `
                -Time $Event.TimeCreated `
                -Source (Get-EventSource $Event) `
                -Details ($Indicators -join ', ')
        }
    }
}

# ============================================================
# 7/10 - IIS MODULE CONFIGURATION
# ============================================================

Show-Step '[7/10] Checking IIS modules and configuration changes ...'

if ($Config) {

    # Native global modules and explicit managed modules.
    # Effective inherited modules require additional review.

    $ModuleNodes = $Config.SelectNodes(
        '//globalModules/add | //modules/add'
    )

    foreach ($Module in $ModuleNodes) {

        $ModuleName = $Module.GetAttribute('name')
        $Image = $Module.GetAttribute('image')
        $Type = $Module.GetAttribute('type')

        $ModuleInventory += [PSCustomObject]@{
            Name  = $ModuleName
            Image = $Image
            Type  = $Type
        }

        $ExpandedImage = [Environment]::ExpandEnvironmentVariables(
            $Image
        )

        if ($ExpandedImage -match
            '(?i)\\(Temp|Users|Downloads|Public|AppData)\\') {

            Add-Finding `
                -Severity 'HIGH' `
                -Category 'IIS - Module in unusual location' `
                -Time $StartTime `
                -Source $ConfigPath `
                -Details (
                    "Module=$ModuleName; Image=$ExpandedImage"
                )
        }

        if ($ExpandedImage -match '^\\\\') {

            Add-Finding `
                -Severity 'MEDIUM' `
                -Category 'IIS - Module using network path' `
                -Time $StartTime `
                -Source $ConfigPath `
                -Details (
                    "Module=$ModuleName; network path not accessed."
                )
        }
    }

    Write-Host "Configured module entries: $($ModuleInventory.Count)"

    $ModuleInventory |
        Sort-Object Name -Unique |
        Format-Table Name, Image, Type -AutoSize |
        Out-Host

    try {

        $ConfigFile = Get-Item -LiteralPath $ConfigPath

        if ($ConfigFile.LastWriteTime -ge $Since) {

            Add-Finding `
                -Severity 'INFO' `
                -Category 'IIS - applicationHost.config changed' `
                -Time $ConfigFile.LastWriteTime `
                -Source $ConfigPath `
                -Details (
                    'Compare with authorised configuration changes.'
                )
        }
    }
    catch {
        Add-Gap 'IIS configuration file metadata unavailable.'
    }
}

$IISConfigLog = 'Microsoft-IIS-Configuration/Operational'

Get-AuditEvents `
    -LogName $IISConfigLog `
    -EventIDs @(29,50) |
ForEach-Object {

    $Category = if ($_.Id -eq 29) {
        'IIS - Module configuration changed'
    }
    else {
        'IIS - Site configuration changed'
    }

    $Severity = if ($_.Id -eq 29) {
        'MEDIUM'
    }
    else {
        'INFO'
    }

    Add-Finding `
        -Severity $Severity `
        -Category $Category `
        -Time $_.TimeCreated `
        -Source (Get-EventSource $_) `
        -Details 'Review original configuration event.'
}

# ============================================================
# 8/10 - PERSISTENCE AND EVENT LOG CLEARING
# ============================================================

Show-Step '[8/10] Checking persistence and audit log events ...'

$SecurityEvents = @(
    1102, # Security log cleared
    4697, # Service installed
    4698, # Scheduled task created
    4702, # Scheduled task updated
    4720, # User account created
    4728, # Global security group membership added
    4732, # Local security group membership added
    4756  # Universal security group membership added
)

Get-AuditEvents `
    -LogName 'Security' `
    -EventIDs $SecurityEvents |
ForEach-Object {

    $Event = $_
    $Data = Get-EventData $Event
    $Source = Get-EventSource $Event

    switch ($Event.Id) {

        1102 {

            # Security log clearing is always HIGH.

            $XML = [xml]$Event.ToXml()
            $LogData = $XML.Event.UserData.LogFileCleared

            $User = [string]$LogData.SubjectUserName
            $Domain = [string]$LogData.SubjectDomainName
            $SID = [string]$LogData.SubjectUserSid

            if (-not $User) {
                $User = [string]$Data['SubjectUserName']
            }

            if (-not $Domain) {
                $Domain = [string]$Data['SubjectDomainName']
            }

            Add-Finding `
                -Severity 'HIGH' `
                -Category 'Security - Event log cleared' `
                -Time $Event.TimeCreated `
                -Source $Source `
                -Details (
                    "Log=Security; User=$Domain\$User; " +
                    "SID=$SID; Investigate urgently."
                )
        }

        4697 {

            Add-Finding `
                -Severity 'LOW' `
                -Category 'Persistence - Service installed' `
                -Time $Event.TimeCreated `
                -Source $Source `
                -Details "Service=$($Data['ServiceName'])"
        }

        { $_ -in @(4698,4702) } {

            $TaskName = [string]$Data['TaskName']
            $TaskContent = [string]$Data['TaskContent']

            if (-not $TaskContent) {
                $TaskContent = [string]$Data['TaskContentNew']
            }

            $SuspiciousTask = $TaskContent -match (
                '(?i)(\\temp\\|\\appdata\\|' +
                'EncodedCommand|FromBase64String|mshta\.exe)'
            )

            $Severity = if ($SuspiciousTask) {
                'MEDIUM'
            }
            else {
                'INFO'
            }

            Add-Finding `
                -Severity $Severity `
                -Category 'Persistence - Scheduled task change' `
                -Time $Event.TimeCreated `
                -Source $Source `
                -Details (
                    "Task=$TaskName; suspicious content=$SuspiciousTask"
                )
        }

        4720 {

            Add-Finding `
                -Severity 'LOW' `
                -Category 'Persistence - User account created' `
                -Time $Event.TimeCreated `
                -Source $Source `
                -Details (
                    "Account=$($Data['TargetUserName']); " +
                    "CreatedBy=$($Data['SubjectUserName'])"
                )
        }

        { $_ -in @(4728,4732,4756) } {

            Add-Finding `
                -Severity 'LOW' `
                -Category 'Persistence - Group membership added' `
                -Time $Event.TimeCreated `
                -Source $Source `
                -Details (
                    "Group=$($Data['TargetUserName']); " +
                    "Member=$($Data['MemberName'])"
                )
        }
    }
}

# Additional scheduled-task telemetry.

Get-AuditEvents `
    -LogName 'Microsoft-Windows-TaskScheduler/Operational' `
    -EventIDs @(106,140) |
ForEach-Object {

    $Data = Get-EventData $_

    Add-Finding `
        -Severity 'INFO' `
        -Category 'Persistence - Task Scheduler event' `
        -Time $_.TimeCreated `
        -Source (Get-EventSource $_) `
        -Details "Task=$($Data['TaskName'])"
}

# System event log clearing and service installation.

Get-AuditEvents `
    -LogName 'System' `
    -EventIDs @(104,7045) |
ForEach-Object {

    $Event = $_

    # ========================================================
    # VERSION 0.3 - IMPROVED EVENT ID 104 ANALYSIS
    # ========================================================

    if ($Event.Id -eq 104 -and
        $Event.ProviderName -eq 'Microsoft-Windows-Eventlog') {

        try {

            $XML = [xml]$Event.ToXml()
            $LogData = $XML.Event.UserData.LogFileCleared

            $ClearedLog = [string]$LogData.Channel
            $User = [string]$LogData.SubjectUserName
            $Domain = [string]$LogData.SubjectDomainName
            $BackupPath = [string]$LogData.BackupPath
            $SubjectSID = [string]$LogData.SubjectUserSid

            # Fallback for alternate event XML layouts.

            if (-not $ClearedLog -or -not $User) {

                $Data = Get-EventData $Event

                if (-not $ClearedLog) {
                    $ClearedLog = [string]$Data['Channel']
                }

                if (-not $User) {
                    $User = [string]$Data['SubjectUserName']
                }

                if (-not $Domain) {
                    $Domain = [string]$Data['SubjectDomainName']
                }

                if (-not $BackupPath) {
                    $BackupPath = [string]$Data['BackupPath']
                }

                if (-not $SubjectSID) {
                    $SubjectSID = [string]$Data['SubjectUserSid']
                }
            }

            # Use explicit subject SID when available.
            # Otherwise evaluate subject username and domain.
            # SYSTEM SID: S-1-5-18

            $IsSystem = $false

            if ($SubjectSID) {
                $IsSystem = ($SubjectSID -eq 'S-1-5-18')
            }
            elseif ($User -eq 'SYSTEM') {

                # Support English and German Windows installations
                # without relying on a non-ASCII script encoding.

                $IsSystem = (
                    $Domain -eq 'NT AUTHORITY' -or
                    $Domain -eq 'NT-AUTORITAET' -or
                    $Domain -match '^NT-AUTORIT.T$'
                )
            }

            $Severity = 'MEDIUM'
            $Category = 'System - Event log cleared'
            $Assessment = 'Investigate log clearing.'

            $KnownExchangeLog = (
                'Microsoft-Exchange-ManagedAvailability/ThrottlingConfig'
            )

            # Narrow false-positive exception:
            # Only this exact Exchange log cleared by SYSTEM.

            if (
                $ClearedLog -eq $KnownExchangeLog -and
                $IsSystem
            ) {

                $Severity = 'INFO'

                $Category = (
                    'Exchange - ThrottlingConfig log cleared'
                )

                $Assessment = (
                    'Known Exchange behavior. Likely benign.'
                )
            }

            # Security-relevant log clearing remains HIGH.

            elseif (
                $ClearedLog -match
                    '(?i)^(Security|System|Windows PowerShell)$' -or

                $ClearedLog -match
                    '(?i)PowerShell|Sysmon|Windows Defender'
            ) {

                $Severity = 'HIGH'

                $Assessment = (
                    'Security-relevant log cleared. Investigate urgently.'
                )
            }

            # Same Exchange log, but not cleared by SYSTEM.

            elseif ($ClearedLog -eq $KnownExchangeLog) {

                $Severity = 'MEDIUM'

                $Assessment = (
                    'Exchange ThrottlingConfig log cleared by ' +
                    'non-SYSTEM or unknown account. Investigate.'
                )
            }

            # Unknown or unparsed log name is never suppressed.

            if (-not $ClearedLog) {

                $ClearedLog = 'UNKNOWN'

                $Assessment = (
                    'Cleared log name could not be determined. ' +
                    'Inspect original event XML.'
                )

                Add-Gap (
                    "Event ID 104 could not be fully parsed; " +
                    "Record=$($Event.RecordId)"
                )
            }

            if (-not $User) {
                $User = 'UNKNOWN'
            }

            if (-not $Domain) {
                $Domain = 'UNKNOWN'
            }

            if (-not $BackupPath) {
                $BackupPath = 'None recorded'
            }

            if (-not $SubjectSID) {
                $SubjectSID = 'Not recorded'
            }

            Add-Finding `
                -Severity $Severity `
                -Category $Category `
                -Time $Event.TimeCreated `
                -Source (Get-EventSource $Event) `
                -Details (
                    "Log=$ClearedLog; " +
                    "User=$Domain\$User; " +
                    "SID=$SubjectSID; " +
                    "BackupPath=$BackupPath; " +
                    $Assessment
                )
        }
        catch {

            Add-Gap (
                "Event ID 104 parsing failed; " +
                "Record=$($Event.RecordId)"
            )

            Add-Finding `
                -Severity 'MEDIUM' `
                -Category 'System - Event log cleared' `
                -Time $Event.TimeCreated `
                -Source (Get-EventSource $Event) `
                -Details (
                    'An event log was cleared, but details ' +
                    'could not be parsed. Investigate manually.'
                )
        }
    }

    # System service installation.

    if ($Event.Id -eq 7045 -and
        $Event.ProviderName -eq 'Service Control Manager') {

        $Data = Get-EventData $Event
        $Image = [string]$Data['ImagePath']

        $UnusualPath = $Image -match (
            '(?i)\\(Temp|Users|Downloads|AppData|Public)\\'
        )

        $Severity = if ($UnusualPath) {
            'MEDIUM'
        }
        else {
            'INFO'
        }

        Add-Finding `
            -Severity $Severity `
            -Category 'Persistence - System service installed' `
            -Time $Event.TimeCreated `
            -Source (Get-EventSource $Event) `
            -Details (
                "Service=$($Data['ServiceName']); " +
                "UnusualPath=$UnusualPath"
            )
    }
}

# ============================================================
# 9/10 - SYSTEM CRASHES AND UNEXPECTED REBOOTS
# ============================================================

Show-Step '[9/10] Checking system crashes and unexpected reboots ...'

Get-AuditEvents `
    -LogName 'System' `
    -EventIDs @(1001,41,6008) |
ForEach-Object {

    $Event = $_

    $IsCrash = (
        ($Event.Id -eq 1001 -and
         $Event.ProviderName -match 'WER-SystemErrorReporting|BugCheck') -or

        ($Event.Id -eq 41 -and
         $Event.ProviderName -eq 'Microsoft-Windows-Kernel-Power') -or

        ($Event.Id -eq 6008 -and
         $Event.ProviderName -eq 'EventLog')
    )

    if ($IsCrash) {

        Add-Finding `
            -Severity 'LOW' `
            -Category 'IIS2Bleed - Possible crash indicator' `
            -Time $Event.TimeCreated `
            -Source (Get-EventSource $Event) `
            -Scope 'IIS2Bleed' `
            -Details (
                'Crash or unexpected reboot recorded. ' +
                'Not evidence of exploitation by itself.'
            )
    }
}

# Application failures involving IIS or ASP.NET.

Get-AuditEvents `
    -LogName 'Application' `
    -EventIDs @(1000,1026,1309) |
ForEach-Object {

    $Data = Get-EventData $_
    $Text = $Data.Values -join ' '

    if ($Text -match
        '(?i)(w3wp\.exe|System\.Web|ASP\.NET|vbc\.exe)') {

        Add-Finding `
            -Severity 'LOW' `
            -Category 'IIS - Application or framework error' `
            -Time $_.TimeCreated `
            -Source (Get-EventSource $_) `
            -Details (
                'IIS or ASP.NET application failure; ' +
                'review original event.'
            )
    }
}

# ============================================================
# 10/10 - RESULTS AND COVERAGE
# ============================================================

Show-Step '[10/10] Evaluating results ...'

$EndTime = Get-Date
$Duration = $EndTime - $StartTime

Write-Host "`n====================================================" `
    -ForegroundColor Cyan

Write-Host ' HTTP LOG COVERAGE'

Write-Host '====================================================' `
    -ForegroundColor Cyan

foreach ($Root in ($LogCoverage.Keys | Sort-Object)) {

    $Coverage = $LogCoverage[$Root]

    Write-Host "`n$Root"

    Write-Host (
        "Oldest observed request (UTC): $($Coverage.Oldest)"
    )

    Write-Host (
        "Newest observed request (UTC): $($Coverage.Newest)"
    )

    if ($Coverage.Oldest -gt $SinceUTC) {
        Add-Gap "Full requested HTTP time range not observed: $Root"
    }
}

Write-Host "`n====================================================" `
    -ForegroundColor Cyan

Write-Host ' SCAN STATISTICS'

Write-Host '====================================================' `
    -ForegroundColor Cyan

Write-Host "Computer:               $env:COMPUTERNAME"
Write-Host "Duration:               $($Duration.ToString())"
Write-Host "HTTP log files:         $($State.LogFiles)"
Write-Host "HTTP log lines:         $($State.LogLines)"
Write-Host "Parsed HTTP requests:   $($State.ParsedRequests)"
Write-Host "Unparsed log lines:     $($State.InvalidLines)"
Write-Host "Windows events checked: $($State.Events)"
Write-Host "Web files checked:      $($State.WebFiles)"
Write-Host "Coverage limitations:   $($Gaps.Count)"

Write-Host "`nHIGH:    $($Counts.HIGH)" -ForegroundColor Red
Write-Host "MEDIUM:  $($Counts.MEDIUM)" -ForegroundColor Yellow
Write-Host "LOW:     $($Counts.LOW)"
Write-Host "INFO:    $($Counts.INFO)"

Write-Host "`n====================================================" `
    -ForegroundColor Cyan

Write-Host ' FINDINGS BY CATEGORY'

Write-Host '====================================================' `
    -ForegroundColor Cyan

$CategoryCounts.GetEnumerator() |
ForEach-Object {

    $Parts = $_.Key -split '\|', 2

    [PSCustomObject]@{
        Severity = $Parts[0]
        Category = $Parts[1]
        Count    = $_.Value
    }

} |
Sort-Object @{
    Expression = {

        switch ($_.Severity) {
            'HIGH'   { 1 }
            'MEDIUM' { 2 }
            'LOW'    { 3 }
            'INFO'   { 4 }
        }
    }
}, Category |
Format-Table -AutoSize |
Out-Host

foreach ($Level in @('HIGH','MEDIUM','LOW','INFO')) {

    $Hits = @(
        $Findings | Where-Object Severity -eq $Level
    )

    if ($Hits.Count -eq 0) {
        continue
    }

    $Color = switch ($Level) {
        'HIGH'   { 'Red' }
        'MEDIUM' { 'Yellow' }
        default  { 'White' }
    }

    Write-Host "`n[$Level - $($Counts[$Level]) findings]" `
        -ForegroundColor $Color

    $Hits |
        Sort-Object Time -Descending |
        Select-Object -First $MaxConsoleFindings |
        Format-List Time, Scope, Category, Source, Details |
        Out-Host

    if ($Counts[$Level] -gt $MaxConsoleFindings) {

        Write-Host (
            'Detailed console output limited to ' +
            "$MaxConsoleFindings findings per severity."
        )
    }
}

if ($State.Omitted -gt 0) {

    Write-Host (
        "Findings omitted from detail buffer: $($State.Omitted). " +
        'Category and scope counters include omitted findings.'
    ) -ForegroundColor Yellow
}

# ============================================================
# VULNERABILITY-SPECIFIC ASSESSMENT
# ============================================================

function Show-ScopeAssessment {
    param([string]$Scope)

    Write-Host "`n[$Scope]" -ForegroundColor Cyan

    # Version 0.3:
    # Use complete scope counters rather than the limited
    # detail buffer for assessment.

    if ($ScopeCounts.ContainsKey($Scope)) {

        $ScopeResult = $ScopeCounts[$Scope]
    }
    else {

        $ScopeResult = @{
            HIGH   = 0
            MEDIUM = 0
            LOW    = 0
            INFO   = 0
        }
    }

    Write-Host (
        "HIGH=$($ScopeResult.HIGH); " +
        "MEDIUM=$($ScopeResult.MEDIUM); " +
        "LOW=$($ScopeResult.LOW); " +
        "INFO=$($ScopeResult.INFO)"
    )

    if ($ScopeResult.HIGH -gt 0) {

        Write-Host 'STATUS: URGENT INVESTIGATION REQUIRED' `
            -ForegroundColor Red

        Write-Host 'Strong hunting indicators found.'
    }
    elseif (
        $ScopeResult.MEDIUM -gt 0 -or
        $ScopeResult.LOW -gt 0
    ) {

        Write-Host 'STATUS: SUSPICIOUS INDICATORS FOUND' `
            -ForegroundColor Yellow

        Write-Host (
            'Review original evidence and correlate with EDR.'
        )
    }
    else {

        Write-Host 'STATUS: NO SPECIFIC INDICATORS FOUND'

        if ($Gaps.Count -gt 0) {

            Write-Host 'Detection coverage is incomplete.' `
                -ForegroundColor Yellow
        }

        Write-Host 'Exploitation cannot be excluded.'
    }
}

Write-Host "`n====================================================" `
    -ForegroundColor Cyan

Write-Host ' VULNERABILITY-SPECIFIC ASSESSMENT'

Write-Host '====================================================' `
    -ForegroundColor Cyan

Show-ScopeAssessment 'NemesIIS'
Show-ScopeAssessment 'IIS2Bleed'
Show-ScopeAssessment 'General IIS / Post-Exploitation'

# ============================================================
# COVERAGE LIMITATIONS
# ============================================================

if ($Gaps.Count -gt 0) {

    Write-Host "`n[COVERAGE LIMITATIONS]" `
        -ForegroundColor Yellow

    $Gaps |
        Sort-Object -Unique |
        ForEach-Object {
            Write-Host "- $_"
        }
}

# ============================================================
# FINAL ASSESSMENT
# ============================================================

Write-Host "`n====================================================" `
    -ForegroundColor Cyan

Write-Host ' FINAL ASSESSMENT'

Write-Host '====================================================' `
    -ForegroundColor Cyan

if ($Counts.HIGH -gt 0) {

    Write-Host 'STATUS: URGENT INVESTIGATION REQUIRED' `
        -ForegroundColor Red

    Write-Host (
        'Strong exploitation or post-exploitation indicators found.'
    )

    Write-Host 'Preserve logs and forensic evidence.'

    Write-Host (
        'Correlate findings with EDR, firewall and proxy logs.'
    )

    Write-Host (
        'Initiate Incident Response if compromise is suspected.'
    )
}
elseif ($Counts.MEDIUM -gt 0) {

    Write-Host 'STATUS: SUSPICIOUS INDICATORS FOUND' `
        -ForegroundColor Yellow

    Write-Host 'Investigate the findings manually.'
    Write-Host 'False positives remain possible.'
}
elseif ($Counts.LOW -gt 0) {

    Write-Host 'STATUS: LOW-CONFIDENCE INDICATORS FOUND' `
        -ForegroundColor Yellow

    Write-Host (
        'Review findings against legitimate system activity.'
    )
}
elseif ($Gaps.Count -gt 0) {

    Write-Host 'STATUS: NO STRONG INDICATORS / INCOMPLETE COVERAGE' `
        -ForegroundColor Yellow

    Write-Host 'Additional evidence sources are required.'
}
else {

    Write-Host 'STATUS: NO SUSPICIOUS INDICATORS FOUND' `
        -ForegroundColor Green

    Write-Host 'No suspicious matches in the examined evidence.'
}

if ($Counts.INFO -gt 0) {

    Write-Host (
        "`nInformational findings include legitimate updates, " +
        'deployments, administrative changes and known ' +
        'Exchange-internal log clearing.'
    )
}

# Report known Exchange behavior separately.

$KnownExchangeKey = (
    'INFO|Exchange - ThrottlingConfig log cleared'
)

if ($CategoryCounts.ContainsKey($KnownExchangeKey)) {

    Write-Host "`n[KNOWN EXCHANGE BEHAVIOR]" `
        -ForegroundColor Cyan

    Write-Host (
        'ThrottlingConfig log cleared by SYSTEM: ' +
        $CategoryCounts[$KnownExchangeKey]
    )

    Write-Host (
        'These events were classified as informational ' +
        'and did not increase the suspicious finding count.'
    )

    Write-Host (
        'Reference: https://learn.microsoft.com/en-us/answers/' +
        'questions/630331/trying-to-find-out-more-on-microsoft-exchange-mana'
    )
}

Write-Host "`nIMPORTANT:" -ForegroundColor Yellow

Write-Host 'This is a heuristic threat hunting script.'
Write-Host 'Findings do not automatically prove compromise.'
Write-Host 'No findings do not guarantee a clean server.'

Write-Host (
    'IIS2Bleed information disclosure may leave no usable evidence.'
)

Write-Host (
    'Historical process activity depends on enabled audit sources.'
)

Write-Host (
    'The same activity may appear in multiple evidence sources.'
)

Write-Host 'Patch status must be verified separately.'

Write-Host (
    'No remediation or configuration changes were performed.'
)

Write-Host "`nScan completed." -ForegroundColor Cyan
