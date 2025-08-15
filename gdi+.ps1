#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Detects exposure to CVE-2025-53766 (Windows GDI+ RCE) using build-floor, KB, and binary checks.

.DESCRIPTION
  Determines patch status with three lenses:
    1) Fixed build floor for the product line (preferred and Insider-safe)
    2) Presence of related KBs (from MSRC API or local fallback map)
    3) Local gdiplus.dll versions (System32 + SysWOW64)

  Corrects OS naming for Insider/images where registry ProductName misreports "Windows 10"
  by deriving family from build (>= 22000 => Windows 11). Provides a friendly OS name.

.PARAMETERS
  -ComputerName   One or more targets (default: local). Accepts pipeline input.
  -UseMsrcApi     Query MSRC Security Update Guide API for CVE->KBs (default: $true).
  -ApiTimeoutSec  Timeout for MSRC API call (default: 15).
  -MsrcApiKey     Optional Ocp-Apim-Subscription-Key if your environment requires it.
  -SkipKbCheck    Skip KB checks (fast sweep based on build only).
  -SkipFileCheck  Skip gdiplus.dll collection.
  -CsvPath        Optional CSV output path.

.OUTPUTS
  PSCustomObject:
    ComputerName, OS, Build, KBsExpected, KBsInstalled, GdiPlusVersions, Status, Notes,
    Raw_ProductName, Raw_Caption, Raw_DisplayVer, Raw_EditionID

.NOTES
  CVE: CVE-2025-53766 (Windows GDI+ Remote Code Execution)
  Fixed floors (Aug 12, 2025 security release):
    - Windows 11 24H2 / Windows Server 2025: 26100.4946 (KB5063878)
    - Windows 11 23H2:                       22631.5768 (KB5063875)  (22621.5768 equivalent)
#>

[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline, ValueFromPipelineByPropertyName)]
    [Alias('CN','Computer')]
    [string[]]$ComputerName = $env:COMPUTERNAME,

    [bool]$UseMsrcApi = $true,
    [int]$ApiTimeoutSec = 15,
    [string]$MsrcApiKey,

    [switch]$SkipKbCheck,
    [switch]$SkipFileCheck,

    [string]$CsvPath
)

begin {
    # Ensure TLS 1.2 for MSRC API on older stacks
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

    $CveId = "CVE-2025-53766"

    # Fixed build floors for the CVE
    $FixedBuilds = @{
        "win11_24H2"  = "26100.4946"  # KB5063878 (2025-08-12)
        "win11_23H2"  = "22631.5768"  # KB5063875 (2025-08-12) (22621.5768 equivalent)
        "server_2025" = "26100.4946"  # 26100 line shared with Win11 24H2
    }

    # Minimal offline KB map (extend as needed for your estate)
    $FallbackKbMap = @{
        "Windows 11, version 24H2" = @("KB5063878")
        "Windows 11, version 23H2" = @("KB5063875")
        # "Windows Server 2025"      = @("KB5063878")
        # "Windows 10, version 22H2" = @("KB5063709")
    }

    # EditionID -> friendly name map
    $EditionMap = @{
        "Professional"             = "Pro"
        "Enterprise"               = "Enterprise"
        "EnterpriseS"              = "Enterprise LTSC"
        "Education"                = "Education"
        "Core"                     = "Home"
        "CoreSingleLanguage"       = "Home SL"
        "ProfessionalEducation"    = "Pro Education"
        "ProfessionalWorkstation"  = "Pro for Workstations"
        "ServerStandard"           = "Standard"
        "ServerDatacenter"         = "Datacenter"
    }

    function Get-CveKbMapFromMsrc {
        param(
            [Parameter(Mandatory)][string]$CveId,
            [int]$TimeoutSec = 15,
            [string]$ApiKey
        )
        $uri = "https://msrc.microsoft.com/update-guide/api/v1.0/updates?`$filter=cveNumber%20eq%20'$CveId'"
        $headers = @{}
        if ($ApiKey) { $headers['Ocp-Apim-Subscription-Key'] = $ApiKey }

        try {
            $resp = Invoke-RestMethod -Uri $uri -Method GET -TimeoutSec $TimeoutSec -Headers $headers -ErrorAction Stop
            if (-not $resp.value) { return @{} }

            # Build: ProductName -> HashSet(KBxxxxxxx)
            $map = @{}
            foreach ($u in $resp.value) {
                if ($u.knowledgeBaseNumber) {
                    $prod = ($u.product).Trim()
                    $kb = "KB$($u.knowledgeBaseNumber)"
                    if (-not $map.ContainsKey($prod)) {
                        $map[$prod] = [System.Collections.Generic.HashSet[string]]::new()
                    }
                    [void]$map[$prod].Add($kb)
                }
            }
            return $map
        } catch {
            return @{}
        }
    }

    function Get-OsEditionAndBuild {
        param([string]$Computer = $env:COMPUTERNAME)

        # Return only raw values from the target; do NO formatting here.
        $script = {
            $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
            [PSCustomObject]@{
                DisplayVersion   = $cv.DisplayVersion
                CurrentBuild     = [int]$cv.CurrentBuild
                UBR              = [int]$cv.UBR
                EditionID        = $cv.EditionID
                ProductName      = $cv.ProductName
                InstallationType = $cv.InstallationType
                Caption          = (Get-CimInstance Win32_OperatingSystem).Caption
            }
        }

        if ($Computer -eq $env:COMPUTERNAME) {
            & $script
        } else {
            Invoke-Command -ComputerName $Computer -ScriptBlock $script -ErrorAction Stop
        }
    }

    function Make-FriendlyOs {
        param(
            [Parameter(Mandatory)] $Raw  # object returned by Get-OsEditionAndBuild
        )
        $buildMajor = [int]$Raw.CurrentBuild
        $isServer   = ($Raw.InstallationType -like "*Server*")
        $family =
            if ($isServer) {
                if ($buildMajor -ge 26100) { "Windows Server 2025" } else { $Raw.Caption }
            } else {
                if ($buildMajor -ge 22000) { "Windows 11" } else { "Windows 10" }
            }

        $editionFriendly = $Raw.EditionID
        if ($EditionMap.ContainsKey($editionFriendly)) { $editionFriendly = $EditionMap[$editionFriendly] }

        $osDisplay = $family
        if ($editionFriendly)   { $osDisplay += " $editionFriendly" }
        if ($Raw.DisplayVersion){ $osDisplay += " $($Raw.DisplayVersion)" }

        [PSCustomObject]@{
            OSDisplay      = $osDisplay
            Family         = $family
            Edition        = $editionFriendly
            DisplayVersion = $Raw.DisplayVersion
            BuildMajor     = $buildMajor
            BuildFull      = ("{0}.{1}" -f $Raw.CurrentBuild, [int]$Raw.UBR)
            IsServer       = $isServer
            Caption        = $Raw.Caption
            ProductName    = $Raw.ProductName
            EditionID      = $Raw.EditionID
        }
    }

    function Get-ProductKey {
        param([Parameter(Mandatory)] $OsInfo)
        if ($OsInfo.IsServer) {
            if ($OsInfo.BuildMajor -ge 26100) { return "server_2025" }
        } else {
            # Treat 25H2 (build 262xx) and newer as >= 24H2 floor
            if ( ($OsInfo.BuildMajor -ge 26100) -or ($OsInfo.DisplayVersion -eq "24H2") -or ($OsInfo.DisplayVersion -eq "25H2") ) { return "win11_24H2" }
            if ( ($OsInfo.BuildMajor -ge 22621 -and $OsInfo.BuildMajor -lt 26100) -or ($OsInfo.DisplayVersion -eq "23H2") ) { return "win11_23H2" }
        }
        return $null
    }

    function Test-BuildFixed {
        param(
            [Parameter(Mandatory)][string]$BuildFull,  # "26100.5722"
            [Parameter(Mandatory)][string]$MinFixed    # "26100.4946"
        )
        $a = $BuildFull.Split('.') | ForEach-Object {[int]$_}
        $b = $MinFixed.Split('.') | ForEach-Object {[int]$_}
        if ($a[0] -gt $b[0]) { return $true }
        if ($a[0] -lt $b[0]) { return $false }
        return ($a[1] -ge $b[1])
    }

    function Get-GdiPlusVersions {
        param([Parameter(Mandatory)][string]$Computer)
        $paths = @(
            "C:\Windows\System32\gdiplus.dll",
            "C:\Windows\SysWOW64\gdiplus.dll"
        )
        $versions = @()
        foreach ($p in $paths) {
            try {
                $script = {
                    param($path)
                    if (Test-Path -LiteralPath $path) {
                        $fv = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($path)
                        [PSCustomObject]@{
                            Path           = $path
                            FileVersion    = $fv.FileVersion
                            ProductVersion = $fv.ProductVersion
                            LastWriteTime  = (Get-Item -LiteralPath $path).LastWriteTimeUtc
                        }
                    }
                }
                if ($Computer -eq $env:COMPUTERNAME) {
                    $res = & $script $p
                } else {
                    $res = Invoke-Command -ComputerName $Computer -ScriptBlock $script -ArgumentList $p -ErrorAction Stop
                }
                if ($res) { $versions += $res }
            } catch { }
        }
        return ,$versions
    }

    function Get-InstalledKbs {
        param([string]$Computer)
        try {
            if ($Computer -eq $env:COMPUTERNAME) {
                return @(Get-HotFix | Select-Object -ExpandProperty HotFixID | Sort-Object -Unique)
            } else {
                return @(Invoke-Command -ComputerName $Computer -ScriptBlock { Get-HotFix | Select-Object -ExpandProperty HotFixID } -ErrorAction Stop | Sort-Object -Unique)
            }
        } catch {
            return @()
        }
    }

    function Get-ExpectedKbsForOs {
        param(
            [Parameter(Mandatory)][string]$OsDisplay,  # e.g., "Windows 11 Pro 25H2"
            [hashtable]$MsrcMap,
            [hashtable]$FallbackMap
        )
        # Try a normalized key like "Windows 11, version 25H2" to match fallback keys
        $norm = $null
        if ($OsDisplay -match 'Windows\s+(\d+)\s.*\s(2\dH2)') {
            $norm = "Windows $($Matches[1]), version $($Matches[2])"
        }

        if ($MsrcMap.Keys.Count -gt 0) {
            # Use OSDisplay first, then normalized fallback
            $match = $MsrcMap.Keys | Where-Object { $OsDisplay -like "*$_*" } | Select-Object -First 1
            if (-not $match -and $norm) {
                $match = $MsrcMap.Keys | Where-Object { $norm -like "*$_*" } | Select-Object -First 1
            }
            if ($match) { return @($MsrcMap[$match].ToArray() | Sort-Object -Unique) }
        }

        if ($FallbackMap) {
            if ($norm -and $FallbackMap.ContainsKey($norm)) { return $FallbackMap[$norm] }
            # Try common keys explicitly
            $keys = @("Windows 11, version 25H2","Windows 11, version 24H2","Windows 11, version 23H2","Windows Server 2025")
            foreach ($k in $keys) {
                if ($FallbackMap.ContainsKey($k) -and ($OsDisplay -like "*$k*")) { return $FallbackMap[$k] }
            }
        }
        return @()
    }

    # Pull CVE->KB map from MSRC, unless explicitly skipped
    $msrcMap = @{}
    if ($UseMsrcApi -and -not $SkipKbCheck) {
        $msrcMap = Get-CveKbMapFromMsrc -CveId $CveId -TimeoutSec $ApiTimeoutSec -ApiKey $MsrcApiKey
    }

    $all = New-Object System.Collections.Generic.List[object]
}

process {
    foreach ($c in $ComputerName) {
        $status = "Unknown"
        $notes  = New-Object System.Collections.Generic.List[string]

        # --- OS info (raw then friendly) ---
        try {
            $rawOs  = Get-OsEditionAndBuild -Computer $c
            $osInfo = Make-FriendlyOs -Raw $rawOs
        } catch {
            Write-Warning "[$c] Failed to read OS information: $_"
            $osInfo = [PSCustomObject]@{
                OSDisplay="(unknown)"; Family=$null; Edition=$null; DisplayVersion=$null;
                BuildMajor=0; BuildFull="0.0"; IsServer=$false; Caption=$null; ProductName=$null; EditionID=$null
            }
        }

        $prodKey = Get-ProductKey -OsInfo $osInfo

        # --- Build-floor (preferred) ---
        if ($prodKey -and $FixedBuilds.ContainsKey($prodKey)) {
            $minFixed = $FixedBuilds[$prodKey]
            if (Test-BuildFixed -BuildFull $osInfo.BuildFull -MinFixed $minFixed) {
                $status = "Patched (Build >= fixed)"
                $notes.Add("Build $($osInfo.BuildFull) >= fixed floor $minFixed for $prodKey")
            } else {
                $notes.Add("Build $($osInfo.BuildFull) < fixed floor $minFixed for $prodKey")
            }
        } else {
            $notes.Add("No build floor known for this SKU; relying on KB/file checks.")
        }

        # --- KB presence (secondary) ---
        $expectedKbs = @()
        $installedKbs = @()

        if (-not $SkipKbCheck) {
            try {
                $expectedKbs = Get-ExpectedKbsForOs -OsDisplay $osInfo.OSDisplay -MsrcMap $msrcMap -FallbackMap $FallbackKbMap
                $installedKbs = Get-InstalledKbs -Computer $c
            } catch { }

            if ($status -eq "Unknown") {
                if ($expectedKbs.Count -eq 0) {
                    $status = "Unknown"
                    $notes.Add("No KB mapping found for OS.")
                } elseif ( @($expectedKbs | Where-Object { $_ -notin $installedKbs }).Count -eq 0 ) {
                    $status = "Patched (KB present)"
                } else {
                    $status = "Potentially Vulnerable (KB missing)"
                    $notes.Add("Expected KB(s) not found: " + (($expectedKbs | Where-Object { $_ -notin $installedKbs }) -join ', '))
                }
            }
        } else {
            $notes.Add("KB check skipped by operator.")
        }

        # --- GDI+ file versions (context) ---
        $gdiVersions = @()
        if (-not $SkipFileCheck) {
            try { $gdiVersions = Get-GdiPlusVersions -Computer $c } catch { }
            if ($gdiVersions.Count -gt 0) {
                $notes.Add("gdiplus.dll: " + ( ($gdiVersions | ForEach-Object { "$($_.Path)=$($_.FileVersion)" }) -join '; ' ))
            } else {
                $notes.Add("gdiplus.dll not found/readable.")
            }
        } else {
            $notes.Add("File check skipped by operator.")
        }

        # Result object
        $obj = [PSCustomObject]@{
            ComputerName    = $c
            OS              = $osInfo.OSDisplay
            Build           = $osInfo.BuildFull
            KBsExpected     = $expectedKbs -join ", "
            KBsInstalled    = $installedKbs -join ", "
            GdiPlusVersions = $gdiVersions
            Status          = $status
            Notes           = ($notes -join " | ")

            # raw fields for audit
            Raw_ProductName = $osInfo.ProductName
            Raw_Caption     = $osInfo.Caption
            Raw_DisplayVer  = $osInfo.DisplayVersion
            Raw_EditionID   = $osInfo.EditionID
        }

        [void]$all.Add($obj)
    }
}

end {
    if ($all.Count -gt 0) {
        $all | Format-Table -AutoSize
        if ($CsvPath) {
            try {
                $all | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
                Write-Host "Results written to: $CsvPath"
            } catch {
                Write-Warning "Failed to write CSV to '$CsvPath': $_"
            }
        }
        $all
    }
}


