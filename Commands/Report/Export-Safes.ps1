[CmdletBinding(SupportsShouldProcess = $true)]
param($Context, [hashtable]$Arguments = @{}, [string]$OutputPath, [switch]$NonInteractive, [switch]$Force)
$pattern = [string]$Arguments['SafeNameRegex']
$safeNameRegex = $null
if (-not [string]::IsNullOrWhiteSpace($pattern)) {
    try {
        $options = [Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [Text.RegularExpressions.RegexOptions]::CultureInvariant
        $safeNameRegex = [regex]::new($pattern, $options, [TimeSpan]::FromMilliseconds(250))
    }
    catch {
        throw "SafeNameRegex is not a valid .NET regular expression: $($_.Exception.GetBaseException().Message)"
    }
}
$query = @{};
if ($Arguments['Search']) { $query.search = [string]$Arguments['Search'] }
$safes = @(Get-FastPASPagedItems -Context $Context -Path 'Safes' -Query $query -CollectionNames @('value', 'Safes'))
if ($safeNameRegex) {
    $safes = @(foreach ($safe in $safes) {
        $name = Get-FastPASObjectString $safe @('safeName', 'SafeName')
        try {
            if ($name -and $safeNameRegex.IsMatch($name)) { $safe }
        }
        catch [Text.RegularExpressions.RegexMatchTimeoutException] {
            throw 'SafeNameRegex took too long to match. Simplify the pattern and run the report again.'
        }
    })
}
$rows = @($safes | ForEach-Object { [pscustomobject]@{
            SafeName = Get-FastPASObjectString $_ @('safeName', 'SafeName');
            SafeUrlId = Get-FastPASObjectString $_ @('safeUrlId', 'SafeUrlId')
            Description = Get-FastPASObjectString $_ @('description', 'Description');
            ManagingCPM = Get-FastPASObjectString $_ @('managingCPM', 'ManagingCPM')
            NumberOfVersionsRetention = Get-FastPASPropertyValue $_ @('numberOfVersionsRetention', 'NumberOfVersionsRetention')
            NumberOfDaysRetention = Get-FastPASPropertyValue $_ @('numberOfDaysRetention', 'NumberOfDaysRetention');
            Creator = Get-FastPASObjectString $_ @('creator', 'Creator')
        } } | Sort-Object SafeName)
$csv = Export-FastPASCsv $rows $OutputPath 'safe_inventory';
$html = Export-FastPASHtmlDashboard $rows $OutputPath 'safe_inventory' 'FastPAS Safe Inventory' @{Safes = $rows.Count;
    ManagingCPMs = @($rows | ForEach-Object { Get-FastPASObjectString $_ @('ManagingCPM') } | Where-Object { $_ } | Sort-Object -Unique).Count
}
New-FastPASResult -Success $true -Summary "Exported $($rows.Count) safe(s)." -Data $rows -Artifacts @($csv, $html)
