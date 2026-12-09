# Runs inside the Shared Services EVD report and uses its export context.
$platformMap = [ordered]@{
    PlatformId = @('PlatformID','ID'); PlatformName = @('Name','PolicyName')
    PlatformType = @('PlatformType','Type'); Active = @('Active','Enabled'); Description = 'Description'
}
$platforms = Read-EvdCollection 'Platforms/Targets' @('value','Platforms','TargetPlatforms') -Limit 100
$platformRows = @(foreach ($platform in $platforms.Items) { ConvertTo-EvdRow $platform $platformMap })
$status = if ($platforms.Issue) { 'Unavailable' } else { 'Exported' }
Write-EvdDataset 'Platforms' 'Target platforms' @($platformMap.Keys) $platformRows $status $platforms.Issue

$masterRows = @()
$masterDetail = 'SRS rotation and verification defaults. Legacy Master Policy rules and exceptions may differ.'
try {
    # SRS is a root API on both URL styles. Use the active tenant origin.
    $policy = Invoke-FastPASApiRequest -Context $Context -Method GET -Path '/api/platforms/master-rotation-policy'
    if ($policy -isnot [Management.Automation.PSCustomObject] -and $policy -isnot [Collections.IDictionary]) {
        throw 'Unexpected Master Policy response shape.'
    }
    $settingJson = Protect-FastPASAuditValue $policy | ConvertTo-Json -Depth 30 -Compress
    $masterRows = @([pscustomobject]@{ Scope = 'Master'; Policy = 'SrsRotation'; SettingsJson = $settingJson })
}
catch {
    $code = [regex]::Match($_.Exception.Message, 'HTTP\s+(\d{3})').Groups[1].Value
    $reason = if ($code) { "HTTP $code" } else { 'request failed or unsupported response' }
    $masterDetail += " SRS endpoint unavailable ($reason)."
}
$status = if ($masterRows.Count) { 'Partial' } else { 'Unavailable' }
Write-EvdDataset 'MasterPolicySettings' 'SRS Master Rotation Policy' @('Scope','Policy','SettingsJson') $masterRows $status $masterDetail

$activityMap = [ordered]@{ Date = 'Date'; UserName = 'User'; Action = 'Action'; ActionId = 'ActionID'; ClientId = 'ClientID'; Alert = 'Alert' }
$activityColumns = @('AccountId','SafeName') + @($activityMap.Keys)
$activityState = @{ Successful = 0; Failed = 0; Missing = 0; FirstError = '' }
Write-EvdDataset -Name 'Log' -Source 'Account activities' -Columns $activityColumns -Status 'Partial' -Collect {
    $index = 0
    foreach ($account in $fileRows) {
        $index++
        if (($index - 1) % 25 -eq 0) {
            Write-Progress -Activity 'Shared Services EVD account activity' -Status "$index of $($fileRows.Count) accounts"
        }
        if (-not $account.AccountId) { $activityState.Missing++; continue }
        try {
            $activityPath = "Accounts/$([uri]::EscapeDataString($account.AccountId))/Activities/"
            $response = Invoke-FastPASApiRequest -Context $Context -Method GET -Path $activityPath
            $collection = if ($null -ne $response) { $response.PSObject.Properties['Activities'] }
            if (-not $collection -or $collection.Value -isnot [array]) { throw 'Unexpected activity response shape.' }
            $activityState.Successful++
            foreach ($activity in $collection.Value) {
                $row = ConvertTo-EvdRow $activity $activityMap
                $row | Add-Member NoteProperty AccountId $account.AccountId
                $row | Add-Member NoteProperty SafeName $account.SafeName
                $row
            }
        }
        catch {
            $activityState.Failed++
            if (-not $activityState.FirstError) {
                $code = [regex]::Match($_.Exception.Message, 'HTTP\s+(\d{3})').Groups[1].Value
                $activityState.FirstError = if ($code) { "HTTP $code" } else { 'request failed or unsupported response' }
            }
        }
    }
    Write-Progress -Activity 'Shared Services EVD account activity' -Completed
}
$log = $manifest[$manifest.Count - 1]
if ($accounts.Issue -or ($activityState.Failed -and -not $activityState.Successful)) { $log.Status = 'Unavailable' }
$log.Detail = "Account activity only. $($activityState.Successful) account(s) read, $($activityState.Failed) failed, $($activityState.Missing) missing IDs."
if ($activityState.FirstError) { $log.Detail += " First failure: $($activityState.FirstError)." }

$recordingsMap = [ordered]@{
    RecordingId = @('RecordingID','Id'); SafeName = @('SafeName','Safe'); AccountName = @('AccountName','Account')
    UserName = @('User','UserName'); StartedAt = @('PSMStartTime','StartTime'); EndedAt = @('PSMEndTime','EndTime')
    ConnectionComponentId = @('ConnectionComponentID','ConnectionComponent'); Status = @('Status','SessionStatus')
}
$recordings = Read-EvdCollection 'Recordings' @('value','Recordings') -Limit 100
$recordingRows = @(foreach ($recording in $recordings.Items) {
    $row = ConvertTo-EvdRow $recording $recordingsMap
    if (Test-EvdSafeScope $row.SafeName) { $row }
})
$status = if ($recordings.Issue) { 'Unavailable' } else { 'Exported' }
Write-EvdDataset 'SessionRecordings' 'PSM recording metadata' @($recordingsMap.Keys) $recordingRows $status $recordings.Issue

$eventMap = [ordered]@{
    EventId = @('uuid','eventId'); Timestamp = 'timestamp'; Service = @('serviceName','service_name')
    AuditCode = @('auditCode','audit_code'); AuditType = @('auditType','audit_type'); Action = 'action'
    UserName = 'username'; UserId = @('userId','user_id'); SafeName = @('safe','safeName')
    AccountName = @('targetAccount','target_account'); SessionId = @('sessionId','session_id')
}
$auditPath = [string]$Arguments['AuditExportPath']
if (-not $auditPath) { $auditPath = $env:FASTPAS_EVD_AUDIT_EXPORT }
$eventRows = @()
$eventStatus = 'NotCollected'
$eventDetail = 'Supply an Audit Service JSON export to include available cloud events.'
if ($auditPath) {
    try {
        $inputEvents = ConvertFrom-FastPASJson (Get-Content -LiteralPath $auditPath -Raw -Encoding UTF8)
        $dataProperty = if ($null -ne $inputEvents) { $inputEvents.PSObject.Properties['data'] }
        if (-not $dataProperty -or $dataProperty.Value -isnot [array]) {
            throw 'The audit export must have an Audit Service data array.'
        }
        $seenEvents = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $unmappedEvents = 0
        $eventRows = @(foreach ($event in $dataProperty.Value) {
            $row = ConvertTo-EvdRow $event $eventMap
            if (-not $row.EventId -or -not $row.Timestamp) { $unmappedEvents++; continue }
            if ((Test-EvdSafeScope $row.SafeName) -and $seenEvents.Add($row.EventId)) { $row }
        })
        $eventStatus = 'Partial'
        $eventDetail = "Rows supplied by the operator's audit export. $unmappedEvents event(s) lacked an ID or timestamp. Cloud audit events differ from legacy Safe events."
    }
    catch {
        $eventStatus = 'Unavailable'
        $eventDetail = 'Could not read the audit export. Verify UTF-8 JSON with an Audit Service data array and access to the file.'
    }
}
Write-EvdDataset 'Events' 'Audit Service export' @($eventMap.Keys) $eventRows $eventStatus $eventDetail

foreach ($entry in @(
    @{ Name = 'LocationsList'; Detail = 'Legacy Vault location hierarchy has no verified cloud API mapping.' }
    @{ Name = 'Italogfile'; Detail = 'The managed Vault server system log has no verified public API mapping.' }
)) {
    $manifest.Add([pscustomobject]@{ Dataset = $entry.Name; File = ''; Source = ''; Status = 'NotCollected'; Rows = 0; Detail = $entry.Detail })
}
