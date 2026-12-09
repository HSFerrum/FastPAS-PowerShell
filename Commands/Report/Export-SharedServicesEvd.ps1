[CmdletBinding(SupportsShouldProcess = $true)]
param($Context, [hashtable]$Arguments = @{}, [string]$OutputPath, [switch]$NonInteractive, [switch]$Force)

$pattern = [string]$Arguments['SafeNameRegex']
$filter = $null
if (-not [string]::IsNullOrWhiteSpace($pattern)) {
    try { $filter = [regex]::new($pattern, 'IgnoreCase,CultureInvariant', [TimeSpan]::FromMilliseconds(250)) }
    catch { throw "SafeNameRegex is not a valid .NET regular expression: $($_.Exception.GetBaseException().Message)" }
}
$runId = [DateTime]::UtcNow.ToString('yyyyMMdd_HHmmss_fff') + '_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$runPath = Join-Path (Get-FastPASOutputDirectory $OutputPath) "shared_services_evd/$runId"
$null = New-Item -ItemType Directory -Path $runPath -Force -WhatIf:$false
$encoding = [Text.UTF8Encoding]::new($false)
$manifest = [Collections.Generic.List[object]]::new()
$tables = [ordered]@{}

function Test-EvdSafeScope {
    param([string]$Name)
    if (-not $filter) { return $true }
    try { return ($Name -and $filter.IsMatch($Name)) }
    catch [Text.RegularExpressions.RegexMatchTimeoutException] { throw 'SafeNameRegex timed out. Simplify the pattern and rerun the export.' }
}

function Read-EvdCollection {
    param([string]$Path, [string[]]$Names, [hashtable]$Query = @{}, [int]$Limit = 500)
    try {
        $items = @(Get-FastPASPagedItems -Context $Context -Path $Path -CollectionNames $Names -Query $Query -Limit $Limit -RequireComplete)
        return @{ Items = $items; Issue = '' }
    }
    catch {
        $code = [regex]::Match($_.Exception.Message, 'HTTP\s+(\d{3})').Groups[1].Value
        $reason = if ($code) { "HTTP $code" } else { 'request or pagination failed' }
        return @{ Items = @(); Issue = "$Path ($reason)" }
    }
}

function ConvertTo-EvdRow {
    param($Item, [Collections.IDictionary]$Map)
    $row = [ordered]@{}
    foreach ($column in $Map.Keys) { $row[$column] = Get-FastPASObjectString $Item @($Map[$column]) }
    return [pscustomobject]$row
}

function Write-EvdDataset {
    param(
        [string]$Name, [string]$Source, [string[]]$Columns, [object[]]$Rows, [string]$Status, [string]$Detail,
        [scriptblock]$Collect
    )
    $file = "$Name.csv"
    $writer = [IO.StreamWriter]::new((Join-Path $runPath $file), $false, $encoding)
    $rowCount = 0
    try {
        $writer.NewLine = "`n"
        $writer.WriteLine('"' + ($Columns -join '","') + '"')
        & { if ($Collect) { & $Collect } else { $Rows } } |
            Select-Object -Property $Columns | ConvertTo-Csv -NoTypeInformation | Select-Object -Skip 1 |
            ForEach-Object { $writer.WriteLine($_); $rowCount++ }
    }
    finally { $writer.Dispose() }
    $tables[$Name] = @{ Columns = $Columns; Count = $rowCount }
    $manifest.Add([pscustomobject]@{ Dataset = $Name; File = $file; Source = $Source; Status = $Status; Rows = $rowCount; Detail = $Detail })
}

$expected = @(
    'Safes','Owners','Files','ObjectProperties','Users','Groups','GroupMembers','Requests','Confirmations',
    'Log','Events','MasterPolicySettings','LocationsList','Italogfile','Platforms','SessionRecordings'
)
$runError = ''
$safeCount = 0
$accountCount = 0
try {
    $safeMap = [ordered]@{
        SafeId = 'safeNumber'; SafeUrlId = 'safeUrlId'; SafeName = 'safeName'; Description = 'description'
        ManagingCPM = 'managingCPM'; RetentionDays = 'numberOfDaysRetention'; RetainedVersions = 'numberOfVersionsRetention'
        OLACEnabled = 'olacEnabled'; CreatedAt = 'creationTime'; LastModifiedAt = 'lastModificationTime'
    }
    $safes = Read-EvdCollection 'Safes' @('value', 'Safes')
    $safeRows = @(foreach ($safe in $safes.Items) {
        if (Test-EvdSafeScope (Get-FastPASObjectString $safe @('safeName'))) { ConvertTo-EvdRow $safe $safeMap }
    })
    $safeCount = $safeRows.Count
    $safeStatus = if ($safes.Issue) { 'Unavailable' } else { 'Exported' }
    Write-EvdDataset 'Safes' 'Safes' @($safeMap.Keys) $safeRows $safeStatus $safes.Issue

    $ownerIssues = [Collections.Generic.List[string]]::new()
    if ($safes.Issue) { $ownerIssues.Add($safes.Issue) }
    $permissions = Get-FastPASPermissionColumnMap
    $ownerColumns = @('SafeId', 'SafeUrlId', 'SafeName', 'MemberId', 'MemberName', 'MemberType', 'Directory', 'ExpiresAt') + @($permissions.Keys)
    $ownerRows = @(foreach ($safe in $safeRows) {
        $identifier = if ($safe.SafeUrlId) { $safe.SafeUrlId } else { $safe.SafeName }
        if (-not $identifier) { $ownerIssues.Add('A safe had no usable identifier.'); continue }
        $members = Read-EvdCollection "Safes/$([uri]::EscapeDataString($identifier))/Members" @('value', 'Members')
        if ($members.Issue) { $ownerIssues.Add($members.Issue); continue }
        foreach ($member in $members.Items) {
            $row = [ordered]@{ SafeId = $safe.SafeId; SafeUrlId = $safe.SafeUrlId; SafeName = $safe.SafeName }
            $row.MemberId = Get-FastPASObjectString $member @('memberId', 'id')
            $row.MemberName = Get-FastPASObjectString $member @('memberName', 'userName')
            $row.MemberType = Get-FastPASObjectString $member @('memberType')
            $row.Directory = Get-FastPASObjectString $member @('searchIn', 'memberLocation')
            $row.ExpiresAt = Get-FastPASObjectString $member @('membershipExpirationDate')
            $values = Get-FastPASPropertyValue $member @('permissions')
            foreach ($key in $permissions.Keys) { $row[$key] = Get-FastPASObjectString $values @($permissions[$key]) }
            [pscustomobject]$row
        }
    })
    $ownerStatus = if ($safes.Issue) { 'Unavailable' } elseif ($ownerIssues.Count) { 'Partial' } else { 'Exported' }
    Write-EvdDataset 'Owners' 'Safe members' $ownerColumns $ownerRows $ownerStatus ($ownerIssues -join '; ')

    $accountMap = [ordered]@{
        AccountId = 'id'; SafeName = 'safeName'; AccountName = 'name'; Address = 'address'; UserName = 'userName'
        PlatformId = 'platformId'; SecretType = 'secretType'; CreatedAt = 'createdTime'
    }
    $accounts = Read-EvdCollection 'Accounts' @('value', 'Accounts')
    $selectedAccounts = @($accounts.Items | Where-Object { Test-EvdSafeScope (Get-FastPASObjectString $_ @('safeName')) })
    $fileRows = @(foreach ($account in $selectedAccounts) {
        $row = ConvertTo-EvdRow $account $accountMap
        $management = Get-FastPASPropertyValue $account @('secretManagement')
        $row | Add-Member NoteProperty ManagementStatus (Get-FastPASObjectString $management @('status'))
        $row | Add-Member NoteProperty AutomaticManagementEnabled (Get-FastPASObjectString $management @('automaticManagementEnabled'))
        $row | Add-Member NoteProperty LastModifiedTime (Get-FastPASObjectString $management @('lastModifiedTime'))
        $row
    })
    $accountCount = $fileRows.Count
    $accountStatus = if ($accounts.Issue) { 'Unavailable' } else { 'Exported' }
    $fileColumns = @($accountMap.Keys) + @('ManagementStatus', 'AutomaticManagementEnabled', 'LastModifiedTime')
    Write-EvdDataset 'Files' 'Accounts metadata' $fileColumns $fileRows $accountStatus "$($accounts.Issue) Cloud account objects only."
    $invalidPropertyBags = 0
    $propertyRows = @(foreach ($account in $selectedAccounts) {
        $properties = $null
        if ($account -is [Collections.IDictionary]) {
            $properties = $account['platformAccountProperties']
        }
        else {
            $property = $account.PSObject.Properties['platformAccountProperties']
            if ($property) { $properties = $property.Value }
        }
        if ($null -eq $properties) { continue }
        $entries = if ($properties -is [Collections.IDictionary]) {
            foreach ($entry in $properties.GetEnumerator()) {
                [pscustomobject]@{ Name = [string]$entry.Key; Value = $entry.Value }
            }
        }
        elseif ($properties -is [Management.Automation.PSCustomObject]) {
            $properties.PSObject.Properties
        }
        else {
            $invalidPropertyBags++
            continue
        }
        foreach ($entry in @($entries)) {
            if ($null -eq $entry) { continue }
            $key = $entry.Name
            if ($key -match '(?i)password|passwd|secret|private.?key|token|credential|passphrase') { continue }
            $value = $entry.Value
            if ($null -eq $value -or $value -is [string] -or $value -is [ValueType]) {
                [pscustomobject]@{
                    AccountId = Get-FastPASObjectString $account @('id')
                    SafeName = Get-FastPASObjectString $account @('safeName')
                    PropertyName = $key
                    PropertyValue = $value
                }
            }
        }
    })
    $propertyStatus = if ($accountStatus -eq 'Exported' -and $invalidPropertyBags) { 'Partial' } else { $accountStatus }
    $propertyDetail = "$($accounts.Issue) Scalar platform properties only. Credential-like property names are excluded."
    if ($invalidPropertyBags) { $propertyDetail += " Skipped $invalidPropertyBags account property bag(s) with an unexpected format." }
    Write-EvdDataset 'ObjectProperties' 'Account platform properties' @('AccountId','SafeName','PropertyName','PropertyValue') $propertyRows $propertyStatus $propertyDetail

    $userMap = [ordered]@{ UserId = @('id','userId'); UserName = 'userName'; UserType = 'userType'; Source = 'source'; Enabled = 'enableUser' }
    $users = Read-EvdCollection 'Users' @('value', 'Users')
    $userRows = @(foreach ($user in $users.Items) { ConvertTo-EvdRow $user $userMap })
    $userStatus = if ($users.Issue) { 'Unavailable' } else { 'Exported' }
    Write-EvdDataset 'Users' 'PAM Users' @($userMap.Keys) $userRows $userStatus "$($users.Issue) PAM-visible users. Identity directory coverage can differ."

    $groupMap = [ordered]@{ GroupId = @('id','groupId'); GroupName = @('groupName','name'); GroupType = 'groupType'; Description = 'description' }
    $groups = Read-EvdCollection 'UserGroups' @('value','Groups','UserGroups') @{ includeMembers = 'true' }
    $groupRows = @(foreach ($group in $groups.Items) { ConvertTo-EvdRow $group $groupMap })
    $groupStatus = if ($groups.Issue) { 'Unavailable' } else { 'Exported' }
    Write-EvdDataset 'Groups' 'PAM UserGroups' @($groupMap.Keys) $groupRows $groupStatus "$($groups.Issue) PAM-visible groups."
    $membershipGaps = 0
    $groupMemberRows = @(foreach ($group in $groups.Items) {
        $memberProperty = $group.PSObject.Properties['members']
        if (-not $memberProperty -or $null -eq $memberProperty.Value) { $membershipGaps++; continue }
        foreach ($member in @($memberProperty.Value)) {
            [pscustomobject]@{
                GroupId = Get-FastPASObjectString $group @('id','groupId')
                GroupName = Get-FastPASObjectString $group @('groupName','name')
                MemberId = Get-FastPASObjectString $member @('id','memberId','userId')
                MemberName = if ($member -is [string]) { $member } else { Get-FastPASObjectString $member @('memberName','userName','name') }
                MemberType = Get-FastPASObjectString $member @('memberType','type')
            }
        }
    })
    $membershipStatus = if ($groups.Issue) { 'Unavailable' } elseif ($membershipGaps) { 'Partial' } else { 'Exported' }
    Write-EvdDataset 'GroupMembers' 'PAM UserGroups members' @('GroupId','GroupName','MemberId','MemberName','MemberType') $groupMemberRows $membershipStatus `
        "$($groups.Issue) $membershipGaps group(s) omitted a members collection. Direct membership only."

    $requestRows = [Collections.Generic.List[object]]::new()
    $confirmationRows = [Collections.Generic.List[object]]::new()
    $requestIssues = [Collections.Generic.List[string]]::new()
    $successfulQueues = 0
    foreach ($queue in 'IncomingRequests','MyRequests') {
        $requests = Read-EvdCollection $queue @('value','Requests',$queue) @{ onlyWaiting = 'false' }
        if ($requests.Issue) { $requestIssues.Add($requests.Issue); continue }
        $successfulQueues++
        foreach ($request in $requests.Items) {
            $account = Get-FastPASPropertyValue $request @('AccountDetails','account')
            $safeName = Get-FastPASObjectString $account @('safeName') (Get-FastPASObjectString $request @('safeName'))
            if (-not (Test-EvdSafeScope $safeName)) { continue }
            $requestId = Get-FastPASObjectString $request @('requestId','id')
            $requestRows.Add([pscustomobject]@{
                Queue = $queue; RequestId = $requestId; SafeName = $safeName
                AccountId = Get-FastPASObjectString $account @('accountId','id')
                Requestor = Get-FastPASObjectString $request @('userName','requestor')
                Status = Get-FastPASObjectString $request @('status')
                FromDate = Get-FastPASObjectString $request @('fromDate')
                ToDate = Get-FastPASObjectString $request @('toDate')
            })
            foreach ($decision in @(Get-FastPASPropertyValue $request @('confirmations'))) {
                if ($null -eq $decision) { continue }
                $confirmationRows.Add([pscustomobject]@{
                    Queue = $queue; RequestId = $requestId; SafeName = $safeName
                    UserName = Get-FastPASObjectString $decision @('userName','confirmedBy')
                    Status = Get-FastPASObjectString $decision @('status','decision')
                    DecisionTime = Get-FastPASObjectString $decision @('confirmationDate','date')
                })
            }
        }
    }
    $requestStatus = if (-not $successfulQueues) { 'Unavailable' } elseif ($requestIssues.Count) { 'Partial' } else { 'Exported' }
    Write-EvdDataset 'Requests' 'PAM request queues' @('Queue','RequestId','SafeName','AccountId','Requestor','Status','FromDate','ToDate') `
        @($requestRows) $requestStatus "$($requestIssues -join '; ') Only requests visible in these queues are included."
    $confirmationStatus = if (-not $successfulQueues) { 'Unavailable' } else { 'Partial' }
    Write-EvdDataset 'Confirmations' 'Embedded request decisions' @('Queue','RequestId','SafeName','UserName','Status','DecisionTime') `
        @($confirmationRows) $confirmationStatus 'Only explicit decisions embedded in returned requests are included. Full history is not available from these queues.'

    & (Join-Path $PSScriptRoot '../../tools/Collect-FastPASEvdExtended.ps1')
}
catch {
    $runError = "Collection stopped at line $($_.InvocationInfo.ScriptLineNumber) ($($_.FullyQualifiedErrorId))."
}
foreach ($name in $expected) {
    if ($name -notin @($manifest | ForEach-Object Dataset)) {
        $manifest.Add([pscustomobject]@{ Dataset = $name; File = ''; Source = ''; Status = 'Interrupted'; Rows = 0; Detail = $runError })
    }
}

$manifestPath = Join-Path $runPath 'manifest.json'
$datasetRows = @($manifest)
Write-EvdDataset 'Coverage' 'FastPAS' @('Dataset','File','Source','Status','Rows','Detail') $datasetRows 'Exported' ''
$metadata = [ordered]@{
    SchemaVersion = 1; RunId = $runId; GeneratedAtUtc = [DateTime]::UtcNow.ToString('o')
    Profile = Get-FastPASObjectString $Context.Profile @('Name')
    Tenant = Get-FastPASObjectString $Context.Profile @('Subdomain')
    SafeNameRegex = $pattern
    RunError = $runError
    Datasets = $datasetRows
}
[IO.File]::WriteAllText($manifestPath, ($metadata | ConvertTo-Json -Depth 8), $encoding)

$sqlPath = Join-Path $runPath 'Load-SqlServer.sql'
& (Join-Path $PSScriptRoot '../../tools/Write-FastPASEvdSql.ps1') -Path $sqlPath -RunId $runId -Tables $tables
$warningRows = @($datasetRows | Where-Object Status -In 'Partial','Unavailable','Interrupted')
$success = -not $runError -and -not $safes.Issue -and -not $accounts.Issue
$summary = "Shared Services EVD exported $safeCount safes and $accountCount accounts to $runPath"
if ($runError) { $summary += ". $runError See Coverage.csv for the completed datasets." }
$warnings = @($warningRows | ForEach-Object { "$($_.Dataset) [$($_.Status)] $($_.Detail)" })
New-FastPASResult -Success $success -Summary $summary -Data $datasetRows -Warnings $warnings -Artifacts @($runPath, $manifestPath, $sqlPath)
