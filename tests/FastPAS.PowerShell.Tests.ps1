$script:ProjectRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $script:ProjectRoot 'FastPAS.PowerShell.psd1') -Force

BeforeAll {
    $script:ProjectRoot = Split-Path -Parent $PSScriptRoot
    $env:FASTPAS_DATA_ROOT = Join-Path $TestDrive 'data'
}

AfterAll {
    Remove-Module FastPAS.PowerShell -Force -ErrorAction SilentlyContinue
    Remove-Item Env:FASTPAS_DATA_ROOT -ErrorAction SilentlyContinue
}

Describe 'FastPAS command catalog' {
    It 'contains unique IDs and existing scripts' {
        $commands = @(Get-FastPASCommand)
        $commands.Count | Should -BeGreaterThan 5
        @($commands.Id | Sort-Object -Unique).Count | Should -Be $commands.Count
        foreach ($command in $commands) { Test-Path (Join-Path $script:ProjectRoot $command.Script) | Should -BeTrue }
    }

    It 'marks every command with a valid risk level' {
        Get-FastPASCommand | ForEach-Object { $_.RiskLevel | Should -BeIn @('Read', 'Write') }
    }

    It 'contains all main-menu sections and the complete original telemetry set' {
        $commands = @(Get-FastPASCommand)
        foreach ($section in 'Telemetry and Reports', 'Bulk Actions', 'Safe Management', 'Account Management', 'Platform Management', 'Troubleshooting and Tools') {
            @($commands | Where-Object { $_.Sections -contains $section }).Count | Should -BeGreaterThan 0
        }
        foreach ($id in 'telemetry.components', 'telemetry.active-users', 'telemetry.account-failures') {
            Get-FastPASCommand -Id $id | Should -Not -BeNullOrEmpty
        }
    }
}

Describe 'FastPAS profiles' {
    BeforeEach {
        Remove-Item -LiteralPath $env:FASTPAS_DATA_ROOT -Recurse -Force -ErrorAction SilentlyContinue
        Mock -ModuleName FastPAS.PowerShell Remove-FastPASLegacyCredential {}
        Mock -ModuleName FastPAS.PowerShell Resolve-FastPASTenant {
            [pscustomobject]@{
                IdentityHost = 'discovered.my.idaptive.app'
                VaultApiBaseUrl = 'https://example.privilegecloud.cyberark.cloud/api'
            }
        }
    }

    It 'stores OAuth profile metadata without requesting or serializing a secret' {
        $profileRecord = New-FastPASProfile -name test -Subdomain example -AuthType oauth -ApplicationId app -ClientId client -SetActive
        $profileRecord.Name | Should -Be 'test'
        $profileRecord.IdentityHost | Should -Be 'discovered.my.idaptive.app'
        $profileRecord.VaultApiBaseUrl | Should -Be 'https://example.privilegecloud.cyberark.cloud/api'
        $raw = Get-Content (Join-Path $env:FASTPAS_DATA_ROOT 'profiles.json') -Raw
        $raw | Should -Not -Match 'SyntheticSecret'
        $raw | Should -Not -Match 'clientSecret'
        (Get-FastPASProfile -Active).Id | Should -Be $profileRecord.Id
    }

    It 'rejects incomplete OAuth profiles' {
        { New-FastPASProfile -name invalid -Subdomain example -AuthType oauth } | Should -Throw
    }

    It 'creates a federated profile without storing a password' {
        $profileRecord = New-FastPASProfile -name federated -Subdomain example -IdentityHost discovered.my.idaptive.app -AuthType federated -Username user@example.invalid
        $profileRecord.AuthType | Should -Be 'federated'
        $profileRecord.PSObject.Properties.Name | Should -Not -Contain 'SecretStored'
    }

    It 'preserves explicit Gen 3 and Gen 2 Privilege Cloud API routes' {
        $gen3 = New-FastPASProfile -Name gen3 -Subdomain example -IdentityHost discovered.my.idaptive.app `
            -VaultApiBaseUrl 'https://example.privilegecloud.cyberark.cloud/api/' -AuthType interactive -Username user@example.invalid
        $gen2 = New-FastPASProfile -Name gen2 -Subdomain legacy -IdentityHost discovered.my.idaptive.app `
            -VaultApiBaseUrl 'https://legacy.privilegecloud.cyberark.cloud/PasswordVault/API/' -AuthType interactive -Username user@example.invalid

        $gen3.VaultApiBaseUrl | Should -Be 'https://example.privilegecloud.cyberark.cloud/api'
        $gen3.PVWAUrl | Should -Be 'https://example.privilegecloud.cyberark.cloud'
        $gen2.VaultApiBaseUrl | Should -Be 'https://legacy.privilegecloud.cyberark.cloud/PasswordVault/API'
        $gen2.PVWAUrl | Should -Be 'https://legacy.privilegecloud.cyberark.cloud/PasswordVault'
    }

    It 'repairs case-only endpoint differences before requesting accounts' {
        $record = New-FastPASProfile -Name caseRepair -Subdomain example -IdentityHost discovered.my.idaptive.app `
            -AuthType oauth -ApplicationId app -ClientId client
        $configPath = Join-Path $env:FASTPAS_DATA_ROOT 'profiles.json'
        $configText = Get-Content $configPath -Raw
        $configText.Replace('cyberark.cloud/api', 'cyberark.cloud/API') | Set-Content $configPath
        Mock -ModuleName FastPAS.PowerShell Invoke-FastPASRawRequest {
            if ($Method -eq 'POST') {
                return [pscustomobject]@{StatusCode = 200; Raw = '{}'; Data = [pscustomobject]@{access_token = 'synthetic-token'; expires_in = 900}}
            }
            if ($Uri -cmatch '/api/(Safes|Accounts)') {
                return [pscustomobject]@{StatusCode = 200; Raw = '{}'; Data = [pscustomobject]@{value = @()}}
            }
            return [pscustomobject]@{StatusCode = 403; Raw = ''; Data = $null}
        }
        $secret = [Security.SecureString]::new()
        foreach ($character in 'SyntheticSecret'.ToCharArray()) { $secret.AppendChar($character) }
        $secret.MakeReadOnly()
        try {
            $session = Connect-FastPAS -ProfileId $record.Id -Secret $secret -NonInteractive
            $session.Profile.VaultApiBaseUrl | Should -BeExactly 'https://example.privilegecloud.cyberark.cloud/api'
            (Get-FastPASProfile -Id $record.Id).VaultApiBaseUrl | Should -BeExactly 'https://example.privilegecloud.cyberark.cloud/api'
            $null = Invoke-FastPASApiRequest -Context $session -Method GET -Path Accounts
            Should -Invoke Invoke-FastPASRawRequest -ModuleName FastPAS.PowerShell -Times 1 -ParameterFilter {
                $Uri -ceq 'https://example.privilegecloud.cyberark.cloud/api/Accounts'
            }
        }
        finally {
            if ($session) { Disconnect-FastPAS $session }
            $secret.Dispose()
        }
    }

    It 'repairs a saved Gen 2 endpoint when the Gen 3 route is detected' {
        $profileRecord = New-FastPASProfile -Name repair -Subdomain example -IdentityHost discovered.my.idaptive.app `
            -VaultApiBaseUrl 'https://example.privilegecloud.cyberark.cloud/PasswordVault/API' `
            -AuthType oauth -ApplicationId app -ClientId client
        Mock -ModuleName FastPAS.PowerShell Invoke-FastPASRawRequest {
            if ($Uri -like '*/PasswordVault/API/Safes?limit=1') {
                return [pscustomobject]@{StatusCode = 404; Raw = ''; Data = $null}
            }
            if ($Uri -like '*/api/Safes?limit=1') {
                return [pscustomobject]@{StatusCode = 200; Raw = '{}'; Data = [pscustomobject]@{value = @()}}
            }
            [pscustomobject]@{
                StatusCode = 200
                Raw = '{}'
                Data = [pscustomobject]@{access_token = 'synthetic-token'; expires_in = 900}
            }
        }
        $runtimeSecret = [Security.SecureString]::new()
        foreach ($character in 'SyntheticSecret'.ToCharArray()) { $runtimeSecret.AppendChar($character) }
        $runtimeSecret.MakeReadOnly()

        $context = Connect-FastPAS -ProfileId $profileRecord.Id -Secret $runtimeSecret -NonInteractive
        $context.Profile.VaultApiBaseUrl | Should -Be 'https://example.privilegecloud.cyberark.cloud/api'
        (Get-FastPASProfile -Id $profileRecord.Id).VaultApiBaseUrl |
            Should -Be 'https://example.privilegecloud.cyberark.cloud/api'
        Disconnect-FastPAS $context
        $runtimeSecret.Dispose()
    }

    It 'writes config and audit files without mutable schema or encoding variables' {
        Remove-Variable -Name ConfigSchemaVersion, Utf8EncodingName -Scope Script -ErrorAction SilentlyContinue
        $profileRecord = New-FastPASProfile -Name stateless -Subdomain example -AuthType interactive -Username user@example.invalid
        $profileRecord.VaultApiBaseUrl | Should -Be 'https://example.privilegecloud.cyberark.cloud/api'
        (Get-Content (Join-Path $env:FASTPAS_DATA_ROOT 'profiles.json') -Raw | ConvertFrom-Json).schemaVersion | Should -Be 3

        $context = [pscustomobject]@{Profile = $profileRecord; CorrelationId = 'stateless-test'}
        & (Get-Module FastPAS.PowerShell) {
            param($AuditContext)
            Write-FastPASAuditEvent -Context $AuditContext -CommandId test -Outcome succeeded -Detail @{}
        } $context
        Test-Path (Join-Path $env:FASTPAS_DATA_ROOT 'logs/operations.jsonl') | Should -BeTrue
    }

    It 'keeps multiple profiles and resolves each by name or ID' {
        $first = New-FastPASProfile -name first -Subdomain example -AuthType interactive -Username first@example.invalid
        $second = New-FastPASProfile -name second -Subdomain example -AuthType interactive -Username second@example.invalid
        @(Get-FastPASProfile).Count | Should -Be 2
        (Get-FastPASProfile -name first).Id | Should -Be $first.Id
        (Get-FastPASProfile -Id $second.Id).Name | Should -Be 'second'
    }

    It 'migrates schema v1 profiles and deletes their legacy credentials' {
        $dataRoot = $env:FASTPAS_DATA_ROOT
        $null = New-Item -ItemType Directory -Path $dataRoot -Force
        '{"schemaVersion":1,"activeProfileId":"old-id","profiles":[{"id":"old-id","name":"old","authType":"interactive","subdomain":"example","username":"user","secretStored":true}]}' | Set-Content (Join-Path $dataRoot 'profiles.json')
        $profileRecord = Get-FastPASProfile -name old
        $profileRecord.PSObject.Properties.Name | Should -Not -Contain 'SecretStored'
        Should -Invoke Remove-FastPASLegacyCredential -ModuleName FastPAS.PowerShell -Times 1 -ParameterFilter { $ProfileId -eq 'old-id' }
        $migrated = Get-Content (Join-Path $dataRoot 'profiles.json') -Raw | ConvertFrom-Json
        $migrated.schemaVersion | Should -Be 3
        $migrated.profiles[0].deploymentType | Should -Be 'ispss'
    }

    It 'creates an on-prem profile from the PVWA URL without storing a password' {
        $profileRecord = New-FastPASProfile -Name onprem -DeploymentType onprem -PVWAUrl 'https://pvwa.example.invalid' -AuthType cyberark -Username vaultuser
        $profileRecord.DeploymentType | Should -Be 'onprem'
        $profileRecord.PVWAUrl | Should -Be 'https://pvwa.example.invalid/PasswordVault'
        $profileRecord.VaultApiBaseUrl | Should -Be 'https://pvwa.example.invalid/PasswordVault/API'
        $profileRecord.PSObject.Properties.Name | Should -Not -Contain 'Password'
    }

    It 'creates a standalone Privilege Cloud profile with direct PVWA authentication' {
        $profileRecord = New-FastPASProfile -Name standalone -DeploymentType standalone -PVWAUrl 'https://tenant.privilegecloud.cyberark.cloud/PasswordVault' -AuthType cyberark -Username clouduser
        $profileRecord.DeploymentType | Should -Be 'standalone'
        $profileRecord.IdentityHost | Should -BeNullOrEmpty
        $profileRecord.VaultApiBaseUrl | Should -Be 'https://tenant.privilegecloud.cyberark.cloud/PasswordVault/API'
    }

    It 'rejects insecure or arbitrary PVWA application URLs' {
        { New-FastPASProfile -Name insecure -DeploymentType onprem -PVWAUrl 'http://pvwa.example.invalid' -AuthType cyberark -Username vaultuser } | Should -Throw '*HTTPS*'
        { New-FastPASProfile -Name wrongpath -DeploymentType onprem -PVWAUrl 'https://pvwa.example.invalid/OtherApp' -AuthType cyberark -Username vaultuser } | Should -Throw '*/PasswordVault*'
        { New-FastPASProfile -Name query -DeploymentType onprem -PVWAUrl 'https://pvwa.example.invalid/PasswordVault?x=1' -AuthType cyberark -Username vaultuser } | Should -Throw '*query*'
        { New-FastPASProfile -Name cloudbypass -DeploymentType standalone -PVWAUrl 'https://cloud.example.invalid' -AuthType cyberark -Username vaultuser -SkipCertificateCheck } | Should -Throw '*on-premises*'
    }

    It 'authenticates directly to the selected PVWA provider and returns a raw-token context' {
        $profileRecord = New-FastPASProfile -Name ldaptest -DeploymentType onprem -PVWAUrl 'https://pvwa.example.invalid' -AuthType ldap -Username directoryuser
        Mock -ModuleName FastPAS.PowerShell Invoke-FastPASRawRequest {
            [pscustomobject]@{StatusCode = 200; Data = 'raw-pvwa-session'; Raw = '"raw-pvwa-session"' }
        }
        $runtimePassword = [Security.SecureString]::new()
        foreach ($character in 'SyntheticPassword'.ToCharArray()) { $runtimePassword.AppendChar($character) }
        $runtimePassword.MakeReadOnly()
        $context = Connect-FastPAS -ProfileId $profileRecord.Id -Secret $runtimePassword -NonInteractive
        $context.DeploymentType | Should -Be 'onprem'
        $context.AuthorizationHeader | Should -Be 'raw-pvwa-session'
        $context.RuntimeSecret | Should -BeOfType ([Security.SecureString])
        Should -Invoke Invoke-FastPASRawRequest -ModuleName FastPAS.PowerShell -Times 1 -ParameterFilter {
            $Method -eq 'POST' -and $Uri -eq 'https://pvwa.example.invalid/PasswordVault/API/Auth/LDAP/Logon' -and
            $Body.username -eq 'directoryuser' -and $Body.password -eq 'SyntheticPassword'
        }
        $context.ExpiresAt = [DateTimeOffset]::UtcNow
        $null = Invoke-FastPASApiRequest -Context $context -Method GET -Path 'Safes'
        Should -Invoke Invoke-FastPASRawRequest -ModuleName FastPAS.PowerShell -Times 2 -ParameterFilter {
            $Uri -eq 'https://pvwa.example.invalid/PasswordVault/API/Auth/LDAP/Logon'
        }
        Should -Invoke Invoke-FastPASRawRequest -ModuleName FastPAS.PowerShell -Times 1 -ParameterFilter {
            $Uri -like 'https://pvwa.example.invalid/PasswordVault/API/Safes*' -and $Headers.Authorization -eq 'raw-pvwa-session'
        }
        Disconnect-FastPAS -Context $context
        $context.RuntimeSecret | Should -BeNullOrEmpty
        $runtimePassword.Dispose()
    }
}

Describe 'ISPSS API generation routing' {
    InModuleScope FastPAS.PowerShell {
        It 'prefers the Gen 3 API route when it exists' {
            Mock Test-FastPASVaultApiEndpoint { $BaseUrl.EndsWith('/api', [StringComparison]::Ordinal) }
            Resolve-FastPASPrivilegeCloudApiBaseUrl -Subdomain example |
                Should -Be 'https://example.privilegecloud.cyberark.cloud/api'
        }

        It 'falls back to the Gen 2 API route when Gen 3 is unavailable' {
            Mock Test-FastPASVaultApiEndpoint { $BaseUrl -match '/PasswordVault/API$' }
            Resolve-FastPASPrivilegeCloudApiBaseUrl -Subdomain example |
                Should -Be 'https://example.privilegecloud.cyberark.cloud/PasswordVault/API'
        }

        It 'keeps the saved route when endpoint probing is blocked' {
            Mock Test-FastPASVaultApiEndpoint { $false }
            Resolve-FastPASPrivilegeCloudApiBaseUrl -Subdomain example `
                -PreferredUrl 'https://example.privilegecloud.cyberark.cloud/PasswordVault/API' |
                Should -Be 'https://example.privilegecloud.cyberark.cloud/PasswordVault/API'
        }

        It 'joins Gen 3 relative API paths without duplicating the API segment' {
            Join-FastPASApiUri -BaseUrl 'https://example.privilegecloud.cyberark.cloud/api' `
                -Path 'API/Safes?offset=500' -Query @{} |
                Should -Be 'https://example.privilegecloud.cyberark.cloud/api/Safes?offset=500'
        }
    }
}

Describe 'FastPAS API client' {
    InModuleScope FastPAS.PowerShell {
        BeforeEach {
            $script:context = [pscustomobject]@{
                Profile = [pscustomobject]@{Id = 'p1';
                    Name = 'test';
                    Subdomain = 'example';
                    VaultApiBaseUrl = 'https://example.invalid/API'
                }
                PlatformToken = 'synthetic-token';
                ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10);
                CorrelationId = 'c1';
                NonInteractive = $true;
                ApiEndpointProbe = @();
                Disconnected = $false
            }
        }

        It 'URL-encodes query values and returns parsed data' {
            Mock Invoke-FastPASRawRequest { param($Method, $Uri) [pscustomobject]@{StatusCode = 200;
                    Uri = $Uri;
                    Data = [pscustomobject]@{value = @() };
                    Raw = '{}'
                } }
            $null = Invoke-FastPASApiRequest -Context $script:context -Method GET -Path Accounts -Query @{search = 'name with spaces' }
            Should -Invoke Invoke-FastPASRawRequest -Times 1 -ParameterFilter { $Uri -match 'search=name%20with%20spaces' }
        }

        It 'uses a raw PVWA session token for non-ISPSS API calls' {
            $script:context | Add-Member NoteProperty AuthorizationHeader 'raw-pvwa-token'
            Mock Invoke-FastPASRawRequest { [pscustomobject]@{StatusCode = 200; Data = [pscustomobject]@{value = @() }; Raw = '{}' } }
            $null = Invoke-FastPASApiRequest -Context $script:context -Method GET -Path Safes
            Should -Invoke Invoke-FastPASRawRequest -Times 1 -ParameterFilter { $Headers.Authorization -eq 'raw-pvwa-token' }
        }

        It 'renews once on 401 and retries the request' {
            $script:requestNumber = 0
            Mock Invoke-FastPASRawRequest {
                $script:requestNumber++
                if ($script:requestNumber -eq 1) {
                    return [pscustomobject]@{StatusCode = 401; Data = $null; Raw = ''}
                }
                return [pscustomobject]@{StatusCode = 200; Data = [pscustomobject]@{value = @()}; Raw = '{}'}
            }
            Mock Update-FastPASContextToken {
                $Context.PlatformToken = 'renewed-token'
                $Context | Add-Member NoteProperty AuthorizationHeader 'Bearer renewed-token' -Force
            }

            $null = Invoke-FastPASApiRequest -Context $script:context -Method GET -Path Safes

            Should -Invoke Update-FastPASContextToken -Times 1
            Should -Invoke Invoke-FastPASRawRequest -Times 2
        }

        It 'never reauthenticates or retries a 403 response' {
            $script:context.ApiEndpointProbe = @(
                [pscustomobject]@{BaseUrl = 'https://example.invalid/api'; StatusCode = 403}
            )
            Mock Invoke-FastPASRawRequest {
                [pscustomobject]@{StatusCode = 403; Data = $null; Raw = ''}
            }
            Mock Update-FastPASContextToken { throw 'A 403 must not trigger authentication.' }

            {
                Invoke-FastPASApiRequest -Context $script:context -Method GET -Path Safes
            } | Should -Throw '*did not reauthenticate or retry*Authenticated endpoint probes*403*'

            Should -Invoke Update-FastPASContextToken -Times 0
            Should -Invoke Invoke-FastPASRawRequest -Times 1
        }

        It 'does not duplicate API when CyberArk returns a relative pagination link' {
            $uri = Join-FastPASApiUri -BaseUrl 'https://tenant.example/PasswordVault/API' -Path 'API/Safes?offset=500&limit=500'
            $uri | Should -Be 'https://tenant.example/PasswordVault/API/Safes?offset=500&limit=500'
        }

        It 'follows a relative safe-report nextLink without producing API/API' {
            $script:page = 0
            $script:pagedUris = [Collections.Generic.List[string]]::new()
            Mock Invoke-FastPASRawRequest {
                param($Method, $Uri)
                $script:pagedUris.Add($Uri)
                $script:page++
                if ($script:page -eq 1) {
                    return [pscustomobject]@{
                        StatusCode = 200
                        Data = [pscustomobject]@{value = @(1..500 | ForEach-Object { [pscustomobject]@{safeName = "Safe$_" } }); nextLink = 'API/Safes?offset=500&limit=500' }
                        Raw = '{}'
                    }
                }
                return [pscustomobject]@{StatusCode = 200; Data = [pscustomobject]@{value = @([pscustomobject]@{safeName = 'Safe501' }) }; Raw = '{}' }
            }

            $items = @(Get-FastPASPagedItems -Context $script:context -Path Safes)

            $items.Count | Should -Be 501
            Should -Invoke Invoke-FastPASRawRequest -Times 2
            Should -Invoke Invoke-FastPASRawRequest -Times 0 -ParameterFilter { $Uri -match '/API/API/' }
            $script:pagedUris[1] | Should -Match 'offset=500'
            $script:pagedUris[1] | Should -Not -Match 'offset=0'
        }

        It 'rejects calls through disconnected contexts' {
            $script:context.Disconnected = $true
            { Invoke-FastPASApiRequest -Context $script:context -Method GET -Path Accounts } | Should -Throw '*disconnected*'
        }

        It 'redacts known secret fields in audit values' {
            $protected = Protect-FastPASAuditValue @{Authorization = 'Bearer secret';
                nested = @{password = 'secret';
                    safe = 'visible'
                }
            }
            $protected.Authorization | Should -Be '[REDACTED]'
            $protected.nested.password | Should -Be '[REDACTED]'
            $protected.nested.safe | Should -Be 'visible'
        }
    }
}

Describe 'CyberArk API Runner compatibility helpers' {
    InModuleScope FastPAS.PowerShell {
        It 'strictly validates permission booleans and converts legacy authorization levels' {
            $permissions = New-FastPASPermissionsFromCsvRow ([pscustomobject]@{ListAccounts = 'TRUE';
                    RequestsAuthorizationLevel = '2'
                })
            $permissions.listAccounts | Should -BeTrue
            $permissions.requestsAuthorizationLevel1 | Should -BeTrue
            $permissions.requestsAuthorizationLevel2 | Should -BeTrue
            { New-FastPASPermissionsFromCsvRow ([pscustomobject]@{ListAccounts = 'sometimes' }) } | Should -Throw '*TRUE or FALSE*'
        }

        It 'detects snapshot changes and recursively finds PMTerminal values' {
            $safe = [pscustomobject]@{safeName = 'A';
                safeUrlId = '1';
                managingCPM = 'CPM';
                description = 'x';
                olacEnabled = $false;
                numberOfVersionsRetention = 5
            }
            $first = Get-FastPASSafeSnapshotHash $safe
            $safe.description = 'changed'
            Get-FastPASSafeSnapshotHash $safe | Should -Not -Be $first
            $stringMatches = @(Find-FastPASStringMatch ([pscustomobject]@{one = [pscustomobject]@{command = 'PMTerminal.exe' } }) '(?i)pmterminal(?:\.exe)?')
            $stringMatches.Count | Should -Be 1
            $stringMatches[0].PropertyPath | Should -Be 'one.command'
        }
    }
}

Describe 'Federated eIDP authentication' {
    InModuleScope FastPAS.PowerShell {
        It 'opens the validated redirect and submits OOBAUTHPIN without an IdP password' {
            $script:federatedStep = 0
            Mock Invoke-FastPASRawRequest {
                $script:federatedStep++
                if ($script:federatedStep -eq 1) {
                    return [pscustomobject]@{StatusCode = 200;
                        Raw = '';
                        Data = [pscustomobject]@{success = $true;
                            Result = [pscustomobject]@{IdpRedirectShortUrl = 'https://login.example.invalid/short';
                                IdpLoginSessionId = 'session';
                                IdpOobAuthPinRequired = $true
                            }
                        }
                    }
                }
                $Body.MechanismId | Should -Be 'OOBAUTHPIN'
                $Body.Action | Should -Be 'Answer'
                return [pscustomobject]@{StatusCode = 200;
                    Raw = '';
                    Data = [pscustomobject]@{success = $true;
                        Result = [pscustomobject]@{Token = 'synthetic' }
                    }
                }
            }
            Mock Start-Process {}
            Mock Read-FastPASChallengeAnswer { '123456' }
            $profileRecord = [pscustomobject]@{IdentityHost = 'tenant.id.cyberark.cloud';
                Username = 'user@example.invalid';
                Subdomain = 'tenant'
            }
            Invoke-FastPASFederatedAuthentication -Profile $profileRecord | Should -Be 'synthetic'
            Should -Invoke Start-Process -Times 1 -ParameterFilter { $FilePath -eq 'https://login.example.invalid/short' }
            Should -Invoke Invoke-FastPASRawRequest -Times 2
        }

        It 'polls OobAuthStatus and accepts a completed browser approval when no PIN is required' {
            $script:federatedStep = 0
            Mock Invoke-FastPASRawRequest {
                $script:federatedStep++
                if ($script:federatedStep -eq 1) {
                    return [pscustomobject]@{StatusCode = 200; Raw = ''; Data = [pscustomobject]@{
                            success = $true
                            Result = [pscustomobject]@{
                                IdpRedirectShortUrl = 'https://login.example.invalid/short'
                                IdpLoginSessionId = 'browser-session'
                                IdpOobAuthPinRequired = $false
                            }
                        } }
                }
                if ($script:federatedStep -eq 2) {
                    return [pscustomobject]@{StatusCode = 200; Raw = ''; Data = [pscustomobject]@{
                            success = $true; Result = [pscustomobject]@{State = 'Pending' }
                        } }
                }
                return [pscustomobject]@{StatusCode = 200; Raw = ''; Data = [pscustomobject]@{
                        success = $true; Result = [pscustomobject]@{State = 'Success'; Token = 'browser-token' }
                    } }
            }
            Mock Start-Process {}
            Mock Start-Sleep {}
            Mock Read-FastPASChallengeAnswer { throw 'A PIN must not be requested for this browser flow.' }
            $profileRecord = [pscustomobject]@{IdentityHost = 'tenant.id.cyberark.cloud'; Username = 'user@example.invalid'; Subdomain = 'tenant' }

            Invoke-FastPASFederatedAuthentication -Profile $profileRecord | Should -Be 'browser-token'
            Should -Invoke Invoke-FastPASRawRequest -Times 2 -ParameterFilter {
                $Uri -eq 'https://tenant.id.cyberark.cloud/Security/OobAuthStatus' -and $Body.SessionId -eq 'browser-session'
            }
            Should -Invoke Read-FastPASChallengeAnswer -Times 0
        }

        It 'honors an Identity pod redirect before continuing authentication' {
            $script:federatedStep = 0
            Mock Invoke-FastPASRawRequest {
                $script:federatedStep++
                if ($script:federatedStep -eq 1) {
                    return [pscustomobject]@{StatusCode = 200; Raw = ''; Data = [pscustomobject]@{
                            success = $true; Result = [pscustomobject]@{PodFqdn = 'pod.id.cyberark.cloud' }
                        } }
                }
                if ($script:federatedStep -eq 2) {
                    return [pscustomobject]@{StatusCode = 200; Raw = ''; Data = [pscustomobject]@{
                            success = $true; Result = [pscustomobject]@{
                                IdpRedirectShortUrl = 'https://login.example.invalid/short'; IdpLoginSessionId = 'session'; IdpOobAuthPinRequired = $true
                            }
                        } }
                }
                return [pscustomobject]@{StatusCode = 200; Raw = ''; Data = [pscustomobject]@{
                        success = $true; Result = [pscustomobject]@{Token = 'pod-token' }
                    } }
            }
            Mock Start-Process {}
            Mock Read-FastPASChallengeAnswer { '123456' }
            $profileRecord = [pscustomobject]@{IdentityHost = 'tenant.id.cyberark.cloud'; Username = 'user@example.invalid'; Subdomain = 'tenant' }

            Invoke-FastPASFederatedAuthentication -Profile $profileRecord | Should -Be 'pod-token'
            Should -Invoke Invoke-FastPASRawRequest -Times 1 -ParameterFilter { $Uri -eq 'https://pod.id.cyberark.cloud/Security/StartAuthentication' }
            Should -Invoke Invoke-FastPASRawRequest -Times 1 -ParameterFilter { $Uri -eq 'https://pod.id.cyberark.cloud/Security/AdvanceAuthentication' }
        }

        It 'includes TenantId while polling a native push challenge and stops on approval' {
            $script:interactiveStep = 0
            Mock Invoke-FastPASRawRequest {
                $script:interactiveStep++
                if ($script:interactiveStep -eq 1) {
                    return [pscustomobject]@{StatusCode = 200; Raw = ''; Data = [pscustomobject]@{
                            success = $true
                            Result = [pscustomobject]@{
                                TenantId = 'tenant-id'; SessionId = 'auth-session'
                                Challenges = @(
                                    [pscustomobject]@{Mechanisms = @([pscustomobject]@{Name = 'UP'; MechanismId = 'password'; AnswerType = 'Text' }) },
                                    [pscustomobject]@{Mechanisms = @([pscustomobject]@{Name = 'PF'; MechanismId = 'push'; AnswerType = 'StartOOB' }) }
                                )
                            }
                        } }
                }
                if ($script:interactiveStep -eq 2) {
                    $Body.TenantId | Should -Be 'tenant-id'
                    return [pscustomobject]@{StatusCode = 200; Raw = ''; Data = [pscustomobject]@{success = $true; Result = [pscustomobject]@{Summary = 'StartNextChallenge' } } }
                }
                if ($script:interactiveStep -eq 3) {
                    $Body.Action | Should -Be 'StartOOB'
                    $Body.TenantId | Should -Be 'tenant-id'
                    return [pscustomobject]@{StatusCode = 200; Raw = ''; Data = [pscustomobject]@{success = $true; Result = [pscustomobject]@{Summary = 'OobPending' } } }
                }
                $Body.Action | Should -Be 'Poll'
                $Body.TenantId | Should -Be 'tenant-id'
                return [pscustomobject]@{StatusCode = 200; Raw = ''; Data = [pscustomobject]@{success = $true; Result = [pscustomobject]@{Summary = 'LoginSuccess'; Token = 'push-token' } } }
            }
            Mock Start-Sleep {}
            $runtimePassword = [Security.SecureString]::new()
            foreach ($character in 'SyntheticPassword'.ToCharArray()) { $runtimePassword.AppendChar($character) }
            $runtimePassword.MakeReadOnly()
            $profileRecord = [pscustomobject]@{IdentityHost = 'tenant.id.cyberark.cloud'; Username = 'user@example.invalid'; Subdomain = 'tenant' }

            Invoke-FastPASInteractiveAuthentication -Profile $profileRecord -Secret $runtimePassword | Should -Be 'push-token'
            Should -Invoke Invoke-FastPASRawRequest -Times 1 -ParameterFilter { $Body.Action -eq 'Poll' -and $Body.TenantId -eq 'tenant-id' }
            $runtimePassword.Dispose()
        }

        It 'rejects non-HTTPS and local redirects' {
            Test-FastPASFederatedRedirectUrl 'http://example.invalid' | Should -BeFalse
            Test-FastPASFederatedRedirectUrl 'https://localhost/callback' | Should -BeFalse
        }
    }
}

Describe 'Guarded remediation' {
    InModuleScope FastPAS.PowerShell {
        BeforeEach {
            $script:context = [pscustomobject]@{
                Profile = [pscustomobject]@{Id = 'p1';
                    Name = 'test';
                    Subdomain = 'example';
                    VaultApiBaseUrl = 'https://example.invalid/API'
                }
                PlatformToken = 'synthetic-token';
                ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10);
                CorrelationId = 'c1';
                NonInteractive = $false;
                Disconnected = $false
            }
            Mock Resolve-FastPASAccount { [pscustomobject]@{id = '1';
                    name = 'root';
                    safeName = 'Demo';
                    userName = 'root';
                    address = 'host';
                    platformId = 'Unix';
                    locked = $false;
                    secretManagement = [pscustomobject]@{automaticManagementEnabled = $false;
                        status = 'failure'
                    }
                } }
            Mock Invoke-FastPASApiRequest { throw 'A mutation should not be sent during WhatIf.' }
        }

        It 'returns a preview and sends no API mutation under WhatIf' {
            $script:context.NonInteractive = $true
            $result = Invoke-FastPASCommand -Id resolution.account-failures -Context $script:context -Arguments @{AccountIds = @('1') } -OutputPath (Join-Path $TestDrive 'out') -NonInteractive -WhatIf -Confirm:$false
            $result.Success | Should -BeTrue
            $result.Data[0].CompletionStatus | Should -Be 'whatif'
            Should -Invoke Invoke-FastPASApiRequest -Times 0
        }

        It 'requires Force and disabled confirmation for unattended writes' {
            { $null = Invoke-FastPASCommand -Id resolution.account-failures -Context $script:context -Arguments @{AccountIds = @('1') } -OutputPath (Join-Path $TestDrive 'out') -NonInteractive } | Should -Throw '*-Force*'
        }
    }
}

Describe 'Telemetry degradation' {
    InModuleScope FastPAS.PowerShell {
        It 'returns CPM results when recordings are unavailable' {
            $context = [pscustomobject]@{Profile = [pscustomobject]@{Id = 'p1';
                    Name = 'test';
                    Subdomain = 'example';
                    VaultApiBaseUrl = 'https://example.invalid/API'
                };
                PlatformToken = 'x';
                ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10);
                CorrelationId = 'c2';
                NonInteractive = $true;
                Disconnected = $false
            }
            Mock Get-FastPASPagedItems {
                if ($Path -eq 'Accounts') {
                    return @([pscustomobject]@{id = '1';
                            name = 'root';
                            safeName = 'Demo';
                            secretManagement = [pscustomobject]@{automaticManagementEnabled = $false;
                                status = 'failure';
                                failureReason = 'Synthetic failure'
                            }
                        })
                }
                throw 'HTTP 403'
            }
            $result = Invoke-FastPASCommand -Id telemetry.account-failures -Context $context -Arguments @{LookbackDays = 7 } -OutputPath (Join-Path $TestDrive 'telemetry') -NonInteractive
            $result.Success | Should -BeTrue
            $result.Warnings[0] | Should -Match 'PSM recording evidence was unavailable'
            @($result.Data | Where-Object Service -EQ 'CPM').Count | Should -BeGreaterThan 0
        }
    }
}

Describe 'License capacity reporting' {
    InModuleScope FastPAS.PowerShell {
        BeforeEach {
            $script:licenseContext = [pscustomobject]@{
                Profile = [pscustomobject]@{Id = 'p1'; Name = 'test'; Subdomain = 'example'; DeploymentType = 'ispss'; VaultApiBaseUrl = 'https://example.invalid/PasswordVault/API' }
                DeploymentType = 'ispss'
                PlatformToken = 'x'
                ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10)
                CorrelationId = 'license-report'
                NonInteractive = $true
                Disconnected = $false
            }
            Mock Invoke-FastPASApiRequest {
                [pscustomobject]@{
                    componentName = 'Privilege Cloud'
                    optionalSummary = [pscustomobject]@{name = 'License consumption'; used = '81'; total = '100' }
                    licensesData = @([pscustomobject]@{
                            licenseSubCategory = 'User Types'
                            licencesElements = @(
                                [pscustomobject]@{name = 'Privileged Standard User'; used = '81'; total = '100' },
                                [pscustomobject]@{name = 'Privileged External User'; used = '0'; total = '0' }
                            )
                        })
                }
            }
        }

        It 'uses the documented lower-case endpoint and exports capacity artifacts' {
            $result = Invoke-FastPASCommand -Id telemetry.license-capacity -Context $script:licenseContext -OutputPath (Join-Path $TestDrive 'licenses') -NonInteractive

            $result.Success | Should -BeTrue
            $result.Data.Count | Should -Be 2
            ($result.Data | Where-Object LicenseType -EQ 'Privileged Standard User').Status | Should -Be 'Warning'
            ($result.Data | Where-Object LicenseType -EQ 'Privileged Standard User').Available | Should -Be 19
            ($result.Data | Where-Object LicenseType -EQ 'Privileged External User').Status | Should -Be 'Not Licensed'
            @($result.Artifacts).Count | Should -Be 3
            foreach ($artifact in $result.Artifacts) { Test-Path -LiteralPath $artifact | Should -BeTrue }
            Should -Invoke Invoke-FastPASApiRequest -Times 1 -ParameterFilter { $Method -eq 'GET' -and $Path -ceq 'licenses/pcloud/' }
        }

        It 'blocks the Privilege Cloud-only report for on-premises profiles' {
            $script:licenseContext.DeploymentType = 'onprem'
            { Invoke-FastPASCommand -Id telemetry.license-capacity -Context $script:licenseContext -NonInteractive } | Should -Throw '*not available*onprem*'
            Should -Invoke Invoke-FastPASApiRequest -Times 0
        }
    }
}

Describe 'Safe membership compatibility' {
    InModuleScope FastPAS.PowerShell {
        It 'retries a 404 safeUrlId lookup using the safe name' {
            $context = [pscustomobject]@{
                Profile = [pscustomobject]@{Id = 'p1'; Name = 'test'; Subdomain = 'example'; VaultApiBaseUrl = 'https://example.invalid/API' }
                PlatformToken = 'x'
                ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10)
                CorrelationId = 'safe-report'
                NonInteractive = $true
                Disconnected = $false
            }
            Mock Get-FastPASPagedItems {
                if ($Path -eq 'Safes') { return @([pscustomobject]@{safeName = 'Demo Safe'; safeUrlId = '42' }) }
                if ($Path -eq 'Safes/42/Members') { throw 'GET synthetic failed with HTTP 404. No response body.' }
                if ($Path -eq 'Safes/Demo%20Safe/Members') {
                    return @([pscustomobject]@{memberName = 'Owners'; memberType = 'Group'; permissions = [pscustomobject]@{manageSafeMembers = $true } })
                }
                throw "Unexpected path: $Path"
            }

            $result = Invoke-FastPASCommand -Id safe.members.report -Context $context -Arguments @{} -OutputPath (Join-Path $TestDrive 'safe-report') -NonInteractive

            $result.Success | Should -BeTrue
            $result.Data.Count | Should -Be 1
            $result.Warnings.Count | Should -Be 0
            Should -Invoke Get-FastPASPagedItems -Times 1 -ParameterFilter { $Path -eq 'Safes/42/Members' }
            Should -Invoke Get-FastPASPagedItems -Times 1 -ParameterFilter { $Path -eq 'Safes/Demo%20Safe/Members' }
        }
    }
}

Describe 'Safe CPM assignment compatibility' {
    InModuleScope FastPAS.PowerShell {
        BeforeEach {
            $script:cpmContext = [pscustomobject]@{
                Profile = [pscustomobject]@{Id = 'p1'; Name = 'test'; Subdomain = 'example'; VaultApiBaseUrl = 'https://example.invalid/API' }
                PlatformToken = 'x'
                ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10)
                CorrelationId = 'safe-cpm-report'
                NonInteractive = $true
                Disconnected = $false
            }
        }

        It 'reports a safe without ManagingCPM as unassigned' {
            Mock Get-FastPASPagedItems { @([pscustomobject]@{safeName = 'Unassigned'; safeUrlId = '17' }) }
            Mock Invoke-FastPASApiRequest {
                [pscustomobject]@{
                    safeName = 'Unassigned'; safeUrlId = '17'; description = ''; olacEnabled = $false
                    numberOfVersionsRetention = 5
                }
            }

            $result = Invoke-FastPASCommand -Id safe.cpm.export -Context $script:cpmContext `
                -OutputPath (Join-Path $TestDrive 'safe-cpm-unassigned') -NonInteractive

            $result.Success | Should -BeTrue
            $result.Data.Count | Should -Be 1
            $result.Data[0].ManagingCPM | Should -Be ''
            $result.Data[0].SnapshotHash | Should -Match '^[0-9a-f]{64}$'
        }

        It 'produces a valid empty report when no safes are returned' {
            Mock Get-FastPASPagedItems { @() }

            $result = Invoke-FastPASCommand -Id safe.cpm.export -Context $script:cpmContext `
                -OutputPath (Join-Path $TestDrive 'safe-cpm-empty') -NonInteractive

            $result.Success | Should -BeTrue
            $result.Data.Count | Should -Be 0
            $result.Artifacts.Count | Should -Be 2
        }
    }
}

Describe 'Bulk account deletion by AccountID CSV' {
    InModuleScope FastPAS.PowerShell {
        BeforeEach {
            $script:deleteContext = [pscustomobject]@{
                Profile = [pscustomobject]@{
                    Id = 'delete'; Name = 'delete'; DeploymentType = 'ispss'; Subdomain = 'example'
                    VaultApiBaseUrl = 'https://example.invalid/PasswordVault/API'
                }
                DeploymentType = 'ispss'; PlatformToken = 'x'
                ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10)
                CorrelationId = 'delete-test'; NonInteractive = $true; Disconnected = $false
            }
        }

        It 'deletes every unique account ID and exports a result for each row' {
            $path = Join-Path $TestDrive 'account-deletions.csv'
            @(
                [pscustomobject]@{AccountID = '12_3'; Unused = ''},
                [pscustomobject]@{AccountID = '44 5'; Unused = $null}
            ) | Export-Csv -LiteralPath $path -NoTypeInformation
            Mock Invoke-FastPASApiRequest { [pscustomobject]@{} }

            $result = Invoke-FastPASCommand -Id bulk.accounts.delete-by-id -Context $script:deleteContext `
                -Arguments @{CsvPath = $path} -OutputPath (Join-Path $TestDrive 'delete-results') `
                -NonInteractive -Force -Confirm:$false

            $result.Success | Should -BeTrue
            $result.Data.Count | Should -Be 2
            @($result.Data.Status | Sort-Object -Unique) | Should -Be @('Deleted')
            $result.Artifacts.Count | Should -Be 1
            Should -Invoke Invoke-FastPASApiRequest -Times 1 -ParameterFilter {
                $Method -eq 'DELETE' -and $Path -eq 'Accounts/12_3' -and $NoRetry
            }
            Should -Invoke Invoke-FastPASApiRequest -Times 1 -ParameterFilter {
                $Method -eq 'DELETE' -and $Path -eq 'Accounts/44%205' -and $NoRetry
            }
        }

        It 'rejects the complete file before deletion when an ID is duplicated' {
            $path = Join-Path $TestDrive 'duplicate-account-deletions.csv'
            @(
                [pscustomobject]@{AccountID = '12_3'},
                [pscustomobject]@{AccountID = '12_3'}
            ) | Export-Csv -LiteralPath $path -NoTypeInformation
            Mock Invoke-FastPASApiRequest { throw 'A delete should not have been attempted.' }

            {
                Invoke-FastPASCommand -Id bulk.accounts.delete-by-id -Context $script:deleteContext `
                    -Arguments @{CsvPath = $path} -OutputPath (Join-Path $TestDrive 'duplicate-results') `
                    -NonInteractive -Force -Confirm:$false
            } | Should -Throw '*Duplicate AccountID*No accounts were deleted*'
            Should -Invoke Invoke-FastPASApiRequest -Times 0
        }

        It 'requires the AccountID header' {
            $path = Join-Path $TestDrive 'wrong-header.csv'
            [pscustomobject]@{Id = '12_3'} | Export-Csv -LiteralPath $path -NoTypeInformation
            Mock Invoke-FastPASApiRequest { throw 'A delete should not have been attempted.' }

            {
                Invoke-FastPASCommand -Id bulk.accounts.delete-by-id -Context $script:deleteContext `
                    -Arguments @{CsvPath = $path} -OutputPath (Join-Path $TestDrive 'header-results') `
                    -NonInteractive -Force -Confirm:$false
            } | Should -Throw "*requires one column named 'AccountID'*"
            Should -Invoke Invoke-FastPASApiRequest -Times 0
        }
    }
}

Describe 'Shared Services EVD export' {
    InModuleScope FastPAS.PowerShell {
        It 'exports scoped datasets, identifies partial collections, and packages SQL staging' {
            $context = [pscustomobject]@{
                DeploymentType = 'ispss'; PlatformToken = 'test'; Disconnected = $false
                ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10)
                Profile = [pscustomobject]@{ Name = 'EVD test'; Subdomain = 'example'; VaultApiBaseUrl = 'https://example.invalid/api' }
            }
            Mock Invoke-FastPASRawRequest {
                if ($Uri -match '/Safes\?') {
                    $items = @(
                        [pscustomobject]@{ safeName = 'Prod-One'; safeUrlId = 's1'; safeNumber = 1; description = ('R&D, "{0}"' -f [char]0xe9) }
                        [pscustomobject]@{ safeName = 'Prod-Two'; safeUrlId = 's2'; safeNumber = 2 }
                        [pscustomobject]@{ safeName = 'Dev'; safeUrlId = 's3'; safeNumber = 3 }
                    )
                }
                elseif ($Uri -match '/s2/Members') { return [pscustomobject]@{ StatusCode = 403; Raw = ''; Data = $null } }
                elseif ($Uri -match '/Members\?') {
                    $items = @([pscustomobject]@{ memberName = 'Readers'; memberType = 'Role'; permissions = @{ listAccounts = $true } })
                }
                elseif ($Uri -match '/Accounts\?') {
                    $items = @(
                        [pscustomobject]@{ id = '1_1'; safeName = 'Prod-One'; platformAccountProperties = @{ Port = 22; PrivateKey = 'excluded' } }
                        [pscustomobject]@{ id = '1_2'; safeName = 'Prod-One'; platformAccountProperties = [pscustomobject]@{} }
                        [pscustomobject]@{ id = '1_3'; safeName = 'Prod-One'; platformAccountProperties = 'unexpected shape' }
                        [pscustomobject]@{ id = '1_4'; safeName = 'Prod-One'; platformAccountProperties = [pscustomobject]@{ Keys = 'field value' } }
                        [pscustomobject]@{ id = '3_1'; safeName = 'Dev' }
                    )
                }
                elseif ($Uri -match '/1_1/Activities/') {
                    return [pscustomobject]@{ StatusCode = 200; Raw = '{}'; Data = [pscustomobject]@{
                            Activities = @([pscustomobject]@{ Date = 1698947376; User = 'auditor'; Action = 'Listed' })
                        } }
                }
                elseif ($Uri -match '/Activities/') {
                    return [pscustomobject]@{ StatusCode = 403; Raw = ''; Data = $null }
                }
                elseif ($Uri -match '/platforms/master-rotation-policy$') {
                    return [pscustomobject]@{ StatusCode = 200; Raw = '{}'; Data = [pscustomobject]@{ verificationEnabled = $true } }
                }
                else { $items = @() }
                return [pscustomobject]@{ StatusCode = 200; Raw = '{}'; Data = [pscustomobject]@{ value = $items } }
            }
            $auditPath = Join-Path $TestDrive 'audit.json'
            '{"data":[{"uuid":"e1","timestamp":1698947376,"safe":"Prod-One"},{"uuid":"e1","timestamp":1698947376,"safe":"Prod-One"},{"uuid":"e2","timestamp":1698947376,"safe":"Dev"}]}' |
                Set-Content -LiteralPath $auditPath -Encoding UTF8
            $result = Invoke-FastPASCommand -Id telemetry.shared-services-evd -Context $context -NonInteractive `
                -OutputPath (Join-Path $TestDrive 'evd-output') -Arguments @{ SafeNameRegex = '^prod-'; AuditExportPath = $auditPath }
            $result.Success | Should -BeTrue
            $folder = $result.Artifacts[0]
            (Split-Path (Split-Path $folder -Parent) -Leaf) | Should -Be 'shared_services_evd'
            (Import-Csv (Join-Path $folder 'Safes.csv')).Count | Should -Be 2
            (Import-Csv (Join-Path $folder 'Safes.csv') -Encoding UTF8)[0].Description | Should -Be ('R&D, "{0}"' -f [char]0xe9)
            $files = @(Import-Csv (Join-Path $folder 'Files.csv'))
            $files.Count | Should -Be 4
            $files.AccountId | Should -Contain '1_2'
            $files.AccountId | Should -Contain '1_3'
            $properties = @(Import-Csv (Join-Path $folder 'ObjectProperties.csv'))
            $properties.Count | Should -Be 2
            $properties.PropertyName | Should -Contain 'Port'
            ($properties | Where-Object PropertyName -EQ 'Keys').PropertyValue | Should -Be 'field value'
            (Import-Csv (Join-Path $folder 'Owners.csv')).ListAccounts | Should -Be 'True'
            @(Get-Content (Join-Path $folder 'Groups.csv')).Count | Should -Be 1
            $coverage = Import-Csv (Join-Path $folder 'Coverage.csv')
            $coverage.Count | Should -Be 16
            ($coverage | Where-Object Dataset -EQ 'Owners').Status | Should -Be 'Partial'
            ($coverage | Where-Object Dataset -EQ 'ObjectProperties').Status | Should -Be 'Partial'
            ($coverage | Where-Object Dataset -EQ 'Italogfile').Status | Should -Be 'NotCollected'
            ($coverage | Where-Object Dataset -EQ 'MasterPolicySettings').Status | Should -Be 'Partial'
            ($coverage | Where-Object Dataset -EQ 'Log').Detail | Should -Match '1 account\(s\) read, 3 failed'
            (Import-Csv (Join-Path $folder 'Log.csv')).AccountId | Should -Be '1_1'
            @(Import-Csv (Join-Path $folder 'Events.csv')).Count | Should -Be 1
            Get-Content (Join-Path $folder 'Load-SqlServer.sql') -Raw | Should -Match 'COUNT_BIG\(\*\).*\[Files\]'
            Should -Invoke Invoke-FastPASRawRequest -Times 0 -Exactly -ParameterFilter { $Uri -match '/s3/Members' -or $Method -ne 'GET' }
        }

        It 'writes coverage and a loader for completed files after an unexpected collector error' {
            $context = [pscustomobject]@{ DeploymentType = 'ispss'; Profile = [pscustomobject]@{ Name = 'EVD test' } }
            Mock Get-FastPASPagedItems { [pscustomobject]@{ safeName = 'Prod-One'; safeUrlId = 's1' } }
            Mock Get-FastPASPermissionColumnMap { throw 'Synthetic collector failure' }

            $result = Invoke-FastPASCommand -Id telemetry.shared-services-evd -Context $context -NonInteractive `
                -OutputPath (Join-Path $TestDrive 'evd-interrupted')

            $result.Success | Should -BeFalse
            $folder = $result.Artifacts[0]
            $coverage = Import-Csv (Join-Path $folder 'Coverage.csv')
            ($coverage | Where-Object Dataset -EQ 'Safes').Status | Should -Be 'Exported'
            ($coverage | Where-Object Dataset -EQ 'Owners').Status | Should -Be 'Interrupted'
            Get-Content (Join-Path $folder 'Load-SqlServer.sql') -Raw | Should -Not -Match '\[Owners\]'
            (Get-Content (Join-Path $folder 'manifest.json') -Raw | ConvertFrom-Json).RunError | Should -Match 'Collection stopped'
        }
    }
}

Describe 'Safe inventory regex filtering' {
    InModuleScope FastPAS.PowerShell {
        BeforeEach {
            $script:inventoryContext = [pscustomobject]@{ Profile = [pscustomobject]@{ Name = 'inventory-test' } }
            Mock Get-FastPASPagedItems {
                foreach ($name in 'finance-prod', 'Payroll-Prod', 'Finance-Dev', 'Other') {
                    [pscustomobject]@{ safeName = $name }
                }
            }
        }

        It 'filters the paged safe list case-insensitively without sending regex to CyberArk' {
            $result = Invoke-FastPASCommand -Id safe.inventory -Context $script:inventoryContext -NonInteractive `
                -OutputPath (Join-Path $TestDrive 'regex-matches') `
                -Arguments @{ SafeNameRegex = '^(Finance-Prod|Payroll-Prod)$' }

            $result.Data.Count | Should -Be 2
            $result.Data.SafeName | Should -Contain 'finance-prod'
            $result.Data.SafeName | Should -Contain 'Payroll-Prod'
            Should -Invoke Get-FastPASPagedItems -Times 1 -Exactly -ParameterFilter { $Path -eq 'Safes' -and $Query.Count -eq 0 }
        }

        It 'rejects an invalid pattern before requesting any safes' {
            {
                Invoke-FastPASCommand -Id safe.inventory -Context $script:inventoryContext -NonInteractive `
                    -Arguments @{ SafeNameRegex = '[' }
            } | Should -Throw '*SafeNameRegex is not a valid*'
            Should -Invoke Get-FastPASPagedItems -Times 0 -Exactly
        }
    }
}

Describe 'Empty-result compatibility for every collection report' {
    InModuleScope FastPAS.PowerShell {
        It 'returns a command result instead of throwing when APIs return no visible records' {
            Mock Get-FastPASPagedItems { @() }
            Mock Get-FastPASOptionalItems { @() }
            Mock Invoke-FastPASApiRequest { [pscustomobject]@{} }
            Mock Invoke-FastPASRawRequest {
                [pscustomobject]@{StatusCode = 200; Data = [pscustomobject]@{Resources = @(); totalResults = 0 }; Raw = '{}'}
            }
            $baseProfile = [pscustomobject]@{
                Id = 'empty'; Name = 'empty'; DeploymentType = 'ispss'; Subdomain = 'example'
                IdentityHost = 'example.id.cyberark.cloud'; PVWAUrl = 'https://example.invalid/PasswordVault'
                VaultApiBaseUrl = 'https://example.invalid/PasswordVault/API'
            }
            $context = [pscustomobject]@{
                Profile = $baseProfile; PlatformToken = 'x'; IdentityToken = 'x'; DeploymentType = 'ispss'
                ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10); CorrelationId = 'empty-results'
                NonInteractive = $true; Disconnected = $false
            }
            $onPremOnly = @('aam.exposure')
            $ids = @(
                'telemetry.components', 'telemetry.active-users', 'telemetry.account-failures', 'telemetry.psm-users',
                'account.inventory', 'safe.members.report', 'safe.inventory', 'safe.list', 'safe.cpm.export',
                'account.search', 'platform.list', 'platform.accounts.report', 'platform.pmterminal.audit',
                'compliance.posture', 'onboarding.discovered', 'relationships.report', 'governance.entitlements',
                'telemetry.system-health', 'platform.drift', 'psm.sessions', 'aam.exposure', 'request.queue'
            )
            foreach ($id in $ids) {
                $context.DeploymentType = if ($id -in $onPremOnly) { 'onprem' } else { 'ispss' }
                $context.Profile.DeploymentType = $context.DeploymentType
                try {
                    $result = Invoke-FastPASCommand -Id $id -Context $context -OutputPath (Join-Path $TestDrive "empty-$($id.Replace('.', '-'))") -NonInteractive
                    $result.PSTypeNames | Should -Contain 'FastPAS.CommandResult'
                }
                catch { throw "Empty-result execution failed for '$id': $($_.Exception.Message)" }
            }
        }
    }
}

Describe 'WhatIf validation fidelity' {
    InModuleScope FastPAS.PowerShell {
        It 'rejects malformed rows during preview before any mutation can be attempted' {
            $context = [pscustomobject]@{
                Profile = [pscustomobject]@{
                    Id = 'validation'; Name = 'validation'; DeploymentType = 'ispss'
                    VaultApiBaseUrl = 'https://example.invalid/PasswordVault/API'
                }
                DeploymentType = 'ispss'; PlatformToken = 'x'; ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10)
                CorrelationId = 'whatif-validation'; NonInteractive = $true; Disconnected = $false
            }
            Mock Resolve-FastPASSafe { [pscustomobject]@{safeName = $SafeName; safeUrlId = 'safe-1'} }
            Mock Resolve-FastPASAccount { [pscustomobject]@{id = 'account-1'; name = 'root'; safeName = 'Old'; platformId = 'Unix'} }
            Mock Invoke-FastPASApiRequest {
                if ($Method -eq 'GET') { return [pscustomobject]@{safeName = 'Demo'; safeUrlId = 'safe-1'; managingCPM = 'CPM'; olacEnabled = $false} }
                throw "Mutation attempted: $Method $Path"
            }

            $cases = @(
                @{Id = 'bulk.accounts.apply'; Row = [pscustomobject]@{Action = 'Create'; AccountId = ''; Name = 'svc'; Address = ''; UserName = 'svc'; PlatformId = 'Unix'; SafeName = 'Demo'; SecretType = 'password'}},
                @{Id = 'bulk.safe-members.apply'; Row = [pscustomobject]@{Action = 'Add'; SafeName = 'Demo'; MemberName = 'user'; MemberType = 'user'; SearchIn = 'Vault'; Role = 'InvalidRole'}},
                @{Id = 'bulk.safes.apply'; Row = [pscustomobject]@{Action = 'Create'; SafeName = 'New'; Description = ''; ManagingCPM = ''; NumberOfVersionsRetention = 'not-a-number'; NumberOfDaysRetention = ''}},
                @{Id = 'onboarding.discovered.apply'; Row = [pscustomobject]@{Action = 'Onboard'; DiscoveredAccountId = 'd1'; RecommendedPlatformId = 'Unix'; RecommendedSafeName = ''; ShouldReconcileAccount = 'FALSE'; DuplicateAccountId = ''}},
                @{Id = 'relationships.apply'; Row = [pscustomobject]@{Action = 'Link'; SourceAccountId = 'account-1'; LinkType = 'Logon'; TargetSafeName = ''; TargetAccountName = ''; TargetFolder = 'Root'}},
                @{Id = 'request.action'; Row = [pscustomobject]@{Action = 'Create'; RequestId = ''; AccountId = 'account-1'; Reason = 'test'; From = ''; To = ''; MultipleAccessRequired = 'sometimes'}},
                @{Id = 'aam.exposure.apply'; Deployment = 'onprem'; Row = [pscustomobject]@{Action = 'Add'; ApplicationId = 'app'; AuthenticationId = ''; AuthType = 'machineAddress'; AuthValue = '192.0.2.1'; IsFolder = 'sometimes'; AllowInternalScripts = 'FALSE'}},
                @{Id = 'safe.cpm.apply'; Row = [pscustomobject]@{SafeName = 'Demo'; SnapshotHash = ''; CurrentManagingCPM = 'CPM'; ManagingCPM = 'NewCPM'}}
            )
            foreach ($case in $cases) {
                $path = Join-Path $TestDrive "$($case.Id.Replace('.', '-'))-invalid.csv"
                $case.Row | Export-Csv -LiteralPath $path -NoTypeInformation
                $context.DeploymentType = if ($case.ContainsKey('Deployment')) { $case.Deployment }else { 'ispss' }
                $context.Profile.DeploymentType = $context.DeploymentType
                $result = Invoke-FastPASCommand -Id $case.Id -Context $context -Arguments @{CsvPath = $path} `
                    -OutputPath (Join-Path $TestDrive 'invalid-preview') -NonInteractive -WhatIf -Confirm:$false
                $result.Success | Should -BeFalse -Because $case.Id
                @($result.Data | Where-Object Status -EQ 'Failed').Count | Should -Be 1 -Because $case.Id
            }
            Should -Invoke Invoke-FastPASApiRequest -ParameterFilter { $Method -ne 'GET' } -Times 0
        }
    }
}

Describe 'Expanded operations suite' {
    InModuleScope FastPAS.PowerShell {
        BeforeEach {
            $script:expandedContext = [pscustomobject]@{Profile = [pscustomobject]@{Id = 'p1';
                    Name = 'test';
                    Subdomain = 'example';
                    VaultApiBaseUrl = 'https://example.invalid/API'
                };
                PlatformToken = 'x';
                ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10);
                CorrelationId = 'expanded';
                NonInteractive = $true;
                Disconnected = $false
            }
        }

        It 'finds disabled management and empty-safe hygiene issues' {
            Mock Get-FastPASPagedItems {
                if ($Path -eq 'Accounts') {
                    return @([pscustomobject]@{id = '1';
                            name = 'root';
                            safeName = 'Demo';
                            userName = 'root';
                            address = 'server';
                            platformId = 'Unix';
                            locked = $false;
                            secretManagement = [pscustomobject]@{automaticManagementEnabled = $false;
                                status = 'success'
                            }
                        })
                }
                if ($Path -eq 'Safes') {
                    return @([pscustomobject]@{safeName = 'Empty';
                            safeUrlId = '10'
                        })
                }
                if ($Path -like 'Safes/*/Members') {
                    return @([pscustomobject]@{memberName = 'Owners';
                            memberType = 'Group';
                            permissions = [pscustomobject]@{manageSafeMembers = $true }
                        })
                }
                if ($Path -eq 'Users') { return @() }
                return @()
            }
            $result = Invoke-FastPASCommand -Id compliance.posture -Context $script:expandedContext -Arguments @{} -OutputPath (Join-Path $TestDrive 'compliance') -NonInteractive
            $result.Success | Should -BeTrue
            @($result.Data | Where-Object Category -EQ 'Automatic management disabled').Count | Should -Be 1
            @($result.Data | Where-Object Category -EQ 'Empty safe').Count | Should -Be 1
        }

        It 'previews a hash-verified safe migration without mutation' {
            $account = [pscustomobject]@{id = '1';
                name = 'root';
                safeName = 'Old';
                userName = 'root';
                address = 'server';
                platformId = 'Unix'
            }
            $planPath = Join-Path $TestDrive 'plan.csv'
            [pscustomobject]@{AccountId = '1';
                AccountName = 'root';
                SourceSafeName = 'Old';
                DestinationSafeName = 'New';
                ExpectedAccountHash = (Get-FastPASObjectHash $account);
                State = 'Ready';
                Detail = 'Validated'
            } | Export-Csv -LiteralPath $planPath -NoTypeInformation
            Mock Resolve-FastPASAccount { $account }
            Mock Resolve-FastPASSafe { [pscustomobject]@{safeName = 'New';
                    safeUrlId = '2'
                } }
            Mock Invoke-FastPASApiRequest { throw 'No mutation should occur under WhatIf.' }
            $result = Invoke-FastPASCommand -Id safe.migration.apply -Context $script:expandedContext -Arguments @{CsvPath = $planPath } -OutputPath (Join-Path $TestDrive 'migration') -NonInteractive -WhatIf -Confirm:$false
            $result.Success | Should -BeTrue
            $result.Data[0].Status | Should -Be 'WhatIf'
            Should -Invoke Invoke-FastPASApiRequest -Times 0
        }
    }
}

Describe 'Deployment compatibility' {
    InModuleScope FastPAS.PowerShell {
        It 'blocks an ISPSS-only command before making an on-prem API request' {
            $context = [pscustomobject]@{
                Profile = [pscustomobject]@{Id = 'p1'; Name = 'onprem'; DeploymentType = 'onprem'; Subdomain = ''; VaultApiBaseUrl = 'https://pvwa.invalid/PasswordVault/API' }
                DeploymentType = 'onprem'; PlatformToken = 'x'; ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10)
                CorrelationId = 'deployment'; NonInteractive = $true; Disconnected = $false
            }
            Mock Invoke-FastPASRawRequest { throw 'No request should be sent.' }
            { Invoke-FastPASCommand -Id telemetry.active-users -Context $context -NonInteractive } | Should -Throw '*not available*onprem*'
            Should -Invoke Invoke-FastPASRawRequest -Times 0
        }
    }
}

Describe 'Current-secret-only account safe transfer' {
    InModuleScope FastPAS.PowerShell {
        BeforeEach {
            $script:transferContext = [pscustomobject]@{
                Profile = [pscustomobject]@{Id = 'p1'; Name = 'test'; DeploymentType = 'onprem'; Subdomain = ''; VaultApiBaseUrl = 'https://pvwa.invalid/PasswordVault/API' }
                DeploymentType = 'onprem'; PlatformToken = 'x'; ExpiresAt = [DateTimeOffset]::UtcNow.AddMinutes(10)
                CorrelationId = 'transfer'; NonInteractive = $true; Disconnected = $false
            }
            $script:transferCsv = Join-Path $TestDrive 'account-safe-transfers.csv'
            $global:FastPASTransferSourcePresent = $true
            $global:FastPASTransferDestinationPresent = $false
            [pscustomobject]@{OldSafe = 'Old'; NewSafe = 'New' } | Export-Csv -LiteralPath $script:transferCsv -NoTypeInformation
            Mock Resolve-FastPASSafe { [pscustomobject]@{safeName = $SafeName; safeUrlId = $SafeName } }
            Mock Get-FastPASPagedItems {
                if ($Query.filter -eq 'safeName eq Old' -and $global:FastPASTransferSourcePresent) {
                    return @([pscustomobject]@{id = 'source-1'; name = 'root'; platformId = 'Unix' })
                }
                if ($Query.filter -eq 'safeName eq New' -and $global:FastPASTransferDestinationPresent) {
                    return @([pscustomobject]@{id = 'destination-1'; name = 'root'; platformId = 'Unix' })
                }
                return @()
            }
            Mock Resolve-FastPASAccount {
                if ($AccountId -eq 'destination-1') {
                    return [pscustomobject]@{id = 'destination-1'; name = 'root'; safeName = 'New'; platformId = 'Unix' }
                }
                return [pscustomobject]@{
                    id = 'source-1'; name = 'root'; safeName = 'Old'; userName = 'root'; address = 'server'; platformId = 'Unix'; secretType = 'password'
                    platformAccountProperties = [pscustomobject]@{Port = '22' }
                    secretManagement = [pscustomobject]@{automaticManagementEnabled = $true }
                }
            }
        }

        It 'does not retrieve a secret during WhatIf' {
            Mock Invoke-FastPASApiRequest { throw 'No request should be sent during WhatIf.' }
            $arguments = @{CsvPath = $script:transferCsv; Concurrency = 1; DetailMode = 'Inventory' }
            $result = Invoke-FastPASCommand -Id account.safe-transfer -Context $script:transferContext -Arguments $arguments `
                -OutputPath (Join-Path $TestDrive 'transfer-preview') -NonInteractive -WhatIf -Confirm:$false
            $result.Success | Should -BeTrue
            $result.Data[0].Status | Should -Be 'WhatIf'
            Should -Invoke Invoke-FastPASApiRequest -Times 0
        }

        It 'uses one worker for one account without requiring parallel authentication material' {
            $global:FastPASTestCallOrder = [Collections.Generic.List[string]]::new()
            Mock Invoke-FastPASApiRequest {
                if ($Path -like '*/Password/Retrieve') { $global:FastPASTestCallOrder.Add('retrieve'); return 'SyntheticCurrentSecret' }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts') {
                    $global:FastPASTestCallOrder.Add('create')
                    $Body.safeName | Should -Be 'New'
                    $Body.platformId | Should -Be 'Unix'
                    $Body.secret | Should -Be 'SyntheticCurrentSecret'
                    $global:FastPASTransferDestinationPresent = $true
                    return [pscustomobject]@{id = 'destination-1' }
                }
                if ($Method -eq 'GET' -and $Path -eq 'Accounts/destination-1') {
                    return [pscustomobject]@{id = 'destination-1'; name = 'root'; safeName = 'New'; platformId = 'Unix' }
                }
                if ($Method -eq 'DELETE') {
                    $global:FastPASTestCallOrder.Add('delete')
                    $global:FastPASTransferSourcePresent = $false
                    return $null
                }
                throw "Unexpected request: $Method $Path"
            }
            $arguments = @{CsvPath = $script:transferCsv; Concurrency = 12; DetailMode = 'Inventory' }
            $result = Invoke-FastPASCommand -Id account.safe-transfer -Context $script:transferContext -Arguments $arguments `
                -OutputPath (Join-Path $TestDrive 'transfer-apply') -NonInteractive -Force -Confirm:$false
            $result.Success | Should -BeTrue
            $result.Data[0].Status | Should -Be 'Reconciled'
            ($global:FastPASTestCallOrder -join ',') | Should -Be 'retrieve,create,retrieve,delete'
            ($result | ConvertTo-Json -Depth 20) | Should -Not -Match 'SyntheticCurrentSecret'
            (Get-Content -LiteralPath $result.Artifacts[0] -Raw) | Should -Not -Match 'SyntheticCurrentSecret'
            $arguments.ResumePath = Split-Path -Parent $result.Artifacts[0]
            $resumed = Invoke-FastPASCommand -Id account.safe-transfer -Context $script:transferContext -Arguments $arguments `
                -OutputPath (Join-Path $TestDrive 'transfer-apply') -NonInteractive -Force -Confirm:$false
            $resumed.Success | Should -BeTrue
            @($resumed.Data | Where-Object Status -EQ 'Reconciled').Count | Should -Be 1
            ($global:FastPASTestCallOrder -join ',') | Should -Be 'retrieve,create,retrieve,delete'
            Remove-Variable FastPASTestCallOrder -Scope Global
            Remove-Variable FastPASTransferSourcePresent -Scope Global
            Remove-Variable FastPASTransferDestinationPresent -Scope Global
        }

        It 'rejects chained safe mappings that could move an account twice' {
            @(
                [pscustomobject]@{OldSafe = 'A'; NewSafe = 'B' },
                [pscustomobject]@{OldSafe = 'B'; NewSafe = 'C' }
            ) | Export-Csv -LiteralPath $script:transferCsv -NoTypeInformation
            { Invoke-FastPASCommand -Id account.safe-transfer -Context $script:transferContext -Arguments @{CsvPath = $script:transferCsv } `
                    -OutputPath (Join-Path $TestDrive 'transfer-chain') -NonInteractive -WhatIf -Confirm:$false } | Should -Throw '*Chained mappings*'
        }
    }
}

Describe 'High-volume transfer request safety' {
    InModuleScope FastPAS.PowerShell {
        It 'retries transient reads but never retries a create request automatically' {
            $context = [pscustomobject]@{PlatformToken = 'x' }
            $global:FastPASReadAttempts = 0
            Mock Start-Sleep {}
            Mock Invoke-FastPASApiRequest {
                $global:FastPASReadAttempts++
                if ($global:FastPASReadAttempts -lt 3) { throw 'GET failed with HTTP 503.' }
                return [pscustomobject]@{id = '1' }
            }
            $read = Invoke-FastPASWorkerApiRequest -Context $context -Method GET -Path 'Accounts/1' -MaxGetRetries 3
            $read.id | Should -Be '1'
            $global:FastPASReadAttempts | Should -Be 3

            $global:FastPASWriteAttempts = 0
            Mock Invoke-FastPASApiRequest {
                $global:FastPASWriteAttempts++
                throw 'POST failed with HTTP 503.'
            }
            { Invoke-FastPASWorkerApiRequest -Context $context -Method POST -Path 'Accounts' -Body @{name = 'x' } } |
                Should -Throw '*HTTP 503*'
            $global:FastPASWriteAttempts | Should -Be 1
            Remove-Variable FastPASReadAttempts -Scope Global
            Remove-Variable FastPASWriteAttempts -Scope Global
        }

        It 'retains the source and emits a secret-free CreateUncertain checkpoint after an ambiguous create' {
            $checkpoint = Join-Path $TestDrive 'worker.csv'
            $spec = [pscustomobject]@{
                ExistingContext = [pscustomobject]@{PlatformToken = 'x' }
                Accounts = @([pscustomobject]@{
                        OldSafe = 'Old'; NewSafe = 'New'; SourceAccountId = 'source-1'; AccountName = 'root'; PlatformId = 'Unix'
                        Account = [pscustomobject]@{id = 'source-1'; name = 'root'; platformId = 'Unix'; userName = 'root'; address = 'server' }
                    })
                CheckpointPath = $checkpoint; RunId = 'run'; Attempt = 1; WorkerId = 'worker-001'
                DetailMode = 'Inventory'; MaxGetRetries = 1; Reason = 'test'
            }
            Mock Invoke-FastPASApiRequest {
                if ($Path -like '*/Password/Retrieve') { return 'SyntheticCurrentSecret' }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts') { throw 'POST failed with HTTP 503.' }
                throw "Unexpected request: $Method $Path"
            }
            $row = @(Invoke-FastPASAccountTransferWorker -WorkerSpec $spec)[0]
            $row.Status | Should -Be 'CreateUncertain'
            $row.Retryable | Should -BeFalse
            Should -Invoke Invoke-FastPASApiRequest -ParameterFilter { $Method -eq 'DELETE' } -Times 0
            (Get-Content -LiteralPath $checkpoint -Raw) | Should -Not -Match 'SyntheticCurrentSecret'
        }

        It 'does not delete the source when the destination secret does not match' {
            $checkpoint = Join-Path $TestDrive 'mismatch-worker.csv'
            $spec = [pscustomobject]@{
                ExistingContext = [pscustomobject]@{PlatformToken = 'x' }
                Accounts = @([pscustomobject]@{
                        OldSafe = 'Old'; NewSafe = 'New'; SourceAccountId = 'source-1'; AccountName = 'root'; PlatformId = 'Unix'
                        Account = [pscustomobject]@{id = 'source-1'; name = 'root'; platformId = 'Unix'; userName = 'root' }
                    })
                CheckpointPath = $checkpoint; RunId = 'run'; Attempt = 1; WorkerId = 'worker-001'
                DetailMode = 'Inventory'; MaxGetRetries = 1; Reason = 'test'
            }
            Mock Invoke-FastPASApiRequest {
                if ($Path -eq 'Accounts/source-1/Password/Retrieve') { return 'SourceSecret' }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts') { return [pscustomobject]@{id = 'destination-1' } }
                if ($Method -eq 'GET') {
                    return [pscustomobject]@{id = 'destination-1'; name = 'root'; safeName = 'New'; platformId = 'Unix' }
                }
                if ($Path -eq 'Accounts/destination-1/Password/Retrieve') { return 'DifferentSecret' }
                throw "Unexpected request: $Method $Path"
            }
            $row = @(Invoke-FastPASAccountTransferWorker -WorkerSpec $spec)[0]
            $row.Status | Should -Be 'DestinationSecretMismatch'
            Should -Invoke Invoke-FastPASApiRequest -ParameterFilter { $Method -eq 'DELETE' } -Times 0
            (Get-Content -LiteralPath $checkpoint -Raw) | Should -Not -Match 'SourceSecret|DifferentSecret'
        }

        It 'preserves and verifies supported direct links before deleting in full-fidelity mode' {
            $checkpoint = Join-Path $TestDrive 'full-fidelity-worker.csv'
            $sourceAccount = [pscustomobject]@{
                id = 'source-1'; name = 'root'; platformId = 'Unix'; userName = 'root'; safeName = 'Old'
                secretManagement = [pscustomobject]@{lastModifiedTime = 12345 }
            }
            $spec = [pscustomobject]@{
                ExistingContext = [pscustomobject]@{PlatformToken = 'x' }
                Accounts = @([pscustomobject]@{
                        OldSafe = 'Old'; NewSafe = 'New'; SourceAccountId = 'source-1'; AccountName = 'root'; PlatformId = 'Unix'
                        Account = $sourceAccount
                    })
                CheckpointPath = $checkpoint; RunId = 'run'; Attempt = 1; WorkerId = 'worker-001'
                DetailMode = 'Inventory'; MaxGetRetries = 1; Reason = 'test'; RelationshipMode = 'FullFidelity'
                DeploymentType = 'ispss'; MovingAccountLookup = @{'id:source-1' = $true; "name:old`0root" = $true }
            }
            Mock Invoke-FastPASApiRequest {
                if ($Method -eq 'GET' -and $Path -eq 'ExtendedAccounts/source-1/LinkedAccounts') {
                    return [pscustomobject]@{LinkedAccounts = @([pscustomobject]@{extraPasswordIndex = 1; accountId = 'logon-1'; safe = 'Shared'; name = 'svc-logon'; folder = 'Root' }) }
                }
                if ($Method -eq 'GET' -and $Path -eq 'Accounts/source-1/account-dependents') {
                    return [pscustomobject]@{value = @() }
                }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts/source-1/Password/Retrieve') { return 'StableSecret' }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts') { return [pscustomobject]@{id = 'destination-1' } }
                if ($Method -eq 'GET' -and $Path -eq 'Accounts/destination-1') {
                    return [pscustomobject]@{id = 'destination-1'; name = 'root'; safeName = 'New'; platformId = 'Unix' }
                }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts/destination-1/Password/Retrieve') { return 'StableSecret' }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts/destination-1/LinkAccount') { return $null }
                if ($Method -eq 'GET' -and $Path -eq 'ExtendedAccounts/destination-1/LinkedAccounts') {
                    return [pscustomobject]@{LinkedAccounts = @([pscustomobject]@{extraPasswordIndex = 1; accountId = 'logon-1'; safe = 'Shared'; name = 'svc-logon'; folder = 'Root' }) }
                }
                if ($Method -eq 'GET' -and $Path -eq 'Accounts/source-1') { return $sourceAccount }
                if ($Method -eq 'DELETE' -and $Path -eq 'Accounts/source-1') { return $null }
                throw "Unexpected request: $Method $Path"
            }
            $row = @(Invoke-FastPASAccountTransferWorker -WorkerSpec $spec)[0]
            $row.Status | Should -Be 'Completed' -Because $row.Issue
            Should -Invoke Invoke-FastPASApiRequest -ParameterFilter { $Method -eq 'POST' -and $Path -eq 'Accounts/destination-1/LinkAccount' } -Times 1
            Should -Invoke Invoke-FastPASApiRequest -ParameterFilter { $Method -eq 'POST' -and $Path -eq 'Accounts/source-1/Password/Retrieve' } -Times 2
            Should -Invoke Invoke-FastPASApiRequest -ParameterFilter { $Method -eq 'DELETE' -and $Path -eq 'Accounts/source-1' } -Times 1
            (Get-Content -LiteralPath $checkpoint -Raw) | Should -Not -Match 'StableSecret'
        }

        It 'recreates and verifies a Microsoft service dependent before deleting the source' {
            $checkpoint = Join-Path $TestDrive 'dependent-preserve-worker.csv'
            $sourceAccount = [pscustomobject]@{
                id = 'source-1'; name = 'svc-main'; platformId = 'WinDomain'; userName = 'svc-main'; safeName = 'Old'
                secretManagement = [pscustomobject]@{lastModifiedTime = 12345 }
            }
            $dependentDetail = [pscustomobject]@{
                id = 'dependent-1'; name = 'Windows Service - Spooler'; platformId = 'WinService'
                platformAccountProperties = [ordered]@{Address = 'server01'; ServiceName = 'Spooler'; LogonDomain = 'CORP' }
                secretManagement = [pscustomobject]@{automaticManagementEnabled = $false; manualManagementReason = 'Migration window' }
                linkedAccounts = @([pscustomobject]@{
                        extraPasswordIndex = 3; accountId = 'reconcile-1'; safe = 'Shared'; name = 'svc-reconcile'; folder = 'Root'
                    })
            }
            $spec = [pscustomobject]@{
                ExistingContext = [pscustomobject]@{PlatformToken = 'x' }
                Accounts = @([pscustomobject]@{
                        OldSafe = 'Old'; NewSafe = 'New'; SourceAccountId = 'source-1'; AccountName = 'svc-main'; PlatformId = 'WinDomain'
                        Account = $sourceAccount
                    })
                CheckpointPath = $checkpoint; RunId = 'run'; Attempt = 1; WorkerId = 'worker-001'
                DetailMode = 'Inventory'; MaxGetRetries = 1; Reason = 'test'; RelationshipMode = 'FullFidelity'
                DeploymentType = 'ispss'; MovingAccountLookup = @{}
            }
            Mock Invoke-FastPASApiRequest {
                if ($Path -eq 'ExtendedAccounts/source-1/LinkedAccounts') { return [pscustomobject]@{LinkedAccounts = @() } }
                if ($Path -eq 'Accounts/source-1/account-dependents') { return [pscustomobject]@{value = @([pscustomobject]@{id = 'dependent-1' }) } }
                if ($Method -eq 'GET' -and $Path -eq 'Accounts/source-1/account-dependents/dependent-1') { return $dependentDetail }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts/source-1/Password/Retrieve') { return 'StableServiceSecret' }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts') { return [pscustomobject]@{id = 'destination-1' } }
                if ($Method -eq 'GET' -and $Path -eq 'Accounts/destination-1') {
                    return [pscustomobject]@{id = 'destination-1'; name = 'svc-main'; safeName = 'New'; platformId = 'WinDomain' }
                }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts/destination-1/Password/Retrieve') { return 'StableServiceSecret' }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts/destination-1/account-dependents') {
                    $Body.platformId | Should -Be 'WinService'
                    $Body.platformAccountProperties.ServiceName | Should -Be 'Spooler'
                    return [pscustomobject]@{id = 'destination-dependent-1' }
                }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts/destination-1/account-dependents/destination-dependent-1/link-accounts') {
                    $Body.accountID | Should -Be 'reconcile-1'
                    $Body.extraPasswordIndex | Should -Be 3
                    return $null
                }
                if ($Method -eq 'GET' -and $Path -eq 'Accounts/destination-1/account-dependents/destination-dependent-1') {
                    return [pscustomobject]@{
                        id = 'destination-dependent-1'; name = 'Windows Service - Spooler'; platformId = 'WinService'
                        platformAccountProperties = [ordered]@{LogonDomain = 'CORP'; ServiceName = 'Spooler'; Address = 'server01' }
                        secretManagement = [pscustomobject]@{manualManagementReason = 'Migration window'; automaticManagementEnabled = $false }
                        linkedAccounts = @([pscustomobject]@{
                                extraPasswordIndex = 3; accountId = 'reconcile-1'; safe = 'Shared'; name = 'svc-reconcile'; folder = 'Root'
                            })
                    }
                }
                if ($Method -eq 'GET' -and $Path -eq 'Accounts/source-1') { return $sourceAccount }
                if ($Method -eq 'DELETE' -and $Path -eq 'Accounts/source-1') { return $null }
                throw "Unexpected request: $Method $Path"
            }
            $row = @(Invoke-FastPASAccountTransferWorker -WorkerSpec $spec)[0]
            $row.Status | Should -Be 'Completed' -Because $row.Issue
            $row.PreservedDependents | Should -Be 1
            $row.PreservedDependentLinks | Should -Be 1
            Should -Invoke Invoke-FastPASApiRequest -ParameterFilter { $Method -eq 'DELETE' -and $Path -eq 'Accounts/source-1' } -Times 1
            (Get-Content -LiteralPath $checkpoint -Raw) | Should -Not -Match 'StableServiceSecret'
        }

        It 'retains the source when a recreated dependent differs from its source definition' {
            $checkpoint = Join-Path $TestDrive 'dependent-mismatch-worker.csv'
            $sourceAccount = [pscustomobject]@{
                id = 'source-1'; name = 'svc-main'; platformId = 'WinDomain'; userName = 'svc-main'; safeName = 'Old'
                secretManagement = [pscustomobject]@{lastModifiedTime = 12345 }
            }
            $spec = [pscustomobject]@{
                ExistingContext = [pscustomobject]@{PlatformToken = 'x' }
                Accounts = @([pscustomobject]@{
                        OldSafe = 'Old'; NewSafe = 'New'; SourceAccountId = 'source-1'; AccountName = 'svc-main'; PlatformId = 'WinDomain'
                        Account = $sourceAccount
                    })
                CheckpointPath = $checkpoint; RunId = 'run'; Attempt = 1; WorkerId = 'worker-001'
                DetailMode = 'Inventory'; MaxGetRetries = 1; Reason = 'test'; RelationshipMode = 'FullFidelity'
                DeploymentType = 'ispss'; MovingAccountLookup = @{}
            }
            Mock Get-FastPASAccountTransferRelationshipState {
                return [pscustomobject]@{
                    Links = @(); Unsupported = @()
                    Dependents = @([pscustomobject]@{
                            SourceDependentId = 'dependent-1'; Name = 'Windows Service - Spooler'
                            PlatformId = 'WinService'
                            Body = [ordered]@{
                                name = 'Windows Service - Spooler'; platformId = 'WinService'
                                platformAccountProperties = [ordered]@{Address = 'server01'; ServiceName = 'Spooler' }
                                secretManagement = [ordered]@{automaticManagementEnabled = $false }
                            }
                            Links = @()
                        })
                }
            }
            Mock Test-FastPASDependentTransferBody {
                return [pscustomobject]@{Success = $false; Differences = @('platformAccountProperties') }
            }
            Mock Invoke-FastPASApiRequest {
                if ($Method -eq 'POST' -and $Path -eq 'Accounts/source-1/Password/Retrieve') { return 'StableServiceSecret' }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts') { return [pscustomobject]@{id = 'destination-1' } }
                if ($Method -eq 'GET' -and $Path -eq 'Accounts/destination-1') {
                    return [pscustomobject]@{id = 'destination-1'; name = 'svc-main'; safeName = 'New'; platformId = 'WinDomain' }
                }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts/destination-1/Password/Retrieve') { return 'StableServiceSecret' }
                if ($Method -eq 'POST' -and $Path -eq 'Accounts/destination-1/account-dependents') {
                    return [pscustomobject]@{id = 'destination-dependent-1' }
                }
                if ($Method -eq 'GET' -and $Path -eq 'Accounts/destination-1/account-dependents/destination-dependent-1') {
                    return [pscustomobject]@{
                        id = 'destination-dependent-1'; name = 'Windows Service - Spooler'; platformId = 'WinService'
                        platformAccountProperties = [ordered]@{Address = 'server01'; ServiceName = 'WrongService' }
                        secretManagement = [ordered]@{automaticManagementEnabled = $false }
                    }
                }
                throw "Unexpected request: $Method $Path"
            }
            $row = @(Invoke-FastPASAccountTransferWorker -WorkerSpec $spec)[0]
            $row.Status | Should -Be 'DependentPreservationFailed'
            $row.Issue | Should -Match 'platformAccountProperties'
            Should -Invoke Invoke-FastPASApiRequest -ParameterFilter { $Method -eq 'DELETE' } -Times 0
            (Get-Content -LiteralPath $checkpoint -Raw) | Should -Not -Match 'StableServiceSecret'
        }

        It 'detects a changed platform-specific dependent field regardless of property order' {
            $expected = [ordered]@{
                name = 'Windows Service - Spooler'; platformId = 'WinService'
                platformAccountProperties = [ordered]@{Address = 'server01'; ServiceName = 'Spooler' }
                secretManagement = [ordered]@{automaticManagementEnabled = $false }
            }
            $actual = [pscustomobject]@{
                name = 'Windows Service - Spooler'; platformId = 'WinService'
                platformAccountProperties = [ordered]@{ServiceName = 'WrongService'; Address = 'server01' }
                secretManagement = [ordered]@{automaticManagementEnabled = $false }
            }
            $verification = Test-FastPASDependentTransferBody -ExpectedBody $expected -Actual $actual
            $verification.Success | Should -BeFalse
            $verification.Differences | Should -Contain 'platformAccountProperties'
        }

        It 'uses the self-hosted dependent endpoint for on-premises and standalone profiles' {
            Mock Invoke-FastPASWorkerApiRequest {
                if ($Path -eq 'ExtendedAccounts/source-1/LinkedAccounts') { return [pscustomobject]@{LinkedAccounts = @() } }
                if ($Path -eq 'Accounts/source-1/dependentAccounts') { return [pscustomobject]@{value = @() } }
                throw "Unexpected request: $Method $Path"
            }
            $state = Get-FastPASAccountTransferRelationshipState -Context ([pscustomobject]@{PlatformToken = 'x' }) `
                -Account ([pscustomobject]@{id = 'source-1' }) -AccountId 'source-1' -DeploymentType 'onprem' -MaxGetRetries 1
            $state.Dependents.Count | Should -Be 0
            $state.Unsupported.Count | Should -Be 0
            Should -Invoke Invoke-FastPASWorkerApiRequest -ParameterFilter { $Path -eq 'Accounts/source-1/dependentAccounts' } -Times 1
        }
    }
}
