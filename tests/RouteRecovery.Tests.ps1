Import-Module (Join-Path $PSScriptRoot '../FastPAS.PowerShell.psd1') -Force
Describe 'ISPSS request route recovery' {
    InModuleScope FastPAS.PowerShell {
        BeforeEach {
            $script:routeContext = [pscustomobject]@{
                Profile = [pscustomobject]@{ Id = 'test'; Name = 'test'; VaultApiBaseUrl = 'https://tenant.invalid/api' }
                DeploymentType = 'ispss'; Disconnected = $false; PlatformToken = 'synthetic'
                AuthorizationHeader = 'Bearer synthetic'; ExpiresAt = [DateTimeOffset]::UtcNow.AddHours(1)
                ApiEndpointProbe = @()
            }
            Mock Set-FastPASProfileApiBaseUrl { $ProfileRecord.VaultApiBaseUrl = $VaultApiBaseUrl }
            Mock Update-FastPASContextToken { throw 'Unexpected login' }
            Mock Invoke-FastPASRawRequest {
                if ($Uri -clike 'https://tenant.invalid/PasswordVault/API/*') {
                    return [pscustomobject]@{StatusCode = 200; Data = [pscustomobject]@{value = @()}; Raw = '{}'}
                }
                [pscustomobject]@{StatusCode = 403; Data = $null; Raw = ''}
            }
        }
        It 'reuses the token, preserves the query, saves the verified route and uses it next time' {
            $null = Invoke-FastPASApiRequest $script:routeContext GET Accounts -Query @{filter = 'safeName eq A B'; offset = 500; limit = 500}
            $script:routeContext.Profile.VaultApiBaseUrl | Should -BeExactly 'https://tenant.invalid/PasswordVault/API'
            Should -Invoke Set-FastPASProfileApiBaseUrl -Times 1 -Exactly
            Should -Invoke Invoke-FastPASRawRequest -Times 1 -ParameterFilter {
                $Uri -clike '*/PasswordVault/API/Accounts?*' -and $Uri -match 'filter=safeName%20eq%20A%20B' -and
                $Uri -match 'offset=500' -and $Uri -match 'limit=500' -and $Headers.Authorization -ceq 'Bearer synthetic'
            }
            $null = Invoke-FastPASApiRequest $script:routeContext GET Accounts
            Should -Invoke Invoke-FastPASRawRequest -Times 3 -Exactly
            Should -Invoke Update-FastPASContextToken -Times 0
        }
        It 'recovers in the reverse direction after a 404 and preserves pagination links' {
            $script:routeContext.Profile.VaultApiBaseUrl = 'https://tenant.invalid/PasswordVault/API'
            Mock Invoke-FastPASRawRequest {
                if ($Uri -clike 'https://tenant.invalid/api/*') { return [pscustomobject]@{StatusCode = 200; Data = @{value = @()}; Raw = '{}'} }
                [pscustomobject]@{StatusCode = 404; Data = $null; Raw = ''}
            }
            $null = Invoke-FastPASApiRequest $script:routeContext GET '/PasswordVault/API/Accounts?offset=500'
            Should -Invoke Invoke-FastPASRawRequest -Times 1 -ParameterFilter { $Uri -ceq 'https://tenant.invalid/api/Accounts?offset=500' }
        }
        It 'retains the profile and reports both failures without looping' {
            Mock Invoke-FastPASRawRequest { [pscustomobject]@{StatusCode = 403; Data = $null; Raw = ''} }
            { Invoke-FastPASApiRequest $script:routeContext GET Accounts } | Should -Throw '*Alternate GET route*403*'
            Should -Invoke Invoke-FastPASRawRequest -Times 2 -Exactly
            Should -Invoke Set-FastPASProfileApiBaseUrl -Times 0
        }
        It 'does not replay writes or NoRetry reads' {
            foreach ($verb in 'POST', 'PUT', 'PATCH', 'DELETE') {
                { Invoke-FastPASApiRequest $script:routeContext $verb Accounts } | Should -Throw '*403*'
            }
            { Invoke-FastPASApiRequest $script:routeContext GET Accounts -NoRetry } | Should -Throw '*403*'
            Should -Invoke Invoke-FastPASRawRequest -Times 5 -Exactly
            Should -Invoke Set-FastPASProfileApiBaseUrl -Times 0
        }
        It 'does not save HTML success or recover other deployments' {
            Mock Invoke-FastPASRawRequest {
                if ($Uri -clike '*/PasswordVault/API/*') { return [pscustomobject]@{StatusCode = 200; Data = '<html>Login</html>'; Raw = '<html>Login</html>'} }
                [pscustomobject]@{StatusCode = 403; Data = $null; Raw = ''}
            }
            { Invoke-FastPASApiRequest $script:routeContext GET Accounts } | Should -Throw '*403*'
            $script:routeContext.DeploymentType = 'onprem'
            { Invoke-FastPASApiRequest $script:routeContext GET Accounts } | Should -Throw '*403*'
            Should -Invoke Invoke-FastPASRawRequest -Times 3 -Exactly
            Should -Invoke Set-FastPASProfileApiBaseUrl -Times 0
        }
    }
}
