#Requires -Version 7
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
End-to-end test for Check-IngressExposure.ps1: runs the script's real main flow (discovery, per-instance analysis,
CSV and report output) against the synthetic tenant in fixtures/ingress-tenant.json. Only the Azure calls are
replaced: az, Resource Graph (Invoke-Graph) and the ARM reads (Get-Paged, Get-One). No Azure access needed.

The fixture holds eleven instances: no VNet with and without a private endpoint, External with Microsoft's
reference NSG behind an Application Gateway WAF, Internal locked down behind Front Door Premium over Private Link,
Internal with port 3443 open to the internet, External with a broad partner range and Traffic Manager, Internal
reached through Azure Firewall DNAT rules, a v2 and a Consumption instance that the tier rule leaves out, one with
an unrecognized SKU that is retained for review, and one in a subscription of another tenant that is never read.

Run:  Invoke-Pester ./tests
#>

BeforeAll {
    . (Join-Path $PSScriptRoot '../Apim-Helpers.ps1')   # the script dot-sources it at its top, which the loader below skips
    $scriptPath = Join-Path $PSScriptRoot '../Check-IngressExposure.ps1'
    $script:scriptText = Get-Content $scriptPath -Raw
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $scriptPath), [ref]$null, [ref]$null)
    $stubbed = 'Get-ArmToken', 'Invoke-Arm', 'Invoke-ArmGet', 'Invoke-Graph', 'Get-Paged', 'Get-One'
    foreach ($d in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
        if ($d.Name -in $stubbed) { continue }
        . ([scriptblock]::Create($d.Extent.Text))
    }
    $lines = $script:scriptText -split "`n"
    $discoveryLine = ($lines | Select-String -SimpleMatch '# Discovery:' | Select-Object -First 1).LineNumber
    foreach ($a in ($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and $args[0].Left.Extent.Text -like '$script:*' }, $false) |
            Where-Object { $_.Extent.StartLineNumber -lt $discoveryLine } | Sort-Object { $_.Extent.StartLineNumber })) {
        . ([scriptblock]::Create($a.Extent.Text))
    }
    # The main flow is everything after the Discovery banner; it runs inside Invoke-IngressFlow with the stubs below.
    $script:flow = ($lines[$discoveryLine..($lines.Count - 1)]) -join "`n"
    $script:fixture = Get-Content (Join-Path $PSScriptRoot 'fixtures/ingress-tenant.json') -Raw | ConvertFrom-Json

    # ---- stubs for everything that would touch Azure ----
    # az is reached through Invoke-AzJson (`az <args> --output json`), which checks $LASTEXITCODE after the call
    $script:azCalls = [System.Collections.Generic.List[string]]::new()
    function az {
        $a = "$args"; $script:azCalls.Add($a); $global:LASTEXITCODE = 0
        if ($a -match 'account show') { return (@{ id = $script:fixture.accounts[0].id; tenantId = $script:fixture.tenantId } | ConvertTo-Json -Compress) }
        if ($a -match 'account list') { return ($script:fixture.accounts | ConvertTo-Json -AsArray -Depth 5) }
        throw "unexpected az call: $a"
    }
    function Invoke-Graph([string]$Query, [string[]]$Subs) {
        $f = $script:fixture
        $map = [ordered]@{
            "microsoft.apimanagement/service'" = $f.apim; "microsoft.network/virtualnetworks'" = $f.subnets; "microsoft.network/networksecuritygroups'" = $f.nsgs
            "microsoft.network/publicipaddresses'" = $f.publicIps; "microsoft.network/applicationgateways'" = $f.appGateways
            "microsoft.network/applicationgatewaywebapplicationfirewallpolicies'" = $f.agwWafPolicies
            "microsoft.network/frontdoorwebapplicationfirewallpolicies'" = $f.fdWafPolicies; "microsoft.network/frontdoors'" = $f.classicFrontDoors
            "microsoft.cdn/profiles'" = $f.afdProfiles; "microsoft.network/trafficmanagerprofiles'" = $f.trafficManagerProfiles
            "microsoft.network/azurefirewalls'" = $f.firewalls; "microsoft.network/firewallpolicies'" = $f.firewallPolicies
            "microsoft.network/ipgroups'" = $f.ipGroups; "microsoft.network/privateendpoints'" = $f.privateEndpoints
        }
        foreach ($k in $map.Keys) {
            if ($Query -match [regex]::Escape("type =~ '$k")) { return @($map[$k] | Where-Object { -not $_.subscriptionId -or $_.subscriptionId -in $Subs }) }
        }
        throw "unexpected Resource Graph query: $Query"
    }
    # Activity Log: the fixture's events for the queried resource group, resource (with its child resources, or without
    # them when $script:activityUriMode is 'exact') or subscription (its first pages, for the child-resource check;
    # $script:activityHideChildren leaves that check nothing to work with). $script:activityFailRg and
    # $script:activityFailId simulate an unreadable resource group or resource.
    $script:activityFailRg = ''; $script:activityFailId = ''; $script:activityUriMode = 'children'; $script:activityHideChildren = $false
    $script:activityQueries = [System.Collections.Generic.List[string]]::new()
    function Get-Paged([string]$Url, [int]$MaxPages = 0, [string]$Label = '') {
        if ($Url -match '^https://management\.azure\.com/subscriptions/([^/]+)/providers/Microsoft\.Insights/eventtypes/management/values\?') {
            $sub = $Matches[1]
            $script:activityQueries.Add($Url)
            $filter = [uri]::UnescapeDataString($Url)
            if ($filter -notmatch "eventTimestamp ge '[^']+' and eventTimestamp le '[^']+'") { throw "Activity Log query without a time window: $Url" }
            $fail = { $script:failures += [pscustomobject]@{ url = $Url; error = 'HTTP 403 AuthorizationFailed' } }
            $inSub = @($script:fixture.activityLog | Where-Object { "$($_.resourceId)" -match "^/subscriptions/$([regex]::Escape($sub))/" })
            if ($filter -match "resourceUri eq '([^']+)'") {
                $id = $Matches[1].TrimEnd('/')
                if (($script:activityFailId -and $id -ieq $script:activityFailId) -or ($script:activityFailRg -and $id -match "/resourceGroups/$([regex]::Escape($script:activityFailRg))/")) { & $fail; return }
                return @($inSub | Where-Object { $r = "$($_.resourceId)".TrimEnd('/'); $r -ieq $id -or ($script:activityUriMode -ne 'exact' -and $r.StartsWith("$id/", [StringComparison]::OrdinalIgnoreCase)) })
            }
            if ($filter -match "resourceGroupName eq '([^']+)'") {
                $rg = $Matches[1]
                if ($rg -ieq $script:activityFailRg) { & $fail; return }
                return @($inSub | Where-Object { "$($_.resourceId)" -match "/resourceGroups/$([regex]::Escape($rg))/" })
            }
            if ($MaxPages -le 0) { throw "unbounded subscription-wide Activity Log query: $Url" }
            return @($inSub | Where-Object { -not $script:activityHideChildren -or -not (Get-ParentResourceId "$($_.resourceId)") })
        }
        $c = $script:fixture.afdChildren
        if ($Url -match '/afdEndpoints\?') { return @($c.endpoints) }
        if ($Url -match '/originGroups\?') { return @($c.originGroups) }
        if ($Url -match '/originGroups/([^/]+)/origins\?') { $og = $Matches[1]; return @($c.origins | Where-Object { $_.'_originGroup' -eq $og }) }
        if ($Url -match '/afdEndpoints/([^/]+)/routes\?') { $ep = $Matches[1]; return @($c.routes | Where-Object { $_.'_endpoint' -eq $ep }) }
        if ($Url -match '/customDomains\?') { return @($c.customDomains) }
        if ($Url -match '/securityPolicies\?') { return @($c.securityPolicies) }
        if ($Url -match '/firewallPolicies/([^/]+)/ruleCollectionGroups\?') { $pol = $Matches[1]; return @($script:fixture.ruleCollectionGroups | Where-Object { $_.'_policy' -eq $pol }) }
        throw "unexpected ARM list: $Url"
    }
    function Get-One([string]$Url) {
        if ($Url -match '/service/([^/]+)/policies/policy\?') {
            $name = $Matches[1]
            # rawxml returns policy expressions unescaped, which does not parse: the script must ask for format=xml
            if ($Url -notmatch '[?&]format=xml(&|$)') { throw "global policy must be requested as format=xml: $Url" }
            $p = $script:fixture.policies | Where-Object { $_.apim -eq $name } | Select-Object -First 1
            $xml = if ($p) { $p.xml } else { $script:fixture.defaultPolicyXml }
            return [pscustomobject]@{ properties = [pscustomobject]@{ format = $(if ($p -and $p.format) { "$($p.format)" } else { 'xml' }); value = $xml } }
        }
        throw "unexpected ARM get: $Url"
    }
    # Runs the main flow with the script's parameters as local variables; console output goes to console.txt
    function Invoke-IngressFlow([string]$OutDir, [switch]$AllInstances, [switch]$IncludeConsumption, [string]$TenantId = '', [string]$ExposureDir = '',
                                [switch]$CheckGatewayPatch, [switch]$SkipChangeHistory, [datetime]$ChangesSince = '2026-11-01') {
        if (-not $ExposureDir) { $ExposureDir = Join-Path $OutDir 'no-exposure-dir' }   # no scope.csv there, so the tier rule applies
        $TightPrefixLength = 24; $TightPrefixLengthV6 = 48; $SkipPolicy = $false
        $script:failures = @()
        New-Item -ItemType Directory -Force $OutDir | Out-Null
        . ([scriptblock]::Create($script:flow)) *> (Join-Path $OutDir 'console.txt')
        [pscustomobject]@{ summary = @($summary); pathways = @($pathways); nsgRows = @($nsgRows); policyRows = @($policyRows); wafPolicyRows = @($wafPolicyRows)
                           patchRows = @($patchRows); changeRows = @($changeRows); outDir = $OutDir }
    }
}

Describe 'End-to-end run against the synthetic tenant' {
    BeforeAll {
        $script:run = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'default')
        $script:st = @{}; foreach ($s in $script:run.summary) { $script:st[$s.apim] = $s }
        $script:pw = @($script:run.pathways)
    }
    It 'analyses the Classic dedicated tiers and retains an unrecognized SKU (tier rule, no scope.csv)' {
        $script:run.summary.Count | Should -Be 8
        $script:st.ContainsKey('apim-v2-standard') | Should -BeFalse
        $script:st.ContainsKey('apim-consumption') | Should -BeFalse
        $script:st['apim-unknown-sku'].tierFamily | Should -Be 'Unknown'
        $script:st['apim-unknown-sku'].scope | Should -Match "unrecognized or missing SKU 'FutureTier': scope cannot be determined"
        $script:st['apim-unknown-sku'].ingressStatus | Should -Be 'OPEN'
        $script:st['apim-unknown-sku'].managementReach | Should -BeLike 'INTERNET*'
    }
    It 'never reads a subscription of another tenant' {
        $script:st.ContainsKey('apim-other-tenant') | Should -BeFalse
        Get-Content (Join-Path $script:run.outDir 'console.txt') -Raw | Should -Match 'Skipping 1 subscription\(s\) in 1 other tenant\(s\): 00000000-0000-0000-0000-00000000bbbb \(1\)'
    }
    It 'rates <Apim> <Status>' -TestCases @(
        @{ Apim = 'apim-none-open'; Status = 'OPEN' }, @{ Apim = 'apim-none-private'; Status = 'PRIVATE' }, @{ Apim = 'apim-external-ref'; Status = 'OPEN' }
        @{ Apim = 'apim-internal-locked'; Status = 'FILTERED' }, @{ Apim = 'apim-internal-3443-open'; Status = 'OPEN' }
        @{ Apim = 'apim-external-broad'; Status = 'BROAD' }, @{ Apim = 'apim-internal-dnat'; Status = 'OPEN' }
    ) { $script:st[$Apim].ingressStatus | Should -Be $Status }
    It 'puts the management endpoint where each mode leaves it' {
        $script:st['apim-none-open'].managementReach | Should -BeLike 'INTERNET*'
        $script:st['apim-none-private'].managementReach | Should -BeLike 'PRIVATE*'
        $script:st['apim-external-ref'].managementReach | Should -Be 'CONTROL-PLANE ONLY'
        $script:st['apim-internal-locked'].gatewayReach | Should -BeLike 'PRIVATE*'
        $script:st['apim-internal-3443-open'].managementReach | Should -BeLike 'INTERNET*'
        $script:st['apim-internal-3443-open'].nsg3443 | Should -Be 'OPEN'
        $script:st['apim-external-broad'].nsg443 | Should -Be 'BROAD'
        $script:st['apim-external-broad'].ipFilter | Should -BeLike 'allow (TIGHT)*'
        $script:st['apim-internal-locked'].fdidCheck | Should -BeTrue
        $script:st['apim-none-open'].nsg3443 | Should -Be ''
    }
    It 'finds the Application Gateway path and calls its WAF bypassable' {
        $row = @($script:pw | Where-Object { $_.apim -eq 'apim-external-ref' -and $_.pathway -eq 'Application Gateway' })
        $row.Count | Should -Be 1
        $row[0].wafVerdict | Should -Be 'PREVENTION'; $row[0].bypassable | Should -BeTrue; $row[0].sourceClass | Should -Be 'OPEN'
        $row[0].frontend | Should -BeLike '203.0.113.80:443*'
        $script:st['apim-external-ref'].wafBypassable | Should -BeTrue
    }
    It 'finds the Front Door Premium path over Private Link behind a prevention WAF' {
        $rows = @($script:pw | Where-Object { $_.apim -eq 'apim-internal-locked' -and $_.pathway -eq 'Front Door' })
        $rows.Count | Should -Be 2
        $rows.frontend | Should -Contain 'api.fabrikam.test'
        $rows[0].wafVerdict | Should -Be 'PREVENTION'; $rows[0].bypassable | Should -BeFalse; $rows[0].detail | Should -Match 'over Private Link'
        $script:st['apim-internal-locked'].wafBypassable | Should -BeFalse
    }
    It 'finds the classic Front Door path with a detection-only WAF' {
        $row = @($script:pw | Where-Object { $_.apim -eq 'apim-none-open' -and $_.pathway -eq 'Front Door (classic)' })
        $row.Count | Should -Be 1
        $row[0].wafVerdict | Should -Be 'DETECTION ONLY'; $row[0].frontend | Should -Be 'fd-classic-legacy.azurefd.net'
    }
    It 'finds the Traffic Manager, DNAT and private endpoint paths' {
        ($script:pw | Where-Object { $_.apim -eq 'apim-external-broad' -and $_.pathway -eq 'Traffic Manager' }).sourceClass | Should -Be 'BROAD'
        $dnat = @($script:pw | Where-Object { $_.apim -eq 'apim-internal-dnat' -and $_.pathway -eq 'Azure Firewall DNAT' })
        $dnat.Count | Should -Be 2
        ($dnat | Where-Object endpoint -eq 'management endpoint (3443)').sourceClass | Should -Be 'TIGHT'
        ($dnat | Where-Object endpoint -ne 'management endpoint (3443)').sourceClass | Should -Be 'OPEN'
        ($script:pw | Where-Object { $_.apim -eq 'apim-none-private' -and $_.pathway -eq 'private endpoint' }).sourceClass | Should -Be 'PRIVATE'
    }
    It 'reports the NSG rules against the reference' {
        # the Internet allow plus the synthesised VirtualNetwork and AzureLoadBalancer defaults all admit 3443
        $e = @($script:run.nsgRows | Where-Object { $_.apim -eq 'apim-internal-3443-open' -and $_.port -eq 3443 -and $_.effective })
        $e.Count | Should -Be 3
        $open = @($e | Where-Object sourceClass -eq 'OPEN')
        $open.Count | Should -Be 1; $open[0].source | Should -Be 'Internet'; $open[0].assessment | Should -BeLike 'OPEN*'
        $c = @($script:run.nsgRows | Where-Object { $_.apim -eq 'apim-external-ref' -and $_.port -eq 3443 -and $_.effective })
        $c[0].assessment | Should -BeLike 'expected*'
        $other = @($script:run.nsgRows | Where-Object { $_.apim -eq 'apim-internal-3443-open' -and $_.port -eq 'other' })
        $other.Count | Should -Be 1; $other[0].source | Should -Be '203.0.0.0/8'
        $b = @($script:run.nsgRows | Where-Object { $_.apim -eq 'apim-external-broad' -and $_.port -eq 443 -and $_.rule -eq 'AllowPartnerRange' })
        $b[0].effective | Should -BeTrue; $b[0].partiallyDeniedBy | Should -Match 'DenyOneBadHost'
    }
    It 'reads the global policies' {
        ($script:run.policyRows | Where-Object apim -eq 'apim-internal-locked').fdidCheck | Should -BeTrue
        ($script:run.policyRows | Where-Object apim -eq 'apim-external-broad').ipFilterClass | Should -Be 'TIGHT'
        ($script:run.policyRows | Where-Object apim -eq 'apim-none-open').ipFilterAction | Should -Be ''
    }
    It 'rates the WAF policies' {
        ($script:run.wafPolicyRows | Where-Object policy -eq 'waf-agw-prevention').verdict | Should -Be 'PREVENTION'
        ($script:run.wafPolicyRows | Where-Object policy -eq 'waffddetection').verdict | Should -Be 'DETECTION ONLY'
        ($script:run.wafPolicyRows | Where-Object policy -eq 'waffdprevention').usedBy | Should -Be 'apim-internal-locked'
    }
    It 'writes every output file and a report that names the open instances' {
        foreach ($f in 'ingress-summary.csv', 'ingress-pathways.csv', 'nsg-inbound-rules.csv', 'waf-policies.csv', 'waf-custom-rules.csv', 'apim-policy-controls.csv', 'failed-calls.csv', 'ingress-report.md') {
            Test-Path (Join-Path $script:run.outDir $f) | Should -BeTrue -Because "$f must exist"
        }
        $report = Get-Content (Join-Path $script:run.outDir 'ingress-report.md') -Raw
        $report | Should -Match 'apim-internal-3443-open'
        $report | Should -Match 'WAF BYPASSABLE'
        @(Import-Csv (Join-Path $script:run.outDir 'ingress-summary.csv')).Count | Should -Be 8
    }
}

Describe 'End-to-end run with -AllInstances' {
    It 'analyses v2 and Consumption instances without a 3443 endpoint' {
        $run = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'all') -AllInstances
        $run.summary.Count | Should -Be 10
        @($run.summary.apim) | Should -Not -Contain 'apim-other-tenant'
        $v2 = $run.summary | Where-Object apim -eq 'apim-v2-standard'
        $v2.managementReach | Should -BeLike 'n/a*'; $v2.ingressStatus | Should -Be 'OPEN'
        ($run.summary | Where-Object apim -eq 'apim-consumption').managementReach | Should -BeLike 'n/a*'
    }
}

Describe 'End-to-end run with -TenantId' {
    It 'reads the named tenant without asking az for the current account, also before any native command has run' {
        $previous = $global:LASTEXITCODE
        try {
            $global:LASTEXITCODE = $null   # a fresh pwsh process: the old inline check read this as a failure
            $script:azCalls.Clear()
            $run = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'tenant') -TenantId '00000000-0000-0000-0000-00000000aaaa'
            $run.summary.Count | Should -Be 8
            @($script:azCalls | Where-Object { $_ -match 'account show' }).Count | Should -Be 0
            @($script:azCalls | Where-Object { $_ -match 'account list' }).Count | Should -Be 1
        } finally { $global:LASTEXITCODE = $previous }
    }
    It 'fails clearly when the named tenant has no enabled subscriptions' {
        { Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'tenant-empty') -TenantId '00000000-0000-0000-0000-00000000cccc' } |
            Should -Throw '*No enabled subscriptions in tenant 00000000-0000-0000-0000-00000000cccc*'
    }
}

Describe 'End-to-end run with a scope file from Check-ApimExposure.ps1' {
    BeforeAll {
        $script:exposureDir = Join-Path $TestDrive 'exposure'
        New-Item -ItemType Directory -Force $script:exposureDir | Out-Null
        $prefix = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-apim/providers/Microsoft.ApiManagement/service/'
        @(
            [pscustomobject]@{ id = "${prefix}apim-none-open"; inScope = 'False'; reason = 'not listed by Microsoft' }
            [pscustomobject]@{ id = "${prefix}apim-v2-standard"; inScope = 'True'; reason = 'listed by Microsoft, but now a v2 tier (migrated after the incident?)' }
            [pscustomobject]@{ id = "${prefix}apim-unknown-sku"; inScope = 'False'; reason = 'not listed by Microsoft' }
        ) | Export-Csv (Join-Path $script:exposureDir 'scope.csv')
    }
    It 'applies the file, keeps an unrecognized SKU for review and falls back to the tier rule for instances the file does not know' {
        $run = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'scoped') -ExposureDir $script:exposureDir
        $names = @($run.summary.apim)
        $names | Should -Not -Contain 'apim-none-open'
        $names | Should -Contain 'apim-v2-standard'
        $names | Should -Contain 'apim-unknown-sku'
        $run.summary.Count | Should -Be 8
        ($run.summary | Where-Object apim -eq 'apim-v2-standard').scope | Should -Be 'scope.csv: listed by Microsoft, but now a v2 tier (migrated after the incident?)'
        ($run.summary | Where-Object apim -eq 'apim-v2-standard').managementReach | Should -BeLike 'n/a*'
        ($run.summary | Where-Object apim -eq 'apim-external-ref').scope | Should -Match 'Classic dedicated tier'
        Get-Content (Join-Path $TestDrive 'scoped/console.txt') -Raw | Should -Match 'apim-external-ref is missing from .*scope\.csv; applying the tier fallback'
    }
    It 'stops on a malformed scope file instead of silently excluding instances' {
        $bad = Join-Path $TestDrive 'exposure-bad'
        New-Item -ItemType Directory -Force $bad | Out-Null
        [pscustomobject]@{ id = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-apim/providers/Microsoft.ApiManagement/service/apim-none-open'; inScope = 'maybe' } |
            Export-Csv (Join-Path $bad 'scope.csv')
        { Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'scoped-bad') -ExposureDir $bad } | Should -Throw '*Expected True or False*'
    }
}

Describe 'End-to-end run: change history since the exposure window' {
    BeforeAll {
        $script:activityFailRg = ''
        $script:activityQueries.Clear()   # count only this run's Activity Log queries
        $script:hist = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'history')
        $script:histQueries = @($script:activityQueries | ForEach-Object { [uri]::UnescapeDataString($_) })   # this run's queries, decoded
        $script:hs = @{}; foreach ($s in $script:hist.summary) { $script:hs[$s.apim] = $s }
    }
    It 'flags an NSG rule change on the APIM subnet, once, in its own case-insensitive resource group' {
        $script:hs['apim-internal-3443-open'].changesSince | Should -BeLike 'CHANGED: 1 change(s) since 2026-11-01, last 2026-11-20T09:15:30Z'
        $rows = @($script:hist.changeRows | Where-Object apim -eq 'apim-internal-3443-open')
        $rows.Count | Should -Be 1
        $rows[0].operation | Should -Be 'Microsoft.Network/networkSecurityGroups/securityRules/write'
        $rows[0].caller | Should -Be 'admin@contoso.test'
    }
    It 'ignores a diagnostic setting written under that NSG' {
        @($script:hist.changeRows | Where-Object { $_.resourceId -like '*diagnosticSettings*' }).Count | Should -Be 0
    }
    It 'keeps both rules a deployment wrote under one correlation ID' {
        $script:hs['apim-external-broad'].changesSince | Should -BeLike 'CHANGED: 2 change(s)*'
        @($script:hist.changeRows | Where-Object { $_.apim -eq 'apim-external-broad' -and $_.correlationId -eq 'c7' }).Count | Should -Be 2
    }
    It 'flags a rule change on the NSG of the Application Gateway subnet in front of the instance' {
        $script:hs['apim-external-ref'].changesSince | Should -BeLike 'CHANGED: 1 change(s)*'
        $rows = @($script:hist.changeRows | Where-Object apim -eq 'apim-external-ref')
        $rows.Count | Should -Be 1
        $rows[0].resourceId | Should -BeLike '*/networkSecurityGroups/nsg-agw/securityRules/*'
    }
    It 'flags a service update on an instance without a VNet' {
        $script:hs['apim-none-open'].changesSince | Should -BeLike 'CHANGED: 1 change(s)*2026-11-19T14:00:00Z'
    }
    It 'flags a change to a WAF policy in front of the instance' {
        $script:hs['apim-internal-locked'].changesSince | Should -BeLike 'CHANGED: 1 change(s)*'
        ($script:hist.changeRows | Where-Object apim -eq 'apim-internal-locked').resource | Should -Be 'waffdprevention'
    }
    It 'ignores API deployments and failed writes' {
        # apim-external-ref carries an API deployment and a failed NSG write in the fixture; only the gateway-subnet NSG rule counts
        @($script:hist.changeRows | Where-Object { $_.apim -eq 'apim-external-ref' -and ($_.operation -like '*apis*' -or $_.resourceId -like '*nsg-apim-ext*') }).Count | Should -Be 0
        $script:hs['apim-internal-dnat'].changesSince | Should -Be 'no changes since 2026-11-01'
    }
    It 'checks -ChangesSince before reading anything' {
        { Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'history-future') -ChangesSince '2099-01-01' } | Should -Throw '*ChangesSince must be in the past*'
        $run = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'history-old') -ChangesSince '2025-01-01'
        Get-Content (Join-Path $run.outDir 'console.txt') -Raw | Should -Match 'The Activity Log keeps 90 days; reading changes from 20\d\d-\d\d-\d\d instead of 2025-01-01'
        ($run.summary | Where-Object apim -eq 'apim-internal-dnat').changesSince | Should -BeLike 'no changes since 20*'
    }
    It 'reads each watched resource once (the check''s own query aside), after checking on the subscription''s own log that a resource-scoped query returns child resources' {
        Get-Content (Join-Path $script:hist.outDir 'console.txt') -Raw | Should -Match "returns child resources \(checked on nsg-apim-int-open/AllowInternet3443\)"
        @($script:histQueries | Where-Object { $_ -match 'resourceGroupName eq' }).Count | Should -Be 0
        @($script:histQueries | Where-Object { $_ -notmatch 'resourceUri eq' }).Count | Should -Be 1   # the subscription's first pages, for the check
        # the check asks for the parent in lower case, as the event records it in mixed case; the instance that watches the NSG then reads it in full
        @($script:histQueries | Where-Object { $_ -cmatch "resourceUri eq '/subscriptions/[^']*/networksecuritygroups/nsg-apim-int-open'" }).Count | Should -Be 2
        $repeated = @($script:histQueries | Group-Object | Where-Object Count -gt 1)
        $repeated.Count | Should -Be 1   # the check's bounded read of nsg-apim-int-open is not cached; the instance that watches it reads it again
        $repeated[0].Name | Should -Match "resourceUri eq '[^']*/networksecuritygroups/nsg-apim-int-open'"
        $repeated[0].Count | Should -Be 2
        Get-Content (Join-Path $script:hist.outDir 'ingress-report.md') -Raw | Should -Match 'The log was read per watched resource \(Azure confirmed on nsg-apim-int-open/AllowInternet3443 that a resource-scoped query returns child resources\)\.'
        @($script:hist.summary | Where-Object changesRead -ne 'per resource').Count | Should -Be 0
    }
    It 'reads whole resource groups when the child resources do not come back, with the same result' {
        $script:activityUriMode = 'exact'; $script:activityQueries.Clear()
        try { $run = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'history-exact') } finally { $script:activityUriMode = 'children' }
        Get-Content (Join-Path $run.outDir 'console.txt') -Raw | Should -Match "a resource-scoped query for nsg-apim-int-open, asked in another letter case, did not return its child AllowInternet3443"
        @($script:activityQueries | Where-Object { [uri]::UnescapeDataString($_) -match 'resourceGroupName eq' }).Count | Should -BeGreaterThan 0
        foreach ($name in $script:hs.Keys) { ($run.summary | Where-Object apim -eq $name).changesSince | Should -Be $script:hs[$name].changesSince }
        @(Import-Csv (Join-Path $run.outDir 'network-changes.csv')).Count | Should -Be 6
        Get-Content (Join-Path $run.outDir 'ingress-report.md') -Raw | Should -Match 'The log was read per resource group \(a resource-scoped query for nsg-apim-int-open, asked in another letter case, did not return its child AllowInternet3443\)\.'
        @($run.summary | Where-Object changesRead -ne 'per resource group').Count | Should -Be 0
    }
    It 'reads whole resource groups when no child-resource event is there to check with' {
        $script:activityHideChildren = $true
        try { $run = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'history-unchecked') } finally { $script:activityHideChildren = $false }
        Get-Content (Join-Path $run.outDir 'console.txt') -Raw | Should -Match 'no child-resource event in the first pages of subscription 00000000-0000-0000-0000-000000000001'
        foreach ($name in $script:hs.Keys) { ($run.summary | Where-Object apim -eq $name).changesSince | Should -Be $script:hs[$name].changesSince }
        Get-Content (Join-Path $run.outDir 'ingress-report.md') -Raw | Should -Match 'The log was read per resource group \(subscription 00000000-0000-0000-0000-000000000001: no child-resource event in its first pages\)\.'
    }
    It 'labels a failed check query as harmless in failed-calls.csv and keeps the closing warning for real failures' {
        $script:activityFailRg = 'rg-net'
        try { $run = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'history-fail-check') } finally { $script:activityFailRg = '' }
        $rows = @(Import-Csv (Join-Path $run.outDir 'failed-calls.csv'))
        @($rows | Where-Object { $_.error -like 'check query, results unaffected (whole resource groups were read instead): HTTP 403*' }).Count | Should -Be 1
        @($rows | Where-Object { $_.error -like 'HTTP 403*' }).Count | Should -BeGreaterThan 0   # the resource-group read of rg-net itself
        $console = Get-Content (Join-Path $run.outDir 'console.txt') -Raw
        $console | Should -Match 'the check query on nsg-apim-int-open/AllowInternet3443 failed \(see failed-calls.csv\)'
        $console | Should -Match '1 API call\(s\) failed - see failed-calls.csv \(results for those resources are incomplete\)'
        Get-Content (Join-Path $run.outDir 'ingress-report.md') -Raw | Should -Match 'The log was read per resource group \(the check query on nsg-apim-int-open/AllowInternet3443 failed \(see failed-calls.csv\)\)\.'
    }
    It 'says unknown for the instance whose watched resource cannot be read' {
        $script:activityFailId = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-net/providers/Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/waffdprevention'
        try { $run = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'history-fail-id') } finally { $script:activityFailId = '' }
        ($run.summary | Where-Object apim -eq 'apim-internal-locked').changesSince | Should -Be 'unknown (Activity Log not readable for waffdprevention)'
        ($run.summary | Where-Object apim -eq 'apim-internal-3443-open').changesSince | Should -BeLike 'CHANGED: 1 change(s)*'
    }
    It 'reports the changes in the report and network-changes.csv' {
        $report = Get-Content (Join-Path $script:hist.outDir 'ingress-report.md') -Raw
        $report | Should -Match '## Changes since 2026-11-01'
        $report | Should -Match 'securityRules/write'
        @(Import-Csv (Join-Path $script:hist.outDir 'network-changes.csv')).Count | Should -Be 6
        Get-Content (Join-Path $script:hist.outDir 'console.txt') -Raw | Should -Match "5 instance\(s\) had ingress-relevant changes"
    }
    It 'says unknown, not "no changes", when the Activity Log cannot be read' {
        $script:activityFailRg = 'rg-net'
        try { $run = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'history-fail') } finally { $script:activityFailRg = '' }
        ($run.summary | Where-Object apim -eq 'apim-external-ref').changesSince | Should -Be 'unknown (Activity Log not readable for rg-net)'
        ($run.summary | Where-Object apim -eq 'apim-none-open').changesSince | Should -BeLike 'CHANGED*'
        Get-Content (Join-Path $run.outDir 'ingress-report.md') -Raw | Should -Match 'Activity Log not readable'
    }
    It 'skips the Activity Log with -SkipChangeHistory' {
        $before = $script:activityQueries.Count
        $run = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'history-skip') -SkipChangeHistory
        $script:activityQueries.Count | Should -Be $before
        ($run.summary | Select-Object -First 1).changesSince | Should -Be 'not read (-SkipChangeHistory)'
        Test-Path (Join-Path $run.outDir 'network-changes.csv') | Should -BeFalse
    }
}

Describe 'End-to-end run with -CheckGatewayPatch' {
    BeforeAll {
        Mock Invoke-RestMethod {
            if ($Uri -match 'apim-internal-') { throw 'No such host is known.' }
            if ($Uri -match 'apim-none-open-westus') { return [pscustomobject]@{ RuntimeVersion = '0.52.31000.0' } }
            if ($Uri -match 'apim-external-ref') { return [pscustomobject]@{ RuntimeVersion = '0.52.31000.0' } }
            if ($Uri -match 'apim-unknown-sku') { return [pscustomobject]@{ RuntimeVersion = '0.53.4608.0' } }
            return [pscustomobject]@{ RuntimeVersion = '0.52.31936.0' }
        }
        $script:pr = Invoke-IngressFlow -OutDir (Join-Path $TestDrive 'patch') -CheckGatewayPatch -SkipChangeHistory -AllInstances
        $script:ps = @{}; foreach ($s in $script:pr.summary) { $script:ps[$s.apim] = $s }
    }
    It 'rates each Classic gateway against the threshold' {
        $script:ps['apim-external-broad'].gatewayPatch | Should -Be 'patched (all 1 gateway(s))'
        $script:ps['apim-external-ref'].gatewayPatch | Should -BeLike 'NOT PATCHED in 1 of 1 gateway(s)*0.52.31936*'
    }
    It 'probes every region of a multi-region instance and lets the worst gateway decide' {
        $rows = @($script:pr.patchRows | Where-Object apim -eq 'apim-none-open')
        $rows.Count | Should -Be 4
        ($rows | Where-Object region -eq 'nearest region (default hostname)').patchStatus | Should -BeLike 'patched*'
        ($rows | Where-Object region -eq 'eastus').gateway | Should -Be 'apim-none-open-eastus-01.regional.azure-api.net'
        ($rows | Where-Object region -eq 'westus').patchStatus | Should -BeLike 'NOT PATCHED*'
        ($rows | Where-Object region -eq 'northeurope').patchStatus | Should -Be 'not probed (gateway disabled in this region)'
        $script:ps['apim-none-open'].gatewayPatch | Should -BeLike 'NOT PATCHED in 1 of 3 gateway(s)*'
        Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Uri -match 'apim-none-open-northeurope' }
    }
    It 'tells the reader to rerun from inside the VNet for an Internal instance' {
        $script:ps['apim-internal-locked'].gatewayPatch | Should -BeLike 'unknown in 1 of 1*'
        ($script:pr.patchRows | Where-Object apim -eq 'apim-internal-locked').note | Should -Match 'inside \(or peered with\) the VNet'
    }
    It 'does not call NSM''s v2 / Consumption pattern NOT PATCHED on an unknown SKU' {
        $script:ps['apim-unknown-sku'].gatewayPatch | Should -BeLike 'UNRECOGNISED*'
    }
    It 'does not probe v2 and Consumption instances' {
        $script:ps['apim-v2-standard'].gatewayPatch | Should -BeLike 'not applicable (v2 tier*'
        $script:ps['apim-consumption'].gatewayPatch | Should -BeLike 'not applicable (Classic (Consumption) tier*'
        Should -Invoke Invoke-RestMethod -Times 0 -ParameterFilter { $Uri -match 'apim-v2-standard|apim-consumption' }
    }
    It 'writes one row per gateway with its region' {
        $rows = @(Import-Csv (Join-Path $script:pr.outDir 'gateway-patch-status.csv'))
        $rows.Count | Should -Be ($script:pr.summary.Count + 3)   # three extra rows for the multi-region instance
        ($rows | Where-Object apim -eq 'apim-external-broad').region | Should -BeLike '* (default hostname)'
    }
}
