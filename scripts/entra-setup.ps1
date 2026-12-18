<#
.SYNOPSIS
  Creates (or completes) the two Microsoft Entra ID app registrations agent-gate needs.

.DESCRIPTION
  1. "gate" registration  - resource for MCP access tokens and the UI sign-in:
       identifier URI = public MCP URL, delegated scope (default "mcp"), access tokens v2,
       app roles (agent-gate-admin, agent-gate-member + one agent-gate-scope-<name> per scope you list),
       redirect URI <Url>/admin/callback as a PUBLIC-client ("Mobile and desktop") redirect - the gate signs
       people in with PKCE and no client secret - and "assignment required" on its service principal.
  2. "Claude client" registration - public client (no secret) with the redirect URIs Claude uses,
       pre-authorized on the gate's scope.

  The script is idempotent: run it again to add scopes or to finish after a failed step.
  No client secret exists anywhere in this setup.

  Requires: Azure CLI (az), signed in to the target tenant (az login --tenant <domain> --allow-no-subscriptions)
  with rights to create app registrations; admin rights for -GrantAdminConsent.

  See docs/deploy.md section 2.

.EXAMPLE
  # creates the roles agent-gate-scope-site, agent-gate-scope-farm and agent-gate-scope-guest
  ./scripts/entra-setup.ps1 -Url https://gate.example.com -Scopes site,farm,guest

.EXAMPLE
  # assign roles to a person (member or guest) afterwards - full role names here
  ./scripts/entra-setup.ps1 -Url https://gate.example.com `
      -AssignTo someone@example.com -AssignRoles agent-gate-member,agent-gate-scope-site
#>
[CmdletBinding()]
param(
    # Public base URL of the gate exactly as AGENT_GATE_URL: https://host[:port], no path, no trailing slash.
    # The MCP endpoint is <Url>/mcp (it becomes the identifier URI - the domain must be verified in the tenant),
    # the UI is <Url>/admin.
    [Parameter(Mandatory)] [string] $Url,
    # Scopes to create permission roles for: "site" creates the app role "agent-gate-scope-site".
    # Lowercase a-z 0-9 . _ - only. The gate treats only agent-gate-scope-* roles as permissions.
    [string[]] $Scopes = @(),
    [string] $GateAppName = 'agent-gate',
    [string] $ClientAppName = 'agent-gate-claude',
    [string] $Scope = 'mcp',
    # Callback port for Claude Code (http://localhost:<port>/callback).
    [int] $ClaudeCodePort = 8400,
    # Grant tenant-wide admin consent for the Claude client's openid/offline_access (needs an admin).
    [switch] $GrantAdminConsent,
    # Optional: assign roles to this user (UPN or object id) on the gate.
    [string] $AssignTo,
    [string[]] $AssignRoles = @(),
    # Do not ask for confirmation.
    [switch] $Yes
)

$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 serializes arrays that came out of a pipeline as {"value":[...],"Count":n}
# (an extended-type quirk of System.Array); Graph then answers "value does not match schema".
# Removing that type data for this session makes ConvertTo-Json emit plain arrays. Not needed in PowerShell 7.
if ($PSVersionTable.PSVersion.Major -lt 6) { Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue }
$graph ='https://graph.microsoft.com/v1.0'
$graphAppId = '00000003-0000-0000-c000-000000000000'
$fixedRoles = @(
    @{ value = 'agent-gate-member'; name = 'agent-gate member'; desc = 'May sign in to agent-gate and use it.' },
    @{ value = 'agent-gate-admin';  name = 'agent-gate admin';  desc = 'May sign in; manages role-to-target assignments, sees all requests and the audit log.' }
)

function Invoke-Az {
    # Runs az, fails loudly, returns parsed JSON (or nothing for empty output).
    # A plain function on purpose: everything, including az options starting with "--", lands in $args.
    $azArgs = $args
    $out = & az @azArgs --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw "az $($azArgs -join ' ') failed (exit $LASTEXITCODE)" }
    if ($out) {
        $parsed = ($out -join "`n") | ConvertFrom-Json
        return $parsed   # 'return' unrolls arrays, so an empty JSON list yields nothing in every PowerShell version
    }
}

function Invoke-Graph {
    param([string] $Method, [string] $Path, $Body)
    $azArgs = @('rest', '--method', $Method, '--url', "$graph$Path")
    $tmp = $null
    $json = $null
    if ($null -ne $Body) {
        $tmp = [IO.Path]::GetTempFileName()
        $json = $Body | ConvertTo-Json -Depth 12 -Compress
        # UTF-8 without BOM; az reads the body from the file, which avoids shell quoting problems
        [IO.File]::WriteAllText($tmp, $json)
        $azArgs += @('--headers', 'Content-Type=application/json', '--body', "@$tmp")
    }
    try { return Invoke-Az @azArgs }
    catch {
        # the bodies this script sends contain no secrets - show what was sent to make the failure diagnosable
        if ($json) { Write-Host "Request body of the failed call ($Method $Path):`n$json" }
        throw
    }
    finally { if ($tmp) { Remove-Item $tmp -ErrorAction SilentlyContinue } }
}

function Get-OrCreateApp {
    param([string] $Name, [string[]] $CreateArgs)
    $found = @(Invoke-Az ad app list --display-name $Name --query "[?displayName=='$Name'].{appId:appId,id:id}" --output json)
    if ($found.Count -gt 1) { throw "More than one app registration is named '$Name' - rename or delete the extras first." }
    if ($found.Count -eq 1) { Write-Host "  exists: $Name ($($found[0].appId))"; return $found[0] }
    $created = Invoke-Az ad app create --display-name $Name --sign-in-audience AzureADMyOrg @CreateArgs --query '{appId:appId,id:id}' --output json
    Write-Host "  created: $Name ($($created.appId))"
    return $created
}

function Get-OrCreateSp {
    param([string] $AppId)
    $sp = @(Invoke-Az ad sp list --filter "appId eq '$AppId'" --query '[].{id:id}' --output json)
    if ($sp.Count -ge 1) { return $sp[0].id }
    return (Invoke-Az ad sp create --id $AppId --query '{id:id}' --output json).id
}

# ---- input checks -----------------------------------------------------------------------------------------------
if ($Url -notmatch '^https://[A-Za-z0-9.-]+(:\d+)?$') { throw '-Url must be https://host[:port] without a path or trailing slash.' }
$McpUrl = "$Url/mcp"
if ($Scope -notmatch '^[a-z0-9._-]+$') { throw '-Scope: lowercase letters, digits, . _ - only.' }
$scopePrefix = 'agent-gate-scope-'
$PermissionRoles = @()
foreach ($s in $Scopes) {
    if ($s.StartsWith($scopePrefix)) { throw "Scope '$s': give the short name only (e.g. 'site'), the prefix '$scopePrefix' is added." }
    if ($s -cnotmatch '^[a-z0-9][a-z0-9._-]*$') { throw "Scope '$s': lowercase a-z 0-9 . _ - only (the gate ignores anything else)." }
    if (($scopePrefix + $s).Length -gt 63) { throw "Scope '$s': the role name '$scopePrefix$s' is longer than 63 characters." }
    $PermissionRoles += $scopePrefix + $s
}
if ($AssignTo -and $AssignRoles.Count -eq 0) { throw '-AssignTo needs -AssignRoles.' }

$account = Invoke-Az account show --query '{tenantId:tenantId,user:user.name}' --output json
$uiRedirect = "$Url/admin/callback"
$claudeRedirects = @(
    'https://claude.ai/api/mcp/auth_callback',
    'https://claude.com/api/mcp/auth_callback',
    "http://localhost:$ClaudeCodePort/callback"
)

Write-Host ''
Write-Host "Tenant:          $($account.tenantId)   (signed in as $($account.user))"
Write-Host "Gate app:        $GateAppName"
Write-Host "  identifier URI $McpUrl    scope: $Scope"
Write-Host "  UI redirect    $uiRedirect"
Write-Host "  roles          $((@($fixedRoles.value) + $PermissionRoles) -join ', ')"
Write-Host "Claude client:   $ClientAppName  (public, no secret)"
Write-Host "  redirects      $($claudeRedirects -join '  ')"
if ($AssignTo) { Write-Host "Assign:          $AssignTo <- $($AssignRoles -join ', ')" }
Write-Host ''
if (-not $Yes) {
    if ((Read-Host 'Create / update these in the tenant above? (yes/no)') -ne 'yes') { Write-Host 'Nothing changed.'; return }
}

# ---- 1. gate registration ---------------------------------------------------------------------------------------
Write-Host '1/6 gate app registration'
$gate = Get-OrCreateApp -Name $GateAppName -CreateArgs @('--public-client-redirect-uris', $uiRedirect)
$gateApp = Invoke-Graph GET "/applications/$($gate.id)"

# UI redirect URI: must be a public-client redirect (sign-in with PKCE, no secret). If it is registered under
# "Web" - as an earlier version of this script did - Entra demands a client secret (AADSTS7000218), so move it.
$webUris = @($gateApp.web.redirectUris | Where-Object { $_ })
$pubGateUris = @($gateApp.publicClient.redirectUris | Where-Object { $_ })
if ($webUris -contains $uiRedirect) {
    Invoke-Graph PATCH "/applications/$($gate.id)" @{ web = @{ redirectUris = @($webUris | Where-Object { $_ -ne $uiRedirect }) } } | Out-Null
    Write-Host "  removed $uiRedirect from the Web platform"
}
if ($pubGateUris -notcontains $uiRedirect) {
    Invoke-Graph PATCH "/applications/$($gate.id)" @{ publicClient = @{ redirectUris = @($pubGateUris + $uiRedirect) } } | Out-Null
    Write-Host "  added public-client redirect URI $uiRedirect"
}

# ---- 2. scope, v2 tokens, app roles -----------------------------------------------------------------------------
Write-Host '2/6 scope, token version, app roles'
# NOTE: not "$scopes" - PowerShell variables are case-insensitive and that is the [string[]] parameter -Scopes,
# which would turn every object added to it into a string.
$apiScopes = @($gateApp.api.oauth2PermissionScopes | Where-Object { $_ })
$scopeObj = $apiScopes | Where-Object { $_.value -eq $Scope } | Select-Object -First 1
if (-not $scopeObj) {
    $scopeObj = @{
        id = [guid]::NewGuid().ToString(); value = $Scope; type = 'User'; isEnabled = $true
        adminConsentDisplayName = 'Use agent-gate as the signed-in user'
        adminConsentDescription = 'Lets the client call the agent-gate MCP endpoint on behalf of the signed-in user.'
        userConsentDisplayName  = 'Use agent-gate on your behalf'
        userConsentDescription  = 'Lets the client call agent-gate with your identity and roles.'
    }
    $apiScopes += $scopeObj
    Write-Host "  adding scope '$Scope'"
}

$roles = @($gateApp.appRoles | Where-Object { $_ })
$wanted = @($fixedRoles) + @($PermissionRoles | ForEach-Object { @{ value = $_; name = $_; desc = "agent-gate permission role '$_' - what it grants is set in agent-gate." } })
foreach ($w in $wanted) {
    if (-not ($roles | Where-Object { $_.value -ceq $w.value })) {
        $roles += @{
            id = [guid]::NewGuid().ToString(); value = $w.value; displayName = $w.name; description = $w.desc
            isEnabled = $true; allowedMemberTypes = @('User')
        }
        Write-Host "  adding app role '$($w.value)'"
    }
}

Invoke-Graph PATCH "/applications/$($gate.id)" @{
    api      = @{ requestedAccessTokenVersion = 2; oauth2PermissionScopes = @($apiScopes) }
    appRoles = @($roles)
} | Out-Null

# ---- 3. identifier URI (needs a verified domain; done separately so its failure is clear) -----------------------
Write-Host '3/6 identifier URI'
$uris = @($gateApp.identifierUris | Where-Object { $_ })
if ($uris -contains $McpUrl) {
    Write-Host '  already set'
} else {
    try {
        Invoke-Graph PATCH "/applications/$($gate.id)" @{ identifierUris = @($uris + $McpUrl) } | Out-Null
        Write-Host "  set $McpUrl"
    } catch {
        Write-Warning @"
Could not set the identifier URI '$McpUrl'.
Usual causes: the URL's domain is not a verified domain of this tenant; a tenant policy restricts
identifier URI formats; or Entra does not accept the port / path form used.
Without it Entra rejects the 'resource' parameter MCP clients send (AADSTS9010010). Fix the cause
(verify the domain, or serve the gate on port 443 so the URL has no port) and run the script again - the rest continues now.
"@
    }
}

# ---- 4. gate service principal, assignment required -------------------------------------------------------------
Write-Host '4/6 gate service principal (assignment required)'
$gateSpId = Get-OrCreateSp -AppId $gate.appId
Invoke-Graph PATCH "/servicePrincipals/$gateSpId" @{ appRoleAssignmentRequired = $true } | Out-Null

# ---- 5. Claude client -------------------------------------------------------------------------------------------
Write-Host '5/6 Claude client registration'
$client = Get-OrCreateApp -Name $ClientAppName -CreateArgs (@('--is-fallback-public-client', 'true', '--public-client-redirect-uris') + $claudeRedirects)
$clientApp = Invoke-Graph GET "/applications/$($client.id)"
$pubUris = @($clientApp.publicClient.redirectUris | Where-Object { $_ })
$missing = @($claudeRedirects | Where-Object { $pubUris -notcontains $_ })

$graphSp = Invoke-Az ad sp show --id $graphAppId --query '{scopes:oauth2PermissionScopes}' --output json
$openid  = ($graphSp.scopes | Where-Object { $_.value -eq 'openid' }).id
$offline = ($graphSp.scopes | Where-Object { $_.value -eq 'offline_access' }).id
if (-not $openid -or -not $offline) { throw 'Could not look up the Microsoft Graph scopes openid / offline_access.' }

Invoke-Graph PATCH "/applications/$($client.id)" @{
    isFallbackPublicClient = $true
    publicClient           = @{ redirectUris = @($pubUris + $missing) }
    requiredResourceAccess = @(
        @{ resourceAppId = $graphAppId; resourceAccess = @(@{ id = $openid; type = 'Scope' }, @{ id = $offline; type = 'Scope' }) },
        @{ resourceAppId = $gate.appId; resourceAccess = @(@{ id = $scopeObj.id; type = 'Scope' }) }
    )
} | Out-Null
Get-OrCreateSp -AppId $client.appId | Out-Null

# pre-authorize the Claude client on the gate's scope (no consent prompt for the gate itself)
$gateApp = Invoke-Graph GET "/applications/$($gate.id)"
$pre = @($gateApp.api.preAuthorizedApplications | Where-Object { $_ -and $_.appId -ne $client.appId })
$pre += @{ appId = $client.appId; delegatedPermissionIds = @($scopeObj.id) }
Invoke-Graph PATCH "/applications/$($gate.id)" @{ api = @{ preAuthorizedApplications = @($pre) } } | Out-Null
Write-Host '  pre-authorized on the gate scope'

if ($GrantAdminConsent) {
    Invoke-Az ad app permission admin-consent --id $client.appId | Out-Null
    Write-Host '  admin consent granted'
}

# ---- 6. optional role assignment --------------------------------------------------------------------------------
Write-Host '6/6 role assignment'
if ($AssignTo) {
    $userId = (Invoke-Az ad user show --id $AssignTo --query '{id:id}' --output json).id
    $gateApp = Invoke-Graph GET "/applications/$($gate.id)"
    $existing = @((Invoke-Graph GET "/servicePrincipals/$gateSpId/appRoleAssignedTo?`$top=999").value | Where-Object { $_.principalId -eq $userId })
    foreach ($r in $AssignRoles) {
        $role = $gateApp.appRoles | Where-Object { $_.value -ceq $r } | Select-Object -First 1
        if (-not $role) { Write-Warning "  role '$r' does not exist on $GateAppName - skipped"; continue }
        if ($existing | Where-Object { $_.appRoleId -eq $role.id }) { Write-Host "  $AssignTo already has $r"; continue }
        Invoke-Graph POST "/servicePrincipals/$gateSpId/appRoleAssignedTo" @{ principalId = $userId; resourceId = $gateSpId; appRoleId = $role.id } | Out-Null
        Write-Host "  $AssignTo <- $r"
    }
} else {
    Write-Host '  skipped (use -AssignTo / -AssignRoles, or Enterprise applications > Users and groups)'
}

# ---- result -----------------------------------------------------------------------------------------------------
Write-Host ''
Write-Host 'Done. Settings for the gate container (environment variables, docs/deploy.md section 3):'
Write-Host ''
Write-Host "AGENT_GATE_URL=$Url"
Write-Host "AGENT_GATE_ENTRA_TENANT_ID=$($account.tenantId)"
Write-Host "AGENT_GATE_ENTRA_CLIENT_ID=$($gate.appId)"
Write-Host "AGENT_GATE_MCP_CLIENT_IDS=$($client.appId)"
Write-Host ''
Write-Host "Client ID to enter in Claude (custom connector / Claude Code, callback port $ClaudeCodePort): $($client.appId)"
Write-Host ''
Write-Host 'Still to do by hand:'
if (-not $GrantAdminConsent) {
    Write-Host '  - If people see "Approval required" (AADSTS90095) when connecting Claude, an admin runs this script again with -GrantAdminConsent.'
}
Write-Host '  - Add the optional claim auth_time to the ID token of the gate registration (Token configuration): registering a passkey needs it.'
Write-Host '  - Assign agent-gate-member (or -admin) and an agent-gate-scope-* role to each person; then map the scope roles to targets'
Write-Host '    in the gate, on Settings > Permissions.'
if ($Scope -ne 'mcp') {
    Write-Host "  - The scope is not the default 'mcp': it has no environment variable. Put mcp_scope = `"$Scope`" under [entra] in a bootstrap file (AGENT_GATE_CONFIG)."
}
