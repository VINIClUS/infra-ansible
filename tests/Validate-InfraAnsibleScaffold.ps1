[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

function Assert-PathExists {
    param([string] $RelativePath)

    $path = Join-Path $RepoRoot $RelativePath
    if (-not (Test-Path -LiteralPath $path)) {
        throw "Missing required path: $RelativePath"
    }
}

function Assert-PathAbsent {
    param([string] $RelativePath)

    $path = Join-Path $RepoRoot $RelativePath
    if (Test-Path -LiteralPath $path) {
        throw "Decommissioned path must stay removed: $RelativePath"
    }
}

function Assert-FileContains {
    param(
        [string] $RelativePath,
        [string] $Pattern
    )

    $path = Join-Path $RepoRoot $RelativePath
    Assert-PathExists -RelativePath $RelativePath
    $content = Get-Content -Raw -LiteralPath $path
    if ($content -notmatch $Pattern) {
        throw "File $RelativePath does not contain expected pattern: $Pattern"
    }
}

$requiredPaths = @(
    ".env.example",
    ".yamllint",
    "ansible.cfg",
    "requirements.yml",
    "docs\architecture.md",
    "docs\safety.md",
    "inventories\example\hosts.yml",
    "inventories\example\group_vars\all.yml",
    "playbooks\proxmox-template-preflight.yml",
    "playbooks\proxmox-backup-storage.yml",
    "playbooks\proxmox-firewall.yml",
    "playbooks\provision-ansible-controller.yml",
    "playbooks\bootstrap-esus-pec.yml",
    "playbooks\bootstrap-sus-siha.yml",
    "playbooks\linux-baseline.yml",
    "playbooks\monitoring-agent.yml",
    "roles\bootstrap_bridge\tasks\main.yml",
    "playbooks\proxmox-sdn.yml",
    "playbooks\proxmox-router-vm.yml",
    "playbooks\network-router.yml",
    "playbooks\proxmox-node-routes.yml",
    "playbooks\proxmox-guest-network.yml",
    "playbooks\proxmox-guest-routes.yml",
    "playbooks\proxmox-guest-nic.yml",
    "docs\runbook-secret-rotation.md"
)

foreach ($relativePath in $requiredPaths) {
    Assert-PathExists -RelativePath $relativePath
}

Assert-FileContains -RelativePath "docs\safety.md" -Pattern "/var/backups/semaphore"
Assert-FileContains -RelativePath "docs\safety.md" -Pattern "vzdump"
Assert-FileContains -RelativePath "docs\safety.md" -Pattern "No secrets in Git"
Assert-FileContains -RelativePath "docs\architecture.md" -Pattern "ansible-vault"
Assert-FileContains -RelativePath "docs\architecture.md" -Pattern "project\s+repositories"
Assert-FileContains -RelativePath "docs\safety.md" -Pattern "vault_password_file"
foreach ($removedPath in @(
    "playbooks\site.yml",
    "playbooks\validate-minio-access.yml",
    "playbooks\publish-validation-report.yml",
    "roles\minio_artifacts"
)) {
    Assert-PathAbsent -RelativePath $removedPath
}
$envExample = Get-Content -Raw -LiteralPath (Join-Path $RepoRoot ".env.example")
foreach ($requiredVariable in @(
        "ANSIBLE_VAULT_PASSWORD="
    )) {
    if ($envExample -notmatch [regex]::Escape($requiredVariable)) {
        throw ".env.example does not declare $requiredVariable"
    }
}
foreach ($legacyVariable in @(
        "INFISICAL_TOKEN=",
        "INFISICAL_PROJECT_SLUG=",
        "INVENTORY_INFISICAL_",
        "MINIO_ACCESS_KEY=",
        "MINIO_SECRET_KEY=",
        "OBJECT_STORAGE_ACCESS_KEY=",
        "OBJECT_STORAGE_SECRET_KEY="
    )) {
    if ($envExample -match [regex]::Escape($legacyVariable)) {
        throw ".env.example still declares legacy variable $legacyVariable"
    }
}
if ($envExample -match "(?m)^INFISICAL_SECRET_PATH=") {
    throw "INFISICAL_SECRET_PATH must be derived instead of configured"
}
Assert-FileContains -RelativePath "docs\architecture.md" -Pattern "proxmox_backup_storage"
Assert-FileContains -RelativePath "docs\architecture.md" -Pattern "proxmox_firewall"
Assert-FileContains -RelativePath "docs\safety.md" -Pattern "dead-man"
Assert-FileContains -RelativePath "docs\architecture.md" -Pattern "proxmox_change_guard"
Assert-FileContains -RelativePath "docs\safety.md" -Pattern "nft --check"
Assert-FileContains -RelativePath "docs\safety.md" -Pattern "ha-manager set --state"
Assert-FileContains -RelativePath "docs\architecture.md" -Pattern "keep-last=2"
Assert-FileContains -RelativePath "docs\safety.md" -Pattern "is_mountpoint"
Assert-FileContains -RelativePath "docs\safety.md" -Pattern "--limit"
Assert-FileContains -RelativePath "docs\safety.md" -Pattern "recovery-preflight"
Assert-FileContains -RelativePath "inventories\example\group_vars\all.yml" -Pattern "pve_token_secret"
Assert-FileContains -RelativePath "requirements.yml" -Pattern "community\.proxmox"
Assert-FileContains -RelativePath "requirements.yml" -Pattern "github\.com/VINIClUS/infra-ansible-core\.git"
Assert-FileContains -RelativePath "playbooks\provision-ansible-controller.yml" -Pattern "ansible_controller_bootstrap"
Assert-FileContains -RelativePath "requirements.yml" -Pattern "community\.postgresql"
Assert-FileContains -RelativePath "tools\ansible\requirements-image.txt" -Pattern '(?m)^proxmoxer==2\.3'
Assert-FileContains -RelativePath "tools\ansible\requirements-image.txt" -Pattern "(?m)^psycopg=="
Assert-FileContains -RelativePath "tools\ansible\requirements-image.txt" -Pattern "(?m)^requests=="
Assert-FileContains -RelativePath "tools\ansible\Dockerfile" -Pattern "age"
$imageLock = Get-Content -Raw -LiteralPath (Join-Path $RepoRoot "tools\ansible\requirements-image.txt")
if ($imageLock -match "(?m)^(boto3|botocore)==") {
    throw "operator image lock must not include boto3/botocore (object storage was decommissioned)"
}
if ((Get-Content -Raw -LiteralPath (Join-Path $RepoRoot "requirements.yml")) -match "amazon\.aws") {
    throw "requirements.yml must not include amazon.aws"
}
$exampleHosts = Get-Content -Raw -LiteralPath (Join-Path $RepoRoot "inventories\example\hosts.yml")
foreach ($projectGroup in @("esus_pec:", "sus_siha:")) {
    if ($exampleHosts -match [regex]::Escape($projectGroup)) {
        throw "Shared example inventory still declares project group $projectGroup"
    }
}
Assert-FileContains -RelativePath "roles\bootstrap_bridge\tasks\main.yml" -Pattern "bootstrap_bridge_repo_ref"

Write-Output "infra-ansible scaffold validation passed"
