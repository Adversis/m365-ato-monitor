# Run the PSScriptAnalyzer security rules on install.ps1 and scripts/*.ps1. Exit 1 on a finding.
# The dev container has a pinned PSScriptAnalyzer. CI uses the version of the runner image (1.x).
$ErrorActionPreference = 'Stop'
Import-Module PSScriptAnalyzer -MinimumVersion 1.22 -MaximumVersion 1.99.99

$rules = @(
    'PSAvoidUsingInvokeExpression'
    'PSAvoidUsingPlainTextForPassword'
    'PSAvoidUsingConvertToSecureStringWithPlainText'
    'PSAvoidUsingUsernameAndPasswordParams'
    'PSAvoidUsingAllowUnencryptedAuthentication'
    'PSAvoidUsingBrokenHashAlgorithms'
    'PSAvoidUsingComputerNameHardcoded'
    'PSAvoidGlobalVars'
)
# A rule name that this version does not have finds nothing. Stop instead.
$known = @(Get-ScriptAnalyzerRule | ForEach-Object { $_.RuleName })
$missing = @($rules | Where-Object { $_ -notin $known })
if ($missing.Count) {
    Write-Output "::error::PSScriptAnalyzer $((Get-Module PSScriptAnalyzer).Version) does not have these rules: $($missing -join ', ')"
    exit 1
}

$root = Split-Path -Parent $PSScriptRoot
$files = @(Get-Item (Join-Path $root 'install.ps1')) + @(Get-ChildItem -Path (Join-Path $root 'scripts') -Filter *.ps1)
$failed = $false
foreach ($file in $files) {
    $found = @(Invoke-ScriptAnalyzer -Path $file.FullName -IncludeRule $rules)
    foreach ($f in $found) {
        Write-Output "::error file=$($file.FullName),line=$($f.Line)::$($f.RuleName): $($f.Message)"
        $failed = $true
    }
    Write-Output "$($file.Name): $(if ($found.Count) { "$($found.Count) FINDINGS" } else { 'security rules OK' })"
}
if ($failed) { exit 1 }
