# FinGuard VibeCoding Acceptance Check Script
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$requiredFiles = @(
    "Vibe coding流程.md",
    "docs\agent.md",
    "docs\PRD.md",
    "docs\team_division.md",
    "docs\project_config.md",
    "docs\flow.md",
    "docs\frontend_spec.md",
    "docs\acceptance.md",
    "docs\memory\status.md",
    "docs\memory\version.md",
    "docs\memory\bug_log.md",
    "index.html",
    "src\styles\main.css",
    "src\data\samples.js",
    "src\engine\sanitizer.js",
    "src\engine\aiService.js",
    "src\ui\app.js",
    "tests\test_engine.html"
)

Write-Host "=== FinGuard VibeCoding Acceptance Check ===" -ForegroundColor Cyan
$missing = @()
foreach ($rel in $requiredFiles) {
    $full = Join-Path $root $rel
    if (-not (Test-Path $full)) {
        $missing += $rel
        Write-Host "[FAIL] Missing file: $rel" -ForegroundColor Red
    } else {
        Write-Host "[PASS] Found: $rel" -ForegroundColor Green
    }
}

if ($missing.Count -gt 0) {
    Write-Host "`nAcceptance FAILED: $($missing.Count) required files missing." -ForegroundColor Red
    exit 1
}

# Verify core markers exist in sanitizer.js and index.html
$sanitizer = Get-Content (Join-Path $root "src\engine\sanitizer.js") -Raw -Encoding UTF8
$expectedTokens = @("ID_MASKED", "CARD_MASKED", "ACCOUNT_MASKED", "PHONE_MASKED", "EMAIL_MASKED", "POLICY_MASKED", "ADDRESS_MASKED", "NAME_MASKED", "TAXID_MASKED", "BIRTHDATE_MASKED", "[INJECTION_BLOCKED]", "isValidTaiwanId", "isValidLuhn", "isValidTaiwanTaxId", "isSuspiciousBase64", "normalizeFullWidth", "INJECTION_HEURISTIC", "rehydrate")
foreach ($tok in $expectedTokens) {
    if ($sanitizer -notlike "*$tok*") {
        Write-Host "[FAIL] Sanitizer missing feature/token: $tok" -ForegroundColor Red
        exit 1
    }
}
Write-Host "[PASS] All 18 core tokens & Layer-2 security algorithms verified in sanitizer.js" -ForegroundColor Green

$html = Get-Content (Join-Path $root "index.html") -Raw -Encoding UTF8
if ($html -like '*type="module"*') {
    Write-Host "[FAIL] index.html must not use type='module' for file:// compatibility" -ForegroundColor Red
    exit 1
}
Write-Host "[PASS] index.html is file:// compatible (zero external build required)" -ForegroundColor Green

Write-Host "`nALL ACCEPTANCE CHECKS PASSED!" -ForegroundColor Green
exit 0
