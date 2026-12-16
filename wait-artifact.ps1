$ErrorActionPreference = 'Continue'
$tok = (Get-Content "$env:TEMP\gh_token.txt" -Raw).Trim()
$h = @{ Authorization = "Bearer $tok"; Accept = "application/vnd.github+json"; "X-GitHub-Api-Version" = "2022-11-28"; "User-Agent" = "wifi-priz" }
$repo = "impupd-prog/wifi-priz"

Write-Host "Жду запуска workflow..."
$runId = $null
for ($i = 0; $i -lt 60; $i++) {
  Start-Sleep -Seconds 5
  $runs = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/actions/workflows/build-ios.yml/runs?per_page=5" -Headers $h
  $run = $runs.workflow_runs | Select-Object -First 1
  if ($run) { $runId = $run.id; Write-Host "run=$runId status=$($run.status) conclusion=$($run.conclusion)"; break }
}
if (-not $runId) { Write-Host "workflow не стартовал"; exit 1 }

Write-Host "Жду завершения сборки..."
for ($i = 0; $i -lt 240; $i++) {
  Start-Sleep -Seconds 15
  $run = (Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/actions/runs/$runId" -Headers $h)
  Write-Host ("[{0}] status={1} conclusion={2}" -f (Get-Date -Format HH:mm:ss), $run.status, $run.conclusion)
  if ($run.status -eq "completed") { break }
}

if ($run.conclusion -ne "success") {
  Write-Host "СБОРКА НЕ УСПЕШНА: $($run.conclusion)"
  $jobs = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/actions/runs/$runId/jobs" -Headers $h
  foreach ($j in $jobs.jobs) {
    Write-Host "JOB: $($j.name) => $($j.conclusion)"
    foreach ($s in $j.steps) { Write-Host ("   {0,-45} {1}" -f $s.name, $s.conclusion) }
  }
  exit 2
}

Write-Host "Скачиваю артефакт..."
$arts = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/actions/runs/$runId/artifacts" -Headers $h
foreach ($a in $arts.artifacts) {
  $zip = "$env:TEMP\$($a.name).zip"
  Invoke-WebRequest -Uri "https://api.github.com/repos/$repo/actions/artifacts/$($a.id)/zip" -Headers $h -OutFile $zip
  $dest = "$env:USERPROFILE\Downloads\$($a.name)"
  if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
  Expand-Archive $zip -DestinationPath $dest -Force
  Get-ChildItem $dest -Recurse -File | Select-Object FullName, Length
}
Write-Host "ГОТОВО"
