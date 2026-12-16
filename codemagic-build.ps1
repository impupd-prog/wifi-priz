# Сборка через Codemagic API: создание/поиск приложения -> запуск workflow -> скачивание .ipa
#
#   powershell -ExecutionPolicy Bypass -File codemagic-build.ps1 -KeyFile "C:\Users\nazar\Downloads\codemagic_key.txt"
param(
  [string]$KeyFile = "$env:USERPROFILE\Downloads\codemagic_key.txt",
  [string]$Repo = "impupd-prog/wifi-priz",
  [string]$Workflow = "ios_unsigned"
)
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

if (-not (Test-Path $KeyFile)) { Write-Host "Нет файла с ключом: $KeyFile"; exit 1 }
$key = (Get-Content $KeyFile -Raw).Trim()
$h = @{ "x-auth-token" = $key }

Write-Host "=== Приложения в Codemagic ==="
$apps = Invoke-RestMethod -Uri "https://api.codemagic.io/apps" -Headers $h
$app = $apps.apps | Where-Object { $_.repoName -eq $Repo } | Select-Object -First 1
if (-not $app) {
  Write-Host "Приложение для $Repo не найдено. Создаю..."
  try {
    $app = Invoke-RestMethod -Uri "https://api.codemagic.io/apps" -Method Post -Headers $h -ContentType "application/json" -Body (@{ repoName = $Repo } | ConvertTo-Json)
    Write-Host "Создано: $($app.name) id=$($app.id)"
  } catch {
    Write-Host "Не удалось создать: $($_.Exception.Message)"
    Write-Host "Создай приложение вручную в Codemagic и запусти скрипт снова."
    exit 2
  }
} else {
  Write-Host "Найдено: $($app.name) id=$($app.id)"
}

Write-Host "`n=== Запускаю workflow '$Workflow' ==="
$build = Invoke-RestMethod -Uri "https://api.codemagic.io/builds" -Method Post -Headers $h -ContentType "application/json" -Body (@{ appId = $app.id; workflowId = $Workflow } | ConvertTo-Json)
$buildId = $build.id
Write-Host "build id = $buildId"

Write-Host "`n=== Жду сборку ==="
for ($i = 0; $i -lt 240; $i++) {
  Start-Sleep -Seconds 15
  $b = Invoke-RestMethod -Uri "https://api.codemagic.io/builds/$buildId" -Headers $h
  Write-Host ("[{0}] status={1}" -f (Get-Date -Format HH:mm:ss), $b.status)
  if ($b.status -in @("success", "failed", "canceled")) { break }
}

if ($b.status -ne "success") {
  Write-Host "Сборка: $($b.status)"
  try {
    $log = Invoke-WebRequest -Uri "https://api.codemagic.io/builds/$buildId/log" -Headers $h
    $log.Content | Out-File "$env:TEMP\cm-log.txt" -Encoding UTF8
    Get-Content "$env:TEMP\cm-log.txt" -Tail 40
  } catch { Write-Host "лог недоступен: $($_.Exception.Message)" }
  exit 3
}

Write-Host "`n=== Скачиваю артефакт ==="
$arts = Invoke-RestMethod -Uri "https://api.codemagic.io/builds/$buildId/artifacts" -Headers $h
foreach ($a in $arts.items) {
  $dest = "$env:USERPROFILE\Downloads\$($a.file_name)"
  Invoke-WebRequest -Uri $a.path -Headers $h -OutFile $dest
  Write-Host "Скачано: $dest ($((Get-Item $dest).Length) bytes)"
}
Write-Host "ГОТОВО"
