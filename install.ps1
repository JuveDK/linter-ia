$ErrorActionPreference = 'Stop'

$Repo = 'JuveDK/linter-ia'
$InstallDir = Join-Path $env:LOCALAPPDATA 'asmlint\bin'
$TargetExe = Join-Path $InstallDir 'asmlint.exe'
$AssetName = 'asmlint-windows-x86_64.exe'
$ReleaseUrl = "https://github.com/$Repo/releases/latest/download/$AssetName"
$SumsUrl = "https://github.com/$Repo/releases/latest/download/SHA256SUMS.txt"

Write-Host "==> Instalando asmlint ($Repo) en $InstallDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$TempExe = Join-Path $env:TEMP "asmlint_dl_$([Guid]::NewGuid().ToString('N')).exe"
$Installed = $false

try {
    Invoke-WebRequest -Uri $ReleaseUrl -OutFile $TempExe -UseBasicParsing
    if ((Test-Path $TempExe) -and ((Get-Item $TempExe).Length -gt 102400)) {
        try {
            $SumsText = (Invoke-WebRequest -Uri $SumsUrl -UseBasicParsing).Content
            $ExpectedLine = ($SumsText -split "`n") | Where-Object { $_ -match [regex]::Escape($AssetName) } | Select-Object -First 1
            if ($ExpectedLine) {
                $ExpectedHash = ($ExpectedLine.Trim() -split '\s+')[0].ToUpperInvariant()
                $ActualHash = (Get-FileHash -Path $TempExe -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($ActualHash -ne $ExpectedHash) {
                    throw "SHA-256 mismatch: esperado $ExpectedHash, recibido $ActualHash"
                }
                Write-Host "    SHA-256 verificado: $ActualHash" -ForegroundColor Green
            }
        } catch {
            if ($_.Exception.Message -like 'SHA-256 mismatch*') {
                throw
            }
        }
        Move-Item -Force -Path $TempExe -Destination $TargetExe
        $Installed = $true
        Write-Host "    Binario precompilado descargado desde GitHub Releases." -ForegroundColor Green
    }
} catch {
    if (Test-Path $TempExe) {
        Remove-Item -Force $TempExe -ErrorAction SilentlyContinue
    }
    Write-Host "    No se pudo descargar release precompilado ($($_.Exception.Message))." -ForegroundColor Yellow
}

if (-not $Installed) {
    $CargoCmd = Get-Command cargo -ErrorAction SilentlyContinue
    if ($CargoCmd) {
        Write-Host "    Compilando desde fuente con cargo install --git..." -ForegroundColor Cyan
        & cargo install --git "https://github.com/$Repo.git" --locked
        if ($LASTEXITCODE -ne 0) {
            throw "Fallo al compilar asmlint desde GitHub con cargo."
        }
        $Installed = $true
    } else {
        throw "No hay binario Release disponible ni Rust/Cargo instalado. Instala Rust (https://rustup.rs) o espera a que termine el workflow Release en GitHub."
    }
}

if (Test-Path $TargetExe) {
    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $UserPath) { $UserPath = '' }
    $Segments = $UserPath -split ';' | Where-Object { $_ -ne '' }
    if ($Segments -notcontains $InstallDir) {
        $NewUserPath = if ($UserPath.TrimEnd(';')) { "$($UserPath.TrimEnd(';'));$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
        Write-Host "    Agregado al PATH del usuario: $InstallDir" -ForegroundColor Green
    }
    if (($env:Path -split ';') -notcontains $InstallDir) {
        $env:Path = "$InstallDir;$env:Path"
    }
}

Write-Host "==> Instalacion completada. Prueba ejecutando: asmlint --help" -ForegroundColor Green
