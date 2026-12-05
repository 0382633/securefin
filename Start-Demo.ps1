$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

function Find-Program($name, $candidates) {
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) { return $candidate }
    }
    $command = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    throw "Required program missing: $name"
}

function Run-Program($program, $arguments) {
    & $program @arguments
    if ($LASTEXITCODE -ne 0) { throw "Command failed: $([IO.Path]::GetFileName($program)) (exit $LASTEXITCODE)" }
}

function New-Password {
    $bytes = New-Object byte[] 32
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) } finally { $random.Dispose() }
    return [Convert]::ToBase64String($bytes)
}

function Get-LocalSecret($name) {
    $file = Join-Path $demoDir "$name.txt"
    if (!(Test-Path -LiteralPath $file)) {
        New-Password | ConvertTo-SecureString -AsPlainText -Force |
            ConvertFrom-SecureString | Set-Content -LiteralPath $file -Encoding ascii
    }
    $secure = Get-Content -LiteralPath $file | ConvertTo-SecureString
    return [Net.NetworkCredential]::new('', $secure).Password
}

try {
    $jdkBins = @(if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin' })
    $jdkBins += @(Get-ChildItem "$env:ProgramFiles\Java\jdk-*\bin" -Directory -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -ExpandProperty FullName)
    $pgBins = @(Get-ChildItem "$env:ProgramFiles\PostgreSQL\*\bin" -Directory -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -ExpandProperty FullName)
    $java = Find-Program 'java.exe' @($jdkBins | ForEach-Object { Join-Path $_ 'java.exe' })
    $keytool = Find-Program 'keytool.exe' @($jdkBins | ForEach-Object { Join-Path $_ 'keytool.exe' })
    $psql = Find-Program 'psql.exe' @($pgBins | ForEach-Object { Join-Path $_ 'psql.exe' })
    $jar = Join-Path $PSScriptRoot 'target\securefin-1.0.0.jar'
    if (!(Test-Path -LiteralPath $jar -PathType Leaf)) {
        Write-Host 'Building SecureFin with Maven...'
        Run-Program (Find-Program 'mvn.cmd' @()) @('-B', '-ntp', 'package')
    }
    if (!(Test-Path -LiteralPath $jar -PathType Leaf)) {
        throw 'Maven did not produce target/securefin-1.0.0.jar'
    }

    $demoDir = Join-Path $env:LOCALAPPDATA 'SecureFinQuickDemo'
    New-Item -ItemType Directory -Path $demoDir -Force | Out-Null
    $tls = Join-Path $demoDir 'localhost.p12'
    $cert = Join-Path $demoDir 'localhost.cer'
    $env:SF_TLS_STORE = [uri]::new($tls).AbsoluteUri
    $env:SF_DATA_STORE = Join-Path $demoDir 'records.p12'
    $env:SF_TLS_PASSWORD = Get-LocalSecret 'tls'
    $env:SF_DATA_PASSWORD = Get-LocalSecret 'records'
    $env:SF_DB_PASSWORD = Get-LocalSecret 'database'
    $env:SPRING_DATASOURCE_URL = 'jdbc:postgresql://127.0.0.1:5432/securefin_demo'
    $env:SPRING_DATASOURCE_USERNAME = 'securefin_demo_app'
    $env:SERVER_ADDRESS = '127.0.0.1'
    $env:SERVER_PORT = '8444'

    if (!(Test-Path -LiteralPath $tls)) {
        Run-Program $keytool @('-genkeypair','-alias','securefin-local','-keyalg','RSA',
            '-keysize','3072','-validity','365','-dname','CN=localhost',
            '-ext','SAN=DNS:localhost,IP:127.0.0.1','-storetype','PKCS12',
            '-keystore',$tls,'-storepass:env','SF_TLS_PASSWORD')
    }
    if (!(Test-Path -LiteralPath $env:SF_DATA_STORE)) {
        Run-Program $keytool @('-genseckey','-alias','records-v1','-keyalg','AES',
            '-keysize','256','-storetype','PKCS12','-keystore',$env:SF_DATA_STORE,
            '-storepass:env','SF_DATA_PASSWORD')
    }
    if (!(Test-Path -LiteralPath $cert)) {
        Run-Program $keytool @('-exportcert','-alias','securefin-local','-keystore',$tls,
            '-storepass:env','SF_TLS_PASSWORD','-file',$cert)
    }

    $pgArgs = @('-X','-h','127.0.0.1','-p','5432','-w','-v','ON_ERROR_STOP=1')
    $oldPassword = $env:PGPASSWORD
    try {
        $env:PGPASSWORD = $env:SF_DB_PASSWORD
        $ErrorActionPreference = 'Continue'
        $ready = & $psql @pgArgs -U securefin_demo_app -d securefin_demo -Atc "SELECT to_regclass('public.accounts') IS NOT NULL AND (SELECT count(*) FROM accounts WHERE username IN ('demo-admin','demo-customer')) = 2" 2>$null
        $probeExit = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if ($probeExit -ne 0 -or $ready -ne 't') {
            $adminSecret = Read-Host -Prompt 'PostgreSQL postgres password (first-time setup)' -AsSecureString
            $env:PGPASSWORD = [Net.NetworkCredential]::new('', $adminSecret).Password
            $hashes = @(& $java -jar $jar --demo-verifiers)
            if ($LASTEXITCODE -ne 0 -or $hashes.Count -ne 2 -or
                @($hashes | Where-Object { $_ -notmatch '^\$argon2id\$[A-Za-z0-9$=+,/]+$' }).Count) {
                throw 'Could not generate demo password verifiers'
            }

            # The runtime password is random Base64, so it contains no SQL quotes.
            @"
SELECT format('CREATE ROLE securefin_demo_app LOGIN PASSWORD %L', '$env:SF_DB_PASSWORD')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securefin_demo_app')
\gexec
SELECT 'CREATE DATABASE securefin_demo'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'securefin_demo')
\gexec
"@ | & $psql @pgArgs -U postgres -d postgres -f -
            if ($LASTEXITCODE -ne 0) { throw 'Could not provision the local PostgreSQL demo' }

            # Refuse to seed a database unless the launcher owns its runtime credential.
            $adminPassword = $env:PGPASSWORD
            $env:PGPASSWORD = $env:SF_DB_PASSWORD
            Run-Program $psql ($pgArgs + @('-U','securefin_demo_app','-d','securefin_demo','-Atc','SELECT 1'))
            $env:PGPASSWORD = $adminPassword
            $hasSchema = & $psql @pgArgs -U postgres -d securefin_demo -Atc "SELECT to_regclass('public.accounts') IS NOT NULL"
            if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the demo database' }
            if ($hasSchema -eq 'f') {
                (Get-Content -Raw -LiteralPath 'db/schema.sql').Replace('securefin_app','securefin_demo_app') |
                    & $psql @pgArgs -U postgres -d securefin_demo -f -
                if ($LASTEXITCODE -ne 0) { throw 'Could not install the demo schema' }
            }
            @"
INSERT INTO accounts (username, email, password_hash, role) VALUES
('demo-admin', 'demo-admin@example.test', '$($hashes[0])', 'ADMIN'),
('demo-customer', 'demo-customer@example.test', '$($hashes[1])', 'CUSTOMER')
ON CONFLICT (username) DO NOTHING;
"@ | & $psql @pgArgs -U postgres -d securefin_demo -f -
            if ($LASTEXITCODE -ne 0) { throw 'Could not create the demo accounts' }
        }
    } finally {
        $env:PGPASSWORD = $oldPassword
    }

    $marker = Join-Path $demoDir 'certificate-trusted.txt'
    if (!(Test-Path -LiteralPath $marker)) {
        $answer = Read-Host -Prompt 'Trust this generated localhost certificate in your Windows account? (y/N)'
        if ($answer -eq 'y') {
            Run-Program 'certutil.exe' @('-user','-addstore','Root',$cert)
            Set-Content -LiteralPath $marker -Value 'Trusted for the local demo.'
        } else {
            Write-Host "To trust it later, rerun the launcher. Certificate: $cert"
        }
    }

    Write-Host ''
    Write-Host 'SecureFin demo: https://localhost:8444'
    Write-Host 'Customer: demo-customer / SecureFin-Customer-2026!'
    Write-Host 'Admin:    demo-admin    / SecureFin-Admin-2026!'
    Write-Host 'Keep this window open. Ctrl+C stops the demo.'
    Run-Program $java @('-jar',$jar)
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
