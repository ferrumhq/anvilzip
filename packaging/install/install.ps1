# Installs AnvilZip for the current user:
#   irm https://ferrumhq.github.io/anvilzip/install.ps1 | iex
# It runs through iex in the caller's own window: the child scope keeps the preference
# variables out of the session, and errors are thrown rather than ending it.
& {
    $ErrorActionPreference = 'Stop'
    # The progress bar slows downloads down many times over in Windows PowerShell.
    $ProgressPreference = 'SilentlyContinue'
    $release = '@RELEASE_TAG@'
    $url = '@SETUP_URL@'
    $sha256 = '@SETUP_SHA256@'

    # A 32-bit PowerShell reports the machine's own architecture only in the second one.
    $architecture = $env:PROCESSOR_ARCHITEW6432
    if (-not $architecture) { $architecture = $env:PROCESSOR_ARCHITECTURE }
    if ($architecture -ne 'AMD64') {
        throw "AnvilZip is built for x64 Windows only, and this system is '$architecture'."
    }

    $protocols = [Net.ServicePointManager]::SecurityProtocol
    $folder = Join-Path ([IO.Path]::GetTempPath()) ('anvilzip-' + [Guid]::NewGuid().ToString('N'))
    try {
        [Net.ServicePointManager]::SecurityProtocol = $protocols -bor [Net.SecurityProtocolType]::Tls12
        $null = New-Item -ItemType Directory -Path $folder
        $setup = Join-Path $folder 'AnvilZip-Setup-x64.exe'

        Write-Host "Downloading AnvilZip $release..."
        Invoke-WebRequest -Uri $url -OutFile $setup -UseBasicParsing
        if ((Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash -ne $sha256) {
            throw "The downloaded installer does not match the SHA-256 of $release. Nothing was installed."
        }

        Write-Host 'Installing...'
        $options = '/SILENT', '/SUPPRESSMSGBOXES', '/NORESTART'
        $process = Start-Process -FilePath $setup -ArgumentList $options -PassThru -Wait
        if ($process.ExitCode -ne 0) {
            throw "The installer failed with exit code $($process.ExitCode)."
        }
        Write-Host "AnvilZip $release is installed. Find it in the Start menu."
    }
    finally {
        [Net.ServicePointManager]::SecurityProtocol = $protocols
        if (Test-Path -LiteralPath $folder) {
            try { Remove-Item -LiteralPath $folder -Recurse -Force }
            catch { Write-Warning "Could not delete $folder : $_" }
        }
    }
}
