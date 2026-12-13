# Installs Chocolatey (if needed), GHC, cabal, and CPSA 4 on Windows.
# Run from an elevated (Administrator) PowerShell:
# Set-ExecutionPolicy Bypass -Scope Process -Force; .\install-cpsa.ps1
$ErrorActionPreference = 'Stop'

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }

# --- Require admin (Chocolatey installs need it) ---------------------------
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run this script from an elevated (Administrator) PowerShell."
}

# --- 1. Chocolatey ----------------------------------------------------------
if (-not (Get-Command choco -ErrorAction SilentlyContinue)) {
    Write-Step "Installing Chocolatey"
    Set-ExecutionPolicy Bypass -Scope Process -Force
    [System.Net.ServicePointManager]::SecurityProtocol = `
        [System.Net.ServicePointManager]::SecurityProtocol -bor 3072
    Invoke-Expression ((New-Object System.Net.WebClient).DownloadString(
        'https://community.chocolatey.org/install.ps1'))
} else {
    Write-Step "Chocolatey already installed"
}

# Helper to refresh PATH in the current session
$chocoProfile = "$env:ChocolateyInstall\helpers\chocolateyProfile.psm1"
if (Test-Path $chocoProfile) { Import-Module $chocoProfile }
function Update-SessionPath {
    if (Get-Command Update-SessionEnvironment -ErrorAction SilentlyContinue) {
        Update-SessionEnvironment
    } else {
        $env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' +
                    [Environment]::GetEnvironmentVariable('Path','User')
    }
}
Update-SessionPath

# --- 2. GHC + cabal ---------------------------------------------------------
Write-Step "Installing GHC and cabal via Chocolatey"
choco install ghc cabal -y --no-progress --force
if ($LASTEXITCODE -notin 0, 1641, 3010) { throw "Chocolatey install failed ($LASTEXITCODE)" }
Update-SessionPath

if (-not (Get-Command ghc -ErrorAction SilentlyContinue)) {
    throw "ghc not found on PATH after install. Open a new terminal and re-run."
}
Write-Host ("GHC:   " + (ghc --version))
Write-Host ("cabal: " + ((cabal --version) | Select-Object -First 1))

# --- 3. CPSA from Hackage ---------------------------------------------------
Write-Step "Installing CPSA from Hackage"
cabal update
if ($LASTEXITCODE -ne 0) { throw "cabal update failed" }
cabal install cpsa --overwrite-policy=always
if ($LASTEXITCODE -ne 0) { throw "cabal install cpsa failed" }

# --- 4. Make sure cabal's bin directory is on the user PATH -----------------
$cabalBin = Join-Path $env:APPDATA 'cabal\bin'
$userPath = [Environment]::GetEnvironmentVariable('Path','User')
if (($userPath -split ';') -notcontains $cabalBin) {
    Write-Step "Adding $cabalBin to user PATH"
    [Environment]::SetEnvironmentVariable('Path', "$userPath;$cabalBin", 'User')
}
$env:Path += ";$cabalBin"

# --- 5. Verify --------------------------------------------------------------
Write-Step "Verifying installation"
if (Get-Command cpsa4 -ErrorAction SilentlyContinue) {
    cpsa4 --version
} else {
    Write-Warning "cpsa4 not found in this session. Open a new terminal and try again."
}

Write-Host "`nDone. Typical CPSA4 workflow:"
Write-Host "  cpsa4 protocol.scm -o protocol.txt"
Write-Host "  cpsagraph protocol.txt -o protocol.xhtml"

# SIG # Begin signature block
# MIIFpAYJKoZIhvcNAQcCoIIFlTCCBZECAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDkc3F26Lrcw/oL
# DkOi4TVZXLsM01YhqBvDtodvC2NLdaCCAxQwggMQMIIB+KADAgECAhBs8xdDbuVj
# vEikMZKQRztaMA0GCSqGSIb3DQEBCwUAMCAxHjAcBgNVBAMMFVBvd2VyU2hlbGwg
# TG9jYWwgQ2VydDAeFw0yNjEyMTExOTExMDNaFw0yNzEyMTExOTMxMDNaMCAxHjAc
# BgNVBAMMFVBvd2VyU2hlbGwgTG9jYWwgQ2VydDCCASIwDQYJKoZIhvcNAQEBBQAD
# ggEPADCCAQoCggEBAMcaTEwK4ZSC9zEIlOPnd99j2dee5fJBjcHz+dob/isRUqhg
# 0kz5WHUZFB1GynxXtrs5OFWt+w9jqwxc7KjVkIsq1EC0x44J66LjAJQ4361c8IeY
# +yc5TH6Kl9mfYWqIW0XDaa62HpB0iUr9IYnC0kDDalliVTkQqmif6SaQL+i0t0O9
# 2yIzqNwvidWjrhIyOseqxIiLsLuQYX1pkwmvXZXxJKbEIyJnkSOmt9FZCJRHJHHS
# gLmpjgHBNn+oyRfWwx7cDLHSNeuqgG43avVlhVTxrBfgh7+6xxSvrJEPtBMav0KO
# 7oROP9PuSl6HzaKihu8QsTIEZg9ifdsmkBfW4pUCAwEAAaNGMEQwDgYDVR0PAQH/
# BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMDMB0GA1UdDgQWBBT0LoPiryMomCzN
# hOTi5EtCm3ZCozANBgkqhkiG9w0BAQsFAAOCAQEAjih1TAMDHZOcdCBnG17DLD2w
# 0+cOpVHuiR4OVumbqUp1jozfH+f6t2RrH18XLUoZ3i1xhIsDIZdbXvlbP+DG7TyX
# c6rGKEpc8K+bPATg4Ztem/aepIGpGC1r6sh+iQKa3DSSKwF/UFgzPhhQuYwwMjfF
# RyLCyRmA1kDeIiemi+OuSZxR2tQ+H+gR296YKc3eZJIj62UMnoNhtBkP3FhagY1n
# ZPdBQlN8OYGAHJ4mSQjWTDg2Lx/3Ovn3rZqlDbhdxedu9K/ybwQJ5UbDn3SmYMBN
# jn3EXYYjBVixby1KMle6OVMP5XikVKxkWieG+v3BJt0plKpcLEIqw6dXf1ho/zGC
# AeYwggHiAgEBMDQwIDEeMBwGA1UEAwwVUG93ZXJTaGVsbCBMb2NhbCBDZXJ0AhBs
# 8xdDbuVjvEikMZKQRztaMA0GCWCGSAFlAwQCAQUAoIGEMBgGCisGAQQBgjcCAQwx
# CjAIoAKAAKECgAAwGQYJKoZIhvcNAQkDMQwGCisGAQQBgjcCAQQwHAYKKwYBBAGC
# NwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEINvVok599BAucYb4
# YZ4zL24ZVFkjU4oUcrqPhaCHRKOuMA0GCSqGSIb3DQEBAQUABIIBABXUYtoly62+
# LER2LT8ZGqRKu47jn1y/E1+WQh8S72NNZDon9ipgSGpx+S+JJsdi4HERalTMBUDh
# ldq/q7SdUpml6X4bznwC/g7TxMtaEZKK1mAdMSf78K2oOLHnf+7I32PDyE9saV+Q
# V1aneTUfyfyA6bKjQ+AQOCjwSNpWCprSGLDeMhyMvl3gxX0xxJmSrd81opE+HZkN
# sDPwPXsmgOBJDH5DOx6Jh1a5txrR3w4CeuzbvTW//AQuuqUWXxwHXJ+vvx7OaDqy
# gTTaMKHf1CrPR7O4+q9J/RFzts8T8VhcktP8f6Z2Idrw4jjzJrfCqO5bvgm9nXZJ
# gynxJ+tAM4E=
# SIG # End signature block
