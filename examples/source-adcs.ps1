# Source « commande » pour une autorité Microsoft AD CS.
# A lancer sur un certserver installe sous Windows, membre du domaine. Le compte du
# service doit avoir le droit d'inscription sur le modele de certificat.
#
# server.json :
#   { "name": "AD CS", "type": "command", "command": ["powershell.exe", "-NoProfile", "-NonInteractive",
#     "-ExecutionPolicy", "Bypass", "-File", "C:\\ProgramData\\CertManager\\source-adcs.ps1",
#     "-CA", "srv-ca.exemple.local\\Exemple-CA", "-Template", "WebServer"] }
param([Parameter(Mandatory)][string]$CA, [Parameter(Mandatory)][string]$Template)
$ErrorActionPreference = 'Stop'

$base = Join-Path $env:TEMP ([guid]::NewGuid())
try {
    [IO.File]::WriteAllText("$base.csr", [Console]::In.ReadToEnd())
    $log = & certreq.exe -submit -q -config $CA -attrib "CertificateTemplate:$Template" "$base.csr" "$base.cer" 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path "$base.cer")) {
        [Console]::Error.WriteLine(($log -join ' '))
        exit 1
    }
    $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$base.cer"
    $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = 'NoCheck'
    [void]$chain.Build($cert)
    foreach ($e in $chain.ChainElements) {
        '-----BEGIN CERTIFICATE-----'
        [Convert]::ToBase64String($e.Certificate.RawData, 'InsertLineBreaks')
        '-----END CERTIFICATE-----'
    }
}
finally { Remove-Item "$base.*" -ErrorAction SilentlyContinue }
