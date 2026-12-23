$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
trap { [Console]::Out.WriteLine($_.Exception.Message); exit 1 }

$thumb = $env:CM_THUMBPRINT
$store = 'Cert:\LocalMachine\My'

function Grant-KeyRead($sid) {
    # Donne au compte du service le droit de lire la cle privee.
    $cert = Get-Item "$store\$thumb"
    $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    if (-not $key) { $key = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert) }
    if ($key -is [Security.Cryptography.RSACryptoServiceProvider]) { $name = $key.CspKeyContainerInfo.UniqueKeyContainerName }
    else { $name = $key.Key.UniqueName }
    $file = @("$env:ProgramData\Microsoft\Crypto\Keys\$name", "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys\$name") |
        Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $file) { throw 'Fichier de la cle privee introuvable' }
    & icacls.exe $file /grant "*${sid}:R" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Droits sur la cle privee non appliques' }
}

switch ($env:CM_ACTION) {
    'import' {
        $pw = ConvertTo-SecureString $env:CM_PFX_PASSWORD -AsPlainText -Force
        Import-PfxCertificate -FilePath $env:CM_PFX -CertStoreLocation $store -Password $pw | Out-Null
        if (-not (Get-Item "$store\$thumb").HasPrivateKey) { throw 'Cle privee absente apres import' }
    }
    'iis' {
        Import-Module WebAdministration
        $site = $env:CM_SITE
        $port = if ($env:CM_PORT) { [int]$env:CM_PORT } else { 443 }
        $hostName = [string]$env:CM_HOST
        if (-not (Get-Website | Where-Object { $_.Name -eq $site })) { throw "Site IIS introuvable : $site" }
        $find = {
            Get-WebBinding -Name $site -Protocol https | Where-Object {
                $p = $_.bindingInformation -split ':'
                [int]$p[-2] -eq $port -and $p[-1] -eq $hostName
            } | Select-Object -First 1
        }
        $binding = & $find
        $created = $false
        if (-not $binding) {
            if ($hostName) { New-WebBinding -Name $site -Protocol https -Port $port -HostHeader $hostName -SslFlags 1 }
            else { New-WebBinding -Name $site -Protocol https -Port $port }
            $binding = & $find
            $created = $true
        }
        $previous = [string]$binding.certificateHash
        try { $binding.AddSslCertificate($thumb, 'My') }
        catch {
            if ($created) { $binding | Remove-WebBinding }
            elseif ($previous) { (& $find).AddSslCertificate($previous, 'My') }
            throw
        }
        "PREVIOUS=$previous"
    }
    'rdp' {
        Grant-KeyRead 'S-1-5-20'
        $ts = Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
        $previous = $ts.SSLCertificateSHA1Hash
        $ts | Set-CimInstance -Property @{ SSLCertificateSHA1Hash = $thumb }
        "PREVIOUS=$previous"
    }
    'discover' {
        # Lecture seule. Seuls les certificats qui ont leur cle privee servent a quelque chose ici.
        foreach ($name in 'My', 'WebHosting', 'Remote Desktop') {
            Get-ChildItem "Cert:\LocalMachine\$name" -ErrorAction SilentlyContinue | Where-Object { $_.HasPrivateKey } | ForEach-Object {
                [Console]::Out.WriteLine("CERT`t$name`t" + [Convert]::ToBase64String($_.RawData))
            }
        }
        $procs = @{}
        Get-Process | ForEach-Object { $procs[[int]$_.Id] = $_.ProcessName }
        # Au-dela de 49151 : ports RPC dynamiques, sans certificat.
        Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -lt 49152 } | ForEach-Object {
            $address = ($_.LocalAddress -split '%')[0]
            [Console]::Out.WriteLine("PORT`t$address`t$($_.LocalPort)`t" + $procs[[int]$_.OwningProcess])
        }
    }
    default { throw 'Action inconnue' }
}
