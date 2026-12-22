# Action locale de l'agent pour Exchange Server. L'agent a deja importe le certificat
# dans le magasin Windows et fournit son empreinte dans CERT_THUMBPRINT.
#
# C:\ProgramData\CertAgent\agent.json :
#   "hooks": { "exchange": { "reload": ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
#     "Bypass", "-File", "C:\\ProgramData\\CertAgent\\action-exchange.ps1"] } }
# Puis, dans l'interface : service « Magasin de certificats Windows », action « exchange ».
$ErrorActionPreference = 'Stop'
Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn
Enable-ExchangeCertificate -Thumbprint $env:CERT_THUMBPRINT -Services IIS,SMTP -Force
