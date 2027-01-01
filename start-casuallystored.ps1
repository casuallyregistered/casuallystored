$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot
Write-Host ""
Write-Host "  CasuallyStored · Local Encrypted Password Vault" -ForegroundColor DarkYellow
Write-Host "  Bound to http://127.0.0.1:8775 (localhost only)" -ForegroundColor DarkGray
Write-Host ""
python main.py
