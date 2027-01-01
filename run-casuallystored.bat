@echo off
title CasuallyStored - Local Password Vault
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-casuallystored.ps1"
pause
