<#
 Demo tu dong: in phu de Viet + "go" tung ky tu + chay lenh that qua SSH.
 Chay trong Windows Terminal cua ban (khong can go phim vao app khac).
 Vi du UC01:
   .\uc_demo.ps1 -SshTarget kali@192.168.94.xxx `
     -Sub "UC01 - Do quet cong: Kali -> MS2" `
     -Cmd "sudo nmap -sS -p 1-1024 -T4 10.10.10.30"
 Khuyen nghi: dung SSH key (ssh-copy-id) de khong phai nhap mat khau trong luc quay.
 Chay nhieu buoc: truyen -Steps (mang @{Sub=..;Cmd=..}).
#>
param(
  [Parameter(Mandatory)][string]$SshTarget,
  [string]$Sub, [string]$Cmd,
  [hashtable[]]$Steps,
  [int]$CharDelayMs = 45,
  [string]$Prompt = "t4ma@kali:~$ ",
  [switch]$NoWsl
)
[Console]::OutputEncoding = [Text.Encoding]::UTF8

function Show-Sub($t){ if($t){ Write-Host ""; Write-Host "  >> $t" -ForegroundColor Yellow; Write-Host "" } }
function Type-Out($t){
  Write-Host $Prompt -NoNewline -ForegroundColor Green
  foreach($c in $t.ToCharArray()){ Write-Host $c -NoNewline; Start-Sleep -Milliseconds ($CharDelayMs + (Get-Random -Max 40)) }
  Write-Host ""; Start-Sleep -Milliseconds 500
}
function Run-Step($s){
  Show-Sub $s.Sub; Start-Sleep 2
  Type-Out $s.Cmd
  if($NoWsl){ ssh -tt -o StrictHostKeyChecking=accept-new $SshTarget $s.Cmd }
  else { wsl.exe ssh -tt $SshTarget $s.Cmd }
  Start-Sleep 2
  if($s.After){
    Write-Host ""
    foreach($l in $s.After){ Write-Host "  [GIAI THICH] $l" -ForegroundColor Cyan; Start-Sleep -Milliseconds 2500 }
    Write-Host ""; Start-Sleep 3
  }
}
if(-not $Steps){ $Steps = @(@{Sub=$Sub; Cmd=$Cmd}) }
Clear-Host
foreach($s in $Steps){ Run-Step $s }
Write-Host "`n  [Xong - chuyen sang SOC Console]" -ForegroundColor Cyan
