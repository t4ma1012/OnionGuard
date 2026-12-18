$ErrorActionPreference='Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Start-Transcript -Path "$here\last_run.log" -Force | Out-Null
$steps = @(
 @{Sub="UC01 - Dò quét cổng (Port Scan) - chỉ giám sát, không tự động phản ứng"; Cmd="echo 'Kali 10.10.10.10  ->  MS2 10.10.10.30'"},
 @{Sub="Bước 1: Kẻ tấn công từ Kali dò quét 1024 cổng đầu của MS2 bằng nmap (SYN scan)";
   Cmd="sudo nmap -sS -p 1-1024 -T4 10.10.10.30";
   After=@(
    "Kết quả nmap ở trên: các cổng MỞ của MS2 (FTP, SSH, Telnet, SMB...) - đây là thứ kẻ tấn công thu được.",
    "Vì sao dùng nmap: đây là công cụ dò quét phổ biến nhất; giai đoạn đầu của mọi cuộc tấn công là trinh sát (MITRE T1046 - Network Service Discovery).",
    "Vì sao -sS: SYN scan chỉ gửi gói SYN, không hoàn tất bắt tay 3 bước nên nhanh và khó để lại log ở ứng dụng.",
    "Mô phỏng gì: hành vi một kẻ tấn công bên trong mạng đi tìm dịch vụ có thể khai thác trước khi tấn công thật (UC02 brute-force FTP, UC03 SQLi...).",
    "Một nguồn chạm hàng nghìn cổng trong chưa tới 2 giây - dấu vân tay của dò quét. Chuyển sang Security Onion xem hệ thống ghi nhận được gì.")}
)
& "$here\uc_demo.ps1" -SshTarget lab-kali -Steps $steps
Write-Host "`n  Nhấn Enter để đóng..." -ForegroundColor DarkGray; [void][Console]::ReadLine()
