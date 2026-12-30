# Chay: powershell -ExecutionPolicy Bypass -File .\run.ps1
. (Join-Path $PSScriptRoot "..\_lib\demo.ps1")

$FTP = @{
    Name = "Kali -> VIC cong 21 (FTP)"; Target = "lab-kali"
    Cmd = "sleep 1 | nc -nv -w 5 10.10.10.20 21 | grep 220"
}
$RULE = "INPUT -i ens38 -s 10.10.10.10 -p tcp --dport 9999 -m comment --comment UC6-TEST -j DROP"
$script:FlowText = 'Mang -> Zeek conn.log (S0) -> SOAR -> AI + RAG -> Telegram -> iptables tren VIC'
$script:Closing = @(
    "Hang nghin ket noi chi co SYN ma khong hoan tat: do la van tay cua SYN flood.",
    "Gioi han can noi that: chan tai may nan nhan cuu duoc may, nhung bang thong duong truyen van bi ton."
)
Start-Demo $PSScriptRoot "UC6 - SYN FLOOD: Zeek dem ket noi do dang -> AI -> chan may tan cong" @(
    "Kich ban: Kali ban 16000 goi SYN vao VIC trong khoang 8 giay (MITRE T1498/T1499).",
    "Moi goi mo mot ket noi khong bao gio hoan tat. Zeek ghi chung voi trang thai S0."
) "PCY-CONTAIN-DOS" $true {
    Step "TRUOC KHI CHAN: Kali noi chuyen duoc voi VIC"
    Prove "TRUOC KHI CHAN" "LIEN LAC DUOC" $FTP

    Step "Tan cong: SYN flood"
    Explain @(
        "Binh thuong mot ket noi TCP can ba buoc: SYN, SYN-ACK, ACK. Ke tan cong chi gui buoc dau, hang nghin lan."
    )
    Run "lab-ubuntu22" "Lam cong 9999 im lang (rule thu nghiem cua kich ban, KHONG phai rule cua SOAR)" "sudo iptables -I $RULE && echo da-them-UC6-TEST"
    Run "lab-kali" "Ban 16000 goi SYN" "sudo hping3 -S -p 9999 -i u500 -c 16000 10.10.10.20 2>&1"
    Run "lab-ubuntu22" "Go rule thu nghiem ngay" "sudo iptables -D $RULE && echo da-go-UC6-TEST"

    Step "Dieu tra tren Security Onion"
    Open-Hunt "source.ip:10.10.10.10 AND destination.port:9999" @("Bieu do dung dung trong vai giay, hang nghin ket noi.", "Mo mot dong: trang thai ket noi la S0 (chi co SYN, khong co tra loi).")

    Wait-Proposal "5-8"
    Show-Zeek "conn" "Zeek conn.log: 20 ket noi do dang dau tien va tong so" '."id.orig_h" == "10.10.10.10" and ."id.resp_p" == 9999' '."id.orig_h", ."id.orig_p", "->", ."id.resp_h", ."id.resp_p", "trang thai", .conn_state' @'
cat > /tmp/uc6-ds; head -20 /tmp/uc6-ds; echo "... tong cong: $(wc -l < /tmp/uc6-ds) ket noi"; rm -f /tmp/uc6-ds
'@
    Wait-Decision
    Step "SAU KHI CHAN: chay lai DUNG lenh do"
    Talk-Blocked
    Show-Rules
    Prove "SAU KHI CHAN" "BI CHAN" $FTP
    Show-Counters
    Prove "SAU KHI CHAN" "LIEN LAC DUOC" $OTHER

    Wait-Rollback
    Prove "SAU KHI GO" "LIEN LAC DUOC" $FTP
} {
    Run "lab-ubuntu22" "Don dep: tat dich vu gia lap, xoa file tam" "while sudo iptables -D $RULE 2>/dev/null; do :; done; echo 'VIC da sach'"
}
