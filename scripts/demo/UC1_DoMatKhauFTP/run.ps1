# Chay: powershell -ExecutionPolicy Bypass -File .\run.ps1
. (Join-Path $PSScriptRoot "..\_lib\demo.ps1")

$FTP = @{
    Name = "Kali -> VIC cong 21 (FTP)"; Target = "lab-kali"
    Cmd = "sleep 1 | nc -nv -w 5 10.10.10.20 21 | grep 220"
}
$script:FlowText = 'Mang -> Suricata (chu ky) + Zeek (conn.log) -> SOAR -> AI + RAG -> Telegram -> iptables'
$script:Closing = @(
    "Hai cong cu doc lap cung thay mot vu viec, nen ket luan dang tin hon nhieu.",
    "Ke tan cong bi chan theo dia chi IP, trong khi may khac van vao VIC binh thuong."
)
Start-Demo $PSScriptRoot "UC1 - DO MAT KHAU FTP: Suricata + Zeek + AI -> chan may tan cong" @(
    "Kich ban: Kali dung hydra thu 40 mat khau vao tai khoan FTP cua VIC (MITRE T1110).",
    "Suricata thay canh bao 2002383, Zeek ghi lai tung ket noi FTP lien tiep nhau."
) "PCY-CONTAIN-FTP-BRUTE" $true {
    Step "TRUOC KHI CHAN: Kali noi chuyen duoc voi FTP cua VIC"
    Prove "TRUOC KHI CHAN" "LIEN LAC DUOC" $FTP

    Step "Tan cong: do mat khau"
    Explain @(
        "Ke tan cong biet ten tai khoan, chi thieu mat khau, nen thu lien tuc tung cai mot.",
        "Moi lan sai, may chu FTP tra ma 530. Con nguoi go nham vai lan, may thi sai hang chuc lan mot phut."
    )
    Run "lab-kali" "Tao danh sach 40 mat khau de thu, in ra day du (5 cot)" "seq -f 'sai%g' 1 40 > /tmp/ftp-sai.txt; pr -5 -t -w 60 /tmp/ftp-sai.txt | expand; echo; wc -l /tmp/ftp-sai.txt"
    Run "lab-kali" "hydra thu tung mat khau, 4 luong song song. Co -V: in ra tung lan thu" "hydra -V -l labuser -P /tmp/ftp-sai.txt -t 4 ftp://10.10.10.20"
    Run "lab-ubuntu22" "Nhin tu may nan nhan: vsftpd ghi du tung lan dang nhap sai" "sudo grep 'FAIL LOGIN' /var/log/vsftpd.log | tail -40; echo; echo -n 'Tong so lan sai: '; sudo grep 'FAIL LOGIN' /var/log/vsftpd.log | tail -40 | wc -l"

    Step "Log goc tren Security Onion"
    Explain @("Hai cong cu ghi hai loai log khac nhau. Suricata keu len khi khop chu ky, Zeek lang le ghi moi ket noi.")
    Show-Suricata "Suricata: canh bao do mat khau FTP" 2002383
    Show-Zeek "conn" "Zeek: cac ket noi FTP lien tiep, moi dot 4 ket noi" '."id.orig_h" == "10.10.10.10" and ."id.resp_p" == 21' '."id.orig_h", "->", ."id.resp_h", ."id.resp_p", .conn_state, ((.duration // 0) * 10 | round / 10), "giay"'

    Step "Dieu tra tren Security Onion"
    Open-Hunt "source.ip:10.10.10.10 AND destination.port:21" @("Nhieu ket noi FTP lien tiep tu 10.10.10.10.")
    Open-Page "$SOC/#/alerts" @("Trang Alerts: tim canh bao 'ET SCAN Potential FTP Brute-Force attempt response'.")

    Wait-Proposal "5-11"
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
    Run "lab-kali" "Don dep: tat dich vu gia lap, xoa file tam" "pkill -x hydra; rm -f /tmp/ftp-sai.txt; echo 'Kali da sach'"
}
