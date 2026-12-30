# Chay: powershell -ExecutionPolicy Bypass -File .\run.ps1
. (Join-Path $PSScriptRoot "..\_lib\demo.ps1")

$C2 = @{
    Name = "VIC -> C2 cong 8000"; Target = "lab-ubuntu22"
    Cmd = "curl -sS -m 5 -o /dev/null -w 'HTTP %{http_code}\n' http://10.10.10.10:8000/beacon"
}
$script:FlowText = 'Mang -> Zeek conn.log -> bo do nhip deu -> SOAR -> AI + RAG -> Telegram -> iptables'
$script:Closing = @(
    "Khong co chu ky nao cho ma doc nay. Thu to cao no chinh la nhip goi deu dan.",
    "SOAR chan may chu C2 ngay tren may nhiem, nen ma doc con song cung khong nhan duoc lenh."
)
Start-Demo $PSScriptRoot "UC4 - C2 BEACON: may nhiem goi ve C2 deu nhip -> cat kenh C2" @(
    "Kich ban: VIC da nhiem, cu 20 giay goi ve may chu dieu khien (Kali cong 8000) mot lan.",
    "Tung lan goi trong rat binh thuong. Chi khi nhin NHIP DEU moi thay bat thuong (MITRE T1071.001)."
) "PCY-CONTAIN-C2" $true {
    Step "Ke tan cong dung may chu C2 tren Kali"
    Run "lab-kali" "Mo may chu C2 cong 8000" "mkdir -p /tmp/ucc && cd /tmp/ucc && echo ok > beacon && (nohup python3 -I -m http.server 8000 --bind 10.10.10.10 > server.log 2>&1 < /dev/null &) ; sleep 1; ss -ltn | grep 10.10.10.10:8000"

    Step "TRUOC KHI CHAN: VIC lien lac duoc voi C2"
    Prove "TRUOC KHI CHAN" "LIEN LAC DUOC" $C2

    Step "VIC goi ve C2 moi 20 giay, 10 lan (khoang 3 phut)"
    Explain @(
        "Ma doc khong ngoi doi, no dinh ky hoi may chu: 'co lenh gi cho toi khong?'. Do goi la beacon.",
        "Hay de y dong ho: khoang cach giua cac lan goi luon la 20 giay. Con nguoi khong luot web nhu vay."
    )
    Run "lab-ubuntu22" "Mo phong ma doc hoi lenh deu dan" "for i in `$(seq 10); do curl -sS -m 5 -o /dev/null -w 'beacon %{http_code} ' http://10.10.10.10:8000/beacon; date +%T; [ `$i = 10 ] || sleep 20; done"
    Run "lab-kali" "Nhin tu may chu C2: VIC goi ve deu dan" "cat /tmp/ucc/server.log"

    Step "Dieu tra tren Security Onion"
    Open-Hunt "destination.ip:10.10.10.10 AND destination.port:8000" @("Cac ket noi tu 10.10.10.20 cach nhau dung 20 giay.", "Bam vao mot dong -> PCAP de xem noi dung goi tin.")

    Wait-Proposal "5-7"
    Show-Zeek "conn" "Zeek conn.log: khoang cach giua cac lan goi" '."id.resp_h" == "10.10.10.10" and ."id.resp_p" == 8000' '."id.orig_h", "->", ."id.resp_h", ."id.resp_p", .conn_state, .orig_bytes, "byte gui"' @'
sort | awk '{split($1,a,":"); s=a[1]*3600+a[2]*60+a[3]; print $0 (NR>1 ? "   cach lan truoc " s-p " giay" : ""); p=s}'
'@
    Wait-Decision
    Step "SAU KHI CHAN: chay lai DUNG lenh do"
    Talk-Blocked
    Show-Rules
    Prove "SAU KHI CHAN" "BI CHAN" $C2
    Show-Counters
    Prove "SAU KHI CHAN" "LIEN LAC DUOC" $OTHER

    Wait-Rollback
    Prove "SAU KHI GO" "LIEN LAC DUOC" $C2
} {
    Run "lab-kali" "Don dep: tat dich vu gia lap, xoa file tam" "pkill -f '[h]ttp.server 8000'; rm -rf /tmp/ucc; echo 'Kali da sach'"
}
