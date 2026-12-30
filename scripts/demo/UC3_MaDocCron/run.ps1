# Chay: powershell -ExecutionPolicy Bypass -File .\run.ps1
. (Join-Path $PSScriptRoot "..\_lib\demo.ps1")

$C2 = @{
    Name = "VIC -> C2 cong 8081"; Target = "lab-ubuntu22"
    Cmd = "curl -sS -m 5 -o /dev/null -w 'HTTP %{http_code}\n' http://10.10.10.10:8081/task"
}
$script:FlowText = 'Elastic Agent -> Logstash -> Elasticsearch -> Hunt  |  Zeek -> SOAR -> AI -> Telegram -> iptables'
$script:Closing = @(
    "Hai nguon nhin tu hai phia: Zeek thay ket noi ngoai mang, Elastic Agent thay tien trinh ben trong may.",
    "Thu tu xu ly rat quan trong: cat lien lac voi C2 truoc, roi moi go goc re la cron.",
    "SOAR chi tu dong hoa viec chan mang. Xoa cron la viec nguoi van hanh xac nhan, vi khong hoan tac duoc."
)
Start-Demo $PSScriptRoot "UC3 - MA DOC BAM TRU BANG CRON: Elastic Agent + AI -> cat C2 -> diet tan goc" @(
    "Kich ban: VIC da nhiem. Ma doc tu cai vao cron, moi phut song lai va goi ve C2 (Kali) moi 20 giay.",
    "Diet tien trinh khong du: cron se goi no day lai. Phai cat C2 truoc, roi moi go cron.",
    "Elastic Agent tren VIC gui tien trinh ve Security Onion; Zeek thay cac lan goi deu nhip."
) "PCY-CONTAIN-C2" $true {
    Step "Ke tan cong dung may chu C2 tren Kali"
    Run "lab-kali" "Mo may chu C2 cong 8081" "mkdir -p /tmp/ucb && cd /tmp/ucb && echo sleep > task && (nohup python3 -I -m http.server 8081 --bind 10.10.10.10 > server.log 2>&1 < /dev/null &) ; sleep 1; ss -ltn | grep 10.10.10.10:8081"

    Step "TRUOC KHI CHAN: VIC lien lac duoc voi C2"
    Prove "TRUOC KHI CHAN" "LIEN LAC DUOC" $C2

    Step "Ma doc mo phong cai vao VIC va bam tru bang cron"
    Explain @("Ky thuat MITRE T1053.003 (Cron). Script chi goi curl, khong pha gi.")
    Run "lab-ubuntu22" "Tao agent va dang ky vao /etc/cron.d" @'
systemctl is-active cron
mkdir -p /tmp/ucb
cat > /tmp/ucb/ucb-agent.sh <<'AGENT'
#!/bin/bash
for i in 1 2 3; do
  curl -s -m 5 -o /dev/null http://10.10.10.10:8081/task && r=goi-duoc || r=KHONG-goi-duoc
  echo "$(date +%T) $r" >> /tmp/ucb/agent.log
  [ $i = 3 ] || sleep $((20 - $(date +%s) % 20))
done
AGENT
chmod +x /tmp/ucb/ucb-agent.sh
echo "--- noi dung ma doc mo phong ---"; cat /tmp/ucb/ucb-agent.sh; echo "--- dong cron ---"
echo "* * * * * $USER /tmp/ucb/ucb-agent.sh" | sudo tee /etc/cron.d/ucb-demo
'@
    Run "lab-ubuntu22" "Doi hon 1 phut roi xem ma doc da tu goi ve C2" "sleep 75; cat /tmp/ucb/agent.log; ps -eo pid,ppid,cmd | grep '[u]cb-agent.sh'"
    Run "lab-kali" "Nhin tu may chu C2: VIC goi ve deu dan" "cat /tmp/ucb/server.log"

    Step "Dieu tra tren Security Onion (Elastic Agent)"
    Explain @("Elastic Fleet la noi quan ly cac Elastic Agent. Agent tren VIC gui tien trinh ve Security Onion qua Logstash.")
    Open-Page "$SOC/kibana/app/fleet/agents" @("Dong t4ma-ubun22 (may VIC) phai la Healthy.", "Bam vao ten may de xem agent dang thu thap nhung gi.")
    Open-Hunt '"ucb-agent.sh"' @("Tien trinh ucb-agent.sh lap lai moi phut, tien trinh cha la cron.", "Du lieu nay do Elastic Agent tren VIC gui ve qua Logstash, khong phai tu mang.")

    Wait-Proposal "6-8"
    Show-Zeek "conn" "Zeek conn.log: khoang cach giua cac lan goi" '."id.resp_h" == "10.10.10.10" and ."id.resp_p" == 8081' '."id.orig_h", "->", ."id.resp_h", ."id.resp_p", .conn_state, .orig_bytes, "byte gui"' @'
sort | awk '{split($1,a,":"); s=a[1]*3600+a[2]*60+a[3]; print $0 (NR>1 ? "   cach lan truoc " s-p " giay" : ""); p=s}'
'@
    Wait-Decision
    Step "SAU KHI CHAN: chay lai DUNG lenh do"
    Talk-Blocked
    Show-Rules
    Prove "SAU KHI CHAN" "BI CHAN" $C2
    Show-Counters
    Prove "SAU KHI CHAN" "LIEN LAC DUOC" $OTHER

    Step "Diet tien trinh: ma doc van song lai nho cron, nhung da mat C2"
    Explain @(
        "Nhieu nguoi nghi diet tien trinh la xong. Hay xem dieu gi xay ra sau mot phut."
    )
    Run "lab-ubuntu22" "Diet tien trinh roi doi 1 phut: cron goi no day lai, nhung khong goi ve C2 duoc nua" "pkill -f '[u]cb-agent.sh'; echo 'da diet luc' `$(date +%T); sleep 80; cat /tmp/ucb/agent.log; ps -eo pid,cmd | grep '[u]cb-agent.sh' && echo '=> CRON DA GOI NO DAY LAI'"
    if ((Get-Lab "lab-ubuntu22" "tail -2 /tmp/ucb/agent.log") -match '\s+goi-duoc') {
        Write-Host "  => CHUA DAT: ma doc van goi duoc C2 (co phai da bam Go chan som khong?)" -ForegroundColor Red; $script:Bad = $true
    } else { Write-Host "  => Ma doc song lai nhung KHONG goi duoc ve C2" -ForegroundColor Green }

    Step "Diet tan goc: go cron + diet tien trinh"
    Explain @("Buoc nay do NGUOI van hanh lam, SOAR khong tu xoa file hay diet tien trinh tren may nan nhan.")
    Pause-Demo "Ban dong y go persistence tren VIC?"
    Run "lab-ubuntu22" "Xoa cron, diet tien trinh, doi qua phut moi de chac chan no khong song lai" "sudo rm -f /etc/cron.d/ucb-demo; pkill -f '[u]cb-agent.sh'; sleep 70; pgrep -af '[u]cb-agent.sh' || echo '=> khong con ma doc nao chay'"

    Wait-Rollback
    Prove "SAU KHI GO" "LIEN LAC DUOC" $C2
    Explain @("Duong mang mo lai, nhung ma doc da bi go nen khong con ai goi ve C2.")
} {
    Run "lab-ubuntu22" "Don dep: tat dich vu gia lap, xoa file tam" "sudo rm -f /etc/cron.d/ucb-demo; pkill -f '[u]cb-agent.sh'; rm -rf /tmp/ucb; echo 'VIC da sach'"
    Run "lab-kali" "Don dep: tat dich vu gia lap, xoa file tam" "pkill -f '[h]ttp.server 8081'; rm -rf /tmp/ucb; echo 'Kali da sach'"
}
