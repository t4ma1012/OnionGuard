# Chay: powershell -ExecutionPolicy Bypass -File .\run.ps1
. (Join-Path $PSScriptRoot "..\_lib\demo.ps1")

$SHA1 = "6e328b998017b8b05d2e39986d5b1372d89e1849"
$DOWNLOAD = @{
    Name = "VIC tai file tu Kali"; Target = "lab-ubuntu22"
    Cmd = "mkdir -p /tmp/ucf && curl -sS -m 5 -o /tmp/ucf/invoice.exe -w 'HTTP %{http_code}, %{size_download} byte\n' http://10.10.10.10:8080/invoice.exe"
}
$script:EsDown = $false
$script:FlowText = 'Suricata/Zeek -> file log -> SOAR (khong can ES)  |  log -> Logstash -> Redis (cho) -> Elasticsearch'
$script:Closing = @(
    "Mot thanh phan lon chet, nhung kha nang phat hien va chan van con nguyen.",
    "Redis dong vai bo dem: log xep hang cho, Elasticsearch song lai thi chay vao du, khong mat dau vet."
)
# Sau khi go chan chi hoi may chu (-I), khong tai lai file: tai lai se sinh mot canh bao moi lan sang canh quay sau
$ASK = @{
    Name = "VIC hoi may chu Kali"; Target = "lab-ubuntu22"
    Cmd = "curl -sS -m 5 -I http://10.10.10.10:8080/invoice.exe | head -2 | grep HTTP"
}
Start-Demo $PSScriptRoot "UC8 - ELASTICSEARCH CHET: Redis giu log, SOAR van bat va chan duoc" @(
    "Kich ban: dung luc bi tan cong thi Elasticsearch ngung chay, SOC Console khong tim duoc gi.",
    "Logstash day log vao hang doi Redis cho toi khi Elasticsearch song lai, nen log khong mat.",
    "SOAR doc thang file log cua Suricata/Zeek, khong phu thuoc Elasticsearch, nen van chan duoc.",
    "Script se hoi mat khau sudo cua may Security Onion 3 lan. Ban tu go, script khong luu."
) "PCY-CONTAIN-MALWARE" $true {
    Step "Trang thai binh thuong"
    Open-Hunt "event.module:zeek" @("SOC dang tim duoc log binh thuong.")

    Step "Lam Elasticsearch ngung chay"
    $script:EsDown = $true
    Explain @(
        "Elasticsearch la noi SOC tim kiem log. No chet thi man hinh Hunt va Alerts deu mu.",
        "Cau hoi dat ra: neu ke tan cong ra tay dung luc nay thi sao?"
    )
    Run "lab-so-eval" "Dung container Elasticsearch, roi xem hang doi Redis (go mat khau sudo khi duoc hoi)" "sudo docker stop -t 60 so-elasticsearch; echo; echo -n 'So log dang cho trong Redis: '; sudo so-redis-count"
    Open-Hunt "event.module:zeek" @("Lan nay Hunt phai bao loi hoac khong co ket qua: SOC da mu.")

    Step "Tan cong dung luc SOC dang mu"
    Run "lab-kali" "May chu phat tan file mau vo hai (giong UC2)" @'
mkdir -p /tmp/ucf && cd /tmp/ucf
python3 -I -c 'open("invoice.exe","wb").write(b"MZ"+b"SOAR-UC-A harmless demo sample, not malware\n"*20)'
nohup python3 -I -m http.server 8080 --bind 10.10.10.10 > server.log 2>&1 < /dev/null &
sleep 1; ss -ltn | grep 10.10.10.10:8080
'@
    Prove "TRUOC KHI CHAN" "LIEN LAC DUOC" $DOWNLOAD
    Run "lab-kali" "Nhin tu may ke tan cong: VIC da vao tai file" "cat /tmp/ucf/server.log"

    Wait-Proposal "6-8"
    Explain @("Elasticsearch dang chet, nhung Zeek van ghi log ra dia. SOAR doc dung cac file nay.")
    Show-Zeek "files" "Zeek files.log: file di qua mang, kem ma bam" '."id.resp_h" == "10.10.10.10" and .sha1 != null' '."id.resp_h", "->", ."id.orig_h", (.mime_type // "?"), .total_bytes, "byte  sha1:", .sha1'
    Wait-Decision
    Step "SAU KHI CHAN: Elasticsearch van chet, SOAR van chan duoc"
    Talk-Blocked
    Show-Rules
    Prove "SAU KHI CHAN" "BI CHAN" $DOWNLOAD
    Show-Counters
    Prove "SAU KHI CHAN" "LIEN LAC DUOC" $OTHER

    Step "Bat lai Elasticsearch: log cho trong Redis chay vao"
    Run "lab-so-eval" "Xem hang doi da dai ra, bat lai Elasticsearch, roi xem hang doi rut dan (khoang 4 phut)" "echo -n 'Dang cho trong Redis: '; sudo so-redis-count; sudo docker start so-elasticsearch; for i in 1 2 3 4 5 6 7 8; do sleep 30; date +%T; sudo so-redis-count; done"
    $script:EsDown = $false
    Open-Hunt "`"$SHA1`"" @("Log cua vu tan cong xay ra LUC Elasticsearch chet nay da hien ra: khong mat du lieu.")

    Wait-Rollback
    Explain @("Lan nay chi hoi may chu (-I) chu khong tai lai file: duong da thong, nhung khong ai muon tai ma doc lan nua.")
    Prove "SAU KHI GO" "LIEN LAC DUOC" $ASK
} {
    if ($script:EsDown) {
        Write-Host "  BAT LAI ELASTICSEARCH (go mat khau sudo cua Security Onion):" -ForegroundColor Red
        Run "lab-so-eval" "Bat lai container Elasticsearch" "sudo docker start so-elasticsearch"
    }
    Run "lab-kali" "Don dep: tat dich vu gia lap, xoa file tam" "pkill -f '[h]ttp.server 8080'; rm -rf /tmp/ucf; echo 'Kali da sach'"
    Run "lab-ubuntu22" "Don dep: tat dich vu gia lap, xoa file tam" "rm -rf /tmp/ucf; echo 'VIC da sach'"
}
