# Ham dung chung cho cac kich ban demo. Chi dung ky tu ASCII (Windows PowerShell 5.1).
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$SOC = "https://192.168.94.133"
$ATTACKER = "10.10.10.10"
$script:Mark = 1
$script:Results = @()

# Goi lenh tren may lab. Ma hoa base64 de PowerShell va WSL khong lam hong dau nhay, dau $ hay xuong dong.
function Invoke-Lab($target, $cmd, [switch]$NoTty) {
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($cmd.Replace("`r", "")))
    $remote = "bash <(echo $b64 | base64 -d)"
    if ($NoTty) { wsl.exe --exec ssh -q $target $remote } else { wsl.exe --exec ssh -q -tt $target $remote }
}
function Get-Lab($target, $cmd) { return ((Invoke-Lab $target $cmd -NoTty | Out-String).Trim()) }

$MAY = @{
    "lab-kali"        = "KALI - may ke tan cong, 10.10.10.10"
    "lab-ubuntu22"    = "VIC - may nan nhan, 10.10.10.20 (quan tri 10.10.1.20)"
    "lab-vm5-ai-soar" = "VM5 - may chay SOAR va AI, 10.10.1.30"
    "lab-so-eval"     = "SO - may Security Onion, 10.10.1.2"
}
$DAU = @{ "lab-kali" = "kali$ "; "lab-ubuntu22" = "vic$ "; "lab-vm5-ai-soar" = "vm5$ "; "lab-so-eval" = "so$ " }

function Step($t) {
    $script:StepNo++
    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor DarkYellow
    Write-Host "  BUOC $($script:StepNo) - $t" -ForegroundColor Yellow
    Write-Host ("=" * 78) -ForegroundColor DarkYellow
}
# Loi dan kieu thuyet trinh: hien tung cau, dung lai vua du de doc (cau dai dung lau hon)
function Explain($lines) {
    Write-Host ""
    foreach ($l in $lines) {
        Write-Host "  | " -NoNewline -ForegroundColor DarkCyan
        Write-Host $l -ForegroundColor Cyan
        if ($script:ReadMs) { Start-Sleep -Milliseconds ([Math]::Min(6500, 900 + 45 * $l.Length)) }
    }
}
function Flow($t) {
    Write-Host ""
    Write-Host "  DUONG DI CUA DU LIEU:" -ForegroundColor White
    Write-Host "  $t" -ForegroundColor Green
    if ($script:ReadMs) { Start-Sleep -Seconds 4 }
}
# In ten may + DUNG lenh se chay. Lenh ngan thi go tung chu, lenh dai hoac nhieu dong thi hien ngay.
function Show-Cmd($target, $cmd) {
    Write-Host "  [MAY] $($MAY[$target])" -ForegroundColor DarkGray
    $lines = @($cmd.Replace("`r", "").Trim() -split "`n")
    Write-Host $DAU[$target] -NoNewline -ForegroundColor Green
    if ($lines.Count -eq 1 -and $cmd.Length -le 200) {
        foreach ($c in $lines[0].ToCharArray()) { Write-Host $c -NoNewline; Start-Sleep -Milliseconds $script:TypeMs }
        Write-Host ""
    } else {
        Write-Host $lines[0]
        for ($k = 1; $k -lt $lines.Count; $k++) { Write-Host "  > $($lines[$k])" }
        if ($script:ReadMs) { Start-Sleep -Seconds 3 }
    }
}
# $sub = lenh nay dang lam gi
function Run($target, $sub, $cmd) {
    Write-Host ""
    Write-Host "  # $sub" -ForegroundColor DarkCyan
    Show-Cmd $target $cmd
    Invoke-Lab $target $cmd
}
function Pause-Demo($t) {
    Write-Host ""
    Write-Host "  >>> $t" -ForegroundColor Magenta
    Write-Host "  >>> Xong thi nhan Enter o cua so nay..." -ForegroundColor Magenta
    [void][Console]::ReadLine()
}

# Mo trang tren SOC va noi ro can nhin gi
function Open-Page($url, $look) {
    Write-Host ""
    Write-Host "  [MO DASHBOARD] $url" -ForegroundColor White -BackgroundColor DarkBlue
    foreach ($l in $look) { Write-Host "    - $l" -ForegroundColor White }
    try { Start-Process $url } catch { Write-Host "    (khong tu mo duoc, hay chep dia chi tren vao trinh duyet)" -ForegroundColor DarkGray }
    Pause-Demo "Quay man hinh dashboard. Chua dang nhap SOC thi dang nhap truoc."
}
function Open-Hunt($query, $look) {
    Open-Page ("$SOC/#/hunt?q=" + [Uri]::EscapeDataString($query)) (@("Cau truy van: $query", "Khong thay du lieu: chon lai khoang thoi gian (Last 1 hour) roi bam HUNT.") + $look)
}

# CHUNG MINH: cung MOT lenh chay truoc khi chan, sau khi chan va sau khi go. Lenh in OK hoac BI CHAN.
function Prove($when, $want, $p) {
    Write-Host ""
    Write-Host "  [CHUNG MINH - $when]  mong doi: $want" -ForegroundColor White
    Show-Cmd $p.Target $p.Cmd
    $out = Get-Lab $p.Target ("if { " + $p.Cmd + "; }; then echo '@@OK'; else echo '@@BLOCKED'; fi 2>&1")
    $got = if ($out -match '@@OK') { "LIEN LAC DUOC" } elseif ($out -match '@@BLOCKED') { "BI CHAN" } else { "KHONG RO (mat SSH toi may lab?)" }
    $text = ($out -replace '@@(OK|BLOCKED)', '').Trim()
    if ($text) { Write-Host $text }
    $good = $got -eq $want
    $color = if ($good) { "Green" } else { "Red" }
    Write-Host "  => $got" -ForegroundColor $color
    $script:Results += [pscustomobject]@{ Luc = $when; Kiem = $p.Name; MongDoi = $want; KetQua = $got; Dat = $good }
    if (-not $good) { $script:Bad = $true }
    return
}
# May khac van vao duoc VIC: SOAR chi cat dung ke tan cong
$OTHER = @{
    Name = "VM5 -> VIC (may khac)"; Target = "lab-vm5-ai-soar"
    Cmd = "sleep 1 | nc -nv -w 5 10.10.1.20 22 | grep -a SSH"
}

$AWK = @'
  function g(k){ return match($0,"\"" k "\":\"[^\"]*") ? "  " k "=" substr($0,RSTART+length(k)+4,RLENGTH-length(k)-4) : "" }
  function vn(){ return match($0,/"ts":"[0-9-]+T[0-9:]+/) ? sprintf("%02d%s",(substr($0,RSTART+17,2)+7)%24,substr($0,RSTART+19,6)) : "" }
  function n(k){ return match($0,"\"" k "\":[0-9]+") ? substr($0,RSTART+length(k)+3,RLENGTH-length(k)-3) : 0 }
  function poll(){ l=n("lines_read"); a=n("alerts_emitted"); print "  " vn() "  doc log: " l " dong moi, " a " canh bao moi" (a>0 ? "   <- CO CANH BAO MOI" : ""); fflush() }
  function show(){ match($0,/"event":"[a-z_]+/); e=substr($0,RSTART+9,RLENGTH-9); print "  " vn() "  " e g("label") g("ai_label") g("rule_label") g("action") g("action_id") g("op") g("verb") g("ip") g("template") g("error") "   " (e in vi ? "<- " vi[e] : ""); fflush() }
  BEGIN {
    vi["bundle_built"]="gom xong bang chung"; vi["alert_deferred"]="nhan canh bao Suricata, cho 5 phut cho Zeek ghi du"; vi["alert_suppressed"]="canh bao trung lap, gop lai"; vi["triage_ok"]="AI da phan tich"; vi["triage_fallback"]="AI loi, dung luat du phong"
    vi["rule_proposal"]="AI khong de xuat, luat de xuat thay"; vi["action_pending"]="cho nguoi duyet"; vi["proposal_merged"]="gop vao yeu cau dang mo"
    vi["proposal_denied"]="policy khong cho"; vi["telegram_delivered"]="da gui Telegram"; vi["callback_accepted"]="nhan nut bam hop le"
    vi["policy_allowed"]="Policy Engine cho phep"; vi["policy_denied"]="Policy Engine tu choi"; vi["action_executing"]="dang chay lenh tren VIC"
    vi["victim_command"]="lenh tren VIC"; vi["action_active"]="DANG CHAN"; vi["action_rolled_back"]="DA GO CHAN"
    vi["dry_run"]="chi ghi nhan, khong chan"; vi["action_failed"]="LOI"; vi["action_needs_review"]="CAN NGUOI XEM"; vi["question_answered"]="da tra loi"
  }
'@
# Doc audit cua SOAR tu diem danh dau, nen khong bo sot su kien du bam nut som hay muon
function Watch-Audit($rules, $seconds, $id, $names) {
    $body = "sudo -u soar bash <<'SOARRUN'`ntimeout --foreground $seconds awk -W interactive -v id='$id' '`n$AWK`n$rules`n' < <(exec tail -n +$($script:Mark) -F /var/log/soar/audit.jsonl 2>/dev/null)`nSOARRUN"
    Write-Host ""
    Write-Host "  # Theo doi nhat ky cua SOAR (audit.jsonl): moi viec SOAR lam deu ghi mot dong. Cot dau la gio Viet Nam." -ForegroundColor DarkCyan
    Show-Cmd "lab-vm5-ai-soar" "sudo -u soar tail -F /var/log/soar/audit.jsonl | grep -E '$names'"
    Invoke-Lab "lab-vm5-ai-soar" $body
}
function Set-Mark { $script:Mark = [int](Get-Lab "lab-vm5-ai-soar" "sudo cat /var/log/soar/audit.jsonl | wc -l") + 1 }
function Get-ActionId {
    return Get-Lab "lab-vm5-ai-soar" "sudo tail -n +$($script:Mark) /var/log/soar/audit.jsonl | grep -E '`"event`":`"(action_pending|proposal_merged)`"' | tail -1 | grep -o 'ACT-[0-9]*-[0-9a-f]*' | head -1"
}

function Wait-Proposal($minutes) {
    Step "Cho SOAR gom bang chung, AI phan tich, Telegram gui de xuat"
    Explain @(
        "Luc nay khong ai go lenh nao ca. Dich vu soar-app tren VM5 tu chay lien tuc, day la cac chang cua no:",
        "Chang 1 - DOC LOG: vao Security Onion bang SSH, tai khoan chi doc.  [soar/integration/adapter_a_file.py]",
        "Chang 2 - GOM BANG CHUNG: cho 4-5 phut cho du log, gop canh bao trung, lay them Zeek va PCAP.  [soar/integration/evidence.py, pcap.py]",
        "Chang 3 - RAG: tim doan tai lieu noi bo khop voi vu nay, chay ngay tren VM5.  [soar/rag/store.py, semantic.py]",
        "Chang 4 - AI: gui bang chung + tai lieu cho mo hinh ngon ngu, nhan ve JSON.  [soar/ai/prompt.py, triage.py]",
        "Chang 5 - KIEM TRA: dau ra AI sai dinh dang hoac bia bang chung thi bi loai.  [soar/ai/validator.py]",
        "Chang 6 - LUAT DU PHONG: AI bo sot ma bang chung da du thi luat co dinh de xuat thay.  [soar/ai/fallback_rules.py]",
        "Chang 7 - POLICY: du dieu kien moi gui nut Duyet len Telegram.  [soar/response/policy.py, config/policies]"
    )
    $py = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot "xem_ly_do.py")))
    [void](Get-Lab "lab-vm5-ai-soar" "echo $py | base64 -d > /tmp/xem_ly_do.py; chmod 644 /tmp/xem_ly_do.py")
    Run "lab-vm5-ai-soar" "SOAR dang doc nhung file log nao cua Security Onion" "sudo -u soar python3 /tmp/xem_ly_do.py nguon"
    Explain @(
        "Gio cho SOAR chay qua cac chang tren. Thuong mat $minutes phut.",
        "SOAR doc log moi 15 giay. Thay dau hieu roi no van cho them 4-5 phut cho du log, sau do moi gom bang chung va hoi AI."
    )
    Watch-Audit @'
  /"event":"integration_poll"/ {poll()}
  /"event":"(alert_deferred|alert_suppressed|bundle_built|triage_[a-z]+|rule_proposal|proposal_[a-z]+|action_pending|telegram_delivered)"/ {show()}
  /"event":"proposal_merged"/ {exit}
  /"event":"action_pending"/ {p=1}
  p && /"event":"telegram_delivered"/ && /ACT-/ {exit}
  /"event":"telegram_delivered"/ && /info:/ {print "    (tin nay chi de thong bao, KHONG co nut duyet; cho tin tiep theo)"; fflush()}
'@ 1500 "" "integration_poll|alert_|bundle_built|triage_|proposal|action_pending|telegram_delivered"
    $script:ActionId = Get-ActionId
    if ($script:ActionId -notmatch '^ACT-') { throw "Qua 25 phut khong co de xuat chan nao" }
    Write-Host "`n  >>> TELEGRAM DA CO YEU CAU DUYET: $($script:ActionId)  (han 15 phut)" -ForegroundColor Green

    Step "Ben trong SOAR: da gom gi, AI va RAG dua vao dau"
    Run "lab-vm5-ai-soar" "Goi bang chung: moi manh lay tu file nao, noi dung gi" "sudo -u soar python3 /tmp/xem_ly_do.py bang-chung $($script:ActionId)"
    Pause-Demo "Doc xong goi bang chung."
    Run "lab-vm5-ai-soar" "RAG lay doan tai lieu nao, AI tra loi gi, luat va policy" "sudo -u soar python3 /tmp/xem_ly_do.py ai $($script:ActionId)"
    Pause-Demo "Doc xong phan AI, RAG va policy."
}
# VIC tu ghi lai lenh ma SOAR goi sang, doc lap voi nhat ky cua SOAR
function Show-SudoLog {
    Explain @("SOAR tren VM5 vao VIC bang SSH, tai khoan soar-exec, va chi duoc phep chay dung mot script: soar_contain.sh.", "Day la nhat ky sudo cua chinh may VIC, ghi lai dung lenh SOAR da goi: hanh dong, ma so, IP, so phut.")
    Run "lab-ubuntu22" "Lenh that ma SOAR da chay tren VIC" "sudo journalctl -t sudo --no-pager -o short-iso --since today | grep soar_contain | grep $($script:ActionId) | grep -v ' check '"
}
function Wait-Decision {
    Step "BAN mo Telegram: Bang chung -> Phan tich AI -> Duyet"
    Explain @(
        "Day la diem mau chot cua he thong: AI chi DE XUAT, con nguoi moi la nguoi quyet dinh.",
        "Nut Bang chung cho xem log that. Nut Phan tich AI cho xem vi sao AI ket luan nhu vay.",
        "Bam Duyet roi van chua chan ngay: Policy Engine kiem tra lai lan cuoi (dung may, dung dai mang, dung bang chung).",
        "Yeu cau tu het han sau 15 phut, nen mot nut bam cu khong the gay chan nham."
    )
    Write-Host "  >>> Bam lan luot 3 nut tren Telegram. Script tu nhan ra, KHONG can nhan Enter." -ForegroundColor Magenta
    Write-Host "  >>> DUNG bam 'Go chan' luc nay. Script se bao khi nao bam." -ForegroundColor Magenta
    Watch-Audit @'
  !index($0,id) {next}
  /"event":"(callback_accepted|policy_[a-z]+|action_executing|dry_run|victim_command|action_active|action_failed|action_needs_review)"/ {show()}
  /"event":"(action_active|action_failed|action_needs_review|policy_denied)"/ || /"state":"(rejected|expired)"/ {exit}
'@ 960 $script:ActionId "callback|policy|action|victim_command"
    $state = Get-Lab "lab-vm5-ai-soar" "sudo grep '$($script:ActionId)' /var/log/soar/audit.jsonl | grep -c '`"event`":`"action_active`"'"
    if ($state -notmatch '[1-9]') { throw "Hanh dong khong duoc ap dung (bi tu choi, het han hoac loi)" }
    Show-SudoLog
}
function Talk-Blocked {
    Explain @(
        "Bay gio la phan chung minh. Minh chay lai DUNG cau lenh luc nay, khong doi mot chu.",
        "Neu chan that, lenh phai dung hinh roi bao het gio. Nhung may khac van phai vao VIC binh thuong."
    )
}
function Show-Rules {
    Run "lab-ubuntu22" "Xem rule cua SOAR dang co tren VIC (dang chan thi phai co 2 dong: chieu vao INPUT va chieu ra OUTPUT)" "sudo iptables -S | grep SOAR-ACT || echo '(khong co rule SOAR nao)'"
}
# In log goc tren may Security Onion (chi doc, chi lay ban ghi tu luc bat dau kich ban). Gio hien theo gio Viet Nam.
function Show-Zeek($log, $sub, $filter, $fields, $after) {
    if (-not $after) { $after = "cat" }
    $cmd = @'
D=/nsm/zeek; G=$(ls -t $D/logs/*/@LOG@.*.gz 2>/dev/null | head -1)
{ [ -n "$G" ] && zcat "$G"; cat $D/spool/logger/@LOG@.log; } 2>/dev/null | jq -Rr 'fromjson? | select(.ts >= @T0@ and (@FILTER@)) | [(.ts + 25200 | strftime("%H:%M:%S")), @FIELDS@] | map(tostring) | join("  ")' | { @AFTER@; } | grep . || echo '(Zeek chua ghi ban ghi nao)'
'@
    $cmd = $cmd.Replace("@LOG@", $log).Replace("@T0@", "$($script:T0)").Replace("@FILTER@", $filter).Replace("@FIELDS@", $fields).Replace("@AFTER@", $after)
    Run "lab-so-eval" $sub $cmd
}
function Show-Suricata($sub, $sid) {
    $cmd = @'
T=$(date -u -d @@T0@ +%FT%T)
cat $(ls -tr /nsm/suricata/eve-*.json | tail -2) | jq -Rr --arg t "$T" 'fromjson? | select(.event_type == "alert" and .alert.signature_id == @SID@ and .timestamp >= $t) | "\(.timestamp[0:19] + "Z" | fromdate + 25200 | strftime("%H:%M:%S"))  [\(.alert.signature_id)] \(.alert.signature)  \(.src_ip):\(.src_port) -> \(.dest_ip):\(.dest_port)"' | grep . || echo '(Suricata chua ghi canh bao nao)'
'@
    Run "lab-so-eval" $sub ($cmd.Replace("@T0@", "$($script:T0)").Replace("@SID@", "$sid"))
}
# Bo dem goi tin cua hai rule: so tang len la goi tin that su bi vut
function Show-Counters {
    Run "lab-ubuntu22" "Bo dem cua rule: cot pkts la so goi tin da bi VUT" "sudo iptables -L INPUT -v -n | sed -n 2p; sudo iptables -L -v -n | grep SOAR-ACT"
}

function Wait-Rollback {
    Step "Go chan (rollback)"
    Explain @(
        "Chan nham mot may cung nguy hiem nhu bo sot tan cong, nen moi lenh chan deu phai co duong lui.",
        "Co ba duong: nguoi bam nut Go chan, SOAR tu go khi het han, va VIC tu go neu may SOAR chet.",
        "O day minh bam nut Go chan de khoi phai cho het han."
    )
    Write-Host "  >>> Bam nut GO CHAN tren Telegram (hoac de yen cho het han)." -ForegroundColor Magenta
    Watch-Audit @'
  !index($0,id) {next}
  /"event":"(action_rolled_back|action_failed|action_needs_review)"/ {show(); exit}
  /"event":"callback_accepted"/ && /rollback/ {show()}
'@ 2100 $script:ActionId "callback|action_rolled_back"
    Run "lab-ubuntu22" "Lenh go chan ma SOAR da chay tren VIC" "sudo journalctl -t sudo --no-pager -o short-iso --since today | grep soar_contain | grep $($script:ActionId) | grep ' remove '"
    Show-Rules
}

# Dich vu mat gan 1 phut moi khoi dong xong, nen cho toi khi no tu bao che do
function Get-Mode {
    return Get-Lab "lab-vm5-ai-soar" @'
ID=$(systemctl show -p InvocationID --value soar-app)
for i in $(seq 90); do
  M=$(sudo journalctl _SYSTEMD_INVOCATION_ID=$ID --no-pager -o cat | grep -o 'executor=[A-Z-]*' | tail -1)
  [ -n "$M" ] && { echo "$M"; exit 0; }
  sleep 1
done
echo "KHONG THAY che do executor sau 90 giay"
'@
}
function Set-Live($on) {
    if ($on) {
        $script:LiveOn = $true
        Run "lab-vm5-ai-soar" "Tao file cau hinh bo sung cho dich vu soar-app, dat SOAR_EXECUTOR_LIVE=1" @'
sudo mkdir -p /etc/systemd/system/soar-app.service.d
sudo tee /etc/systemd/system/soar-app.service.d/override.conf <<'CONF'
[Service]
UnsetEnvironment=
UnsetEnvironment=SOAR_LLM_PROVIDER SOAR_LLM_BASE_URL SOAR_LLM_API_KEY_ENV SOAR_SO_HOST SOAR_ANALYSTS_PATH
Environment=SOAR_EXECUTOR_LIVE=1
CONF
'@
    } else {
        Run "lab-vm5-ai-soar" "Tat chan that: xoa file cau hinh bo sung, SOAR tro ve DRY-RUN" "sudo rm -f /etc/systemd/system/soar-app.service.d/override.conf"
    }
    Run "lab-vm5-ai-soar" "Nap lai cau hinh va khoi dong lai SOAR" "sudo systemctl daemon-reload && sudo systemctl restart soar-app && systemctl is-active soar-app"
    Write-Host ""
    Write-Host "  # Doc nhat ky dich vu de xac nhan che do that su (cho toi da 90 giay)" -ForegroundColor DarkCyan
    Show-Cmd "lab-vm5-ai-soar" "sudo journalctl -u soar-app --no-pager -o cat | grep -o 'executor=[A-Z-]*' | tail -1"
    $want = if ($on) { "executor=LIVE" } else { "executor=DRY-RUN" }
    $mode = Get-Mode
    Write-Host "  SOAR: $mode" -ForegroundColor White
    if (-not $mode.Contains($want)) { throw "Can $want nhung dang la: $mode" }
}

# Kiem tra truoc khi quay: thieu gi thi dung ngay, khong de hong giua chung
function Test-Lab($policy) {
    Step "Kiem tra lab truoc khi bat dau"
    $bad = @()
    foreach ($m in @("lab-kali", "lab-ubuntu22", "lab-vm5-ai-soar", "lab-so-eval")) {
        $ok = (Get-Lab $m "echo ket-noi-duoc") -match "ket-noi-duoc"
        $c = if ($ok) { "Green" } else { "Red" }
        Write-Host ("  {0,-18} {1}" -f $m, $(if ($ok) { "SSH OK" } else { "KHONG SSH DUOC" })) -ForegroundColor $c
        if (-not $ok) { $bad += $m }
    }
    if ($bad) { throw "Chua vao duoc: $($bad -join ', '). Bat may ao va WSL roi chay lai." }
    if ($policy -and (Get-Lab "lab-vm5-ai-soar" "sudo test -f /opt/soar/app/config/policies/$policy.yaml || sudo find /opt/soar -name $policy.yaml | grep -q . && echo co") -notmatch "co") {
        throw "VM5 chua co code moi (thieu $policy). Can cap nhat VM5 truoc."
    }
    if ((Get-Lab "lab-ubuntu22" "sudo grep -c rule_out /usr/local/sbin/soar_contain.sh") -notmatch "[1-9]") {
        throw "VIC chua co soar_contain.sh ban moi (chan hai chieu). Can cap nhat VIC truoc."
    }
    if ((Get-Lab "lab-ubuntu22" "sudo iptables -S | grep -c SOAR-ACT") -match "[1-9]") {
        throw "VIC con rule SOAR cua lan truoc. Cho het han hoac bam Go chan tren Telegram."
    }
    Write-Host "  Lab san sang, VIC khong con rule SOAR nao." -ForegroundColor Green
}

function Start-Demo($folder, $title, $story, $policy, [bool]$live, [scriptblock]$body, [scriptblock]$cleanup) {
    $script:StepNo = 0; $script:LiveOn = $false; $script:Bad = $false; $script:Results = @(); $script:ActionId = ""
    $script:TypeMs = if ($env:DEMO_FAST) { 0 } else { 22 }
    $script:ReadMs = if ($env:DEMO_FAST) { 0 } else { 1800 }
    try { Start-Transcript -Path (Join-Path $folder "run.log") -Force | Out-Null } catch { }
    try { Clear-Host } catch { }
    Write-Host "`n  $title" -ForegroundColor White -BackgroundColor DarkRed
    Explain $story
    if ($script:FlowText) { Flow $script:FlowText }
    $failed = $null
    try {
        Test-Lab $policy
        if ($live) {
            Step "Bat che do CHAN THAT (LIVE) tren may SOAR"
            Explain @(
                "Binh thuong SOAR chay o che do DRY-RUN: phan tich va hoi duyet, nhung khong dong vao may nao.",
                "De chan that, quan tri vien phai co y bat bien SOAR_EXECUTOR_LIVE=1. Khoi dong lai mat khoang 1 phut."
            )
            Set-Live $true
        }
        Set-Mark
        $script:T0 = [int](Get-Lab "lab-so-eval" "date +%s")
        & $body
    } catch {
        $failed = "$_"
        Write-Host "`n  DUNG LAI: $_" -ForegroundColor Red
    } finally {
        Step "Don dep"
        if ($cleanup) { & $cleanup }
        if ($script:LiveOn) { try { Set-Live $false } catch { Write-Host "  CANH BAO: $_" -ForegroundColor Red } }
        if ($script:Results.Count) {
            Write-Host "`n  BANG CHUNG MINH" -ForegroundColor White -BackgroundColor DarkGreen
            $script:Results | Format-Table -AutoSize | Out-String -Width 110 | Write-Host
        }
        if ($script:Closing -and -not $failed -and -not $script:Bad) {
            Write-Host "`n  TONG KET" -ForegroundColor White -BackgroundColor DarkGreen
            Explain $script:Closing
            Write-Host ""
        }
        if ($failed -or $script:Bad) { Write-Host "  KET QUA: CHUA DAT. $failed" -ForegroundColor Red }
        else { Write-Host "  KET QUA: DAT." -ForegroundColor Green }
        try { Stop-Transcript | Out-Null } catch { }
    }
}
