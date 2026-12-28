# Installs the real setup file on a real Windows machine, checks blocking, then removes it.
# Run as administrator on a machine you do not mind changing:  tests\end-to-end.ps1 ContentGuardSetup.exe
# Parts are independent, so they can run at the same time on separate machines.
param([Parameter(Mandatory)][string]$Setup,
      [ValidateSet('Blocking', 'Lists', 'Recovery', 'Removal')][string[]]$Part = @('Blocking', 'Lists', 'Recovery', 'Removal'))
$ErrorActionPreference = 'Stop'
$results = [Collections.Generic.List[string]]::new()
function Check($name, [bool]$ok, $info = '') {
    $results.Add($(if ($ok) { "PASS  $name" } else { "FAIL  $name  [$info]" })); $results[-1]
}
trap {
    if ($env:GITHUB_ACTIONS) { "::error title=Crashed::$_ at line $($_.InvocationInfo.ScriptLineNumber)%0A$($results -join '%0A')" }
    break
}
function Run($exe, $arguments) { (Start-Process $exe $arguments -Wait -PassThru).ExitCode }
function Lookup($name) {
    try { ([Net.Dns]::GetHostAddresses($name) | Where-Object { "$_" -notin '0.0.0.0', '::' }) -join ',' } catch { '' }
}
function Ask($command, $password = '', $arg = '') {
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'ContentGuard', 'InOut')
    $pipe.Connect(20000)
    $w = [IO.BinaryWriter]::new($pipe); $w.Write([string]$command); $w.Write([string]$password); $w.Write([string]$arg); $w.Flush()
    $r = [IO.BinaryReader]::new($pipe); $ok = $r.ReadBoolean(); $text = $r.ReadString(); $pipe.Dispose()
    [pscustomobject]@{ Ok = $ok; Text = $text }
}
function WaitFor([scriptblock]$test, $seconds = 60) {
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) { if (& $test) { return $true }; Start-Sleep 2 }
    return $false
}
# Opens each address in a real browser and returns the browser's own error, or '' if the page loaded.
function Browse($exe, [string[]]$urls) {
    $p = Start-Process $exe "--headless=new --disable-gpu --no-first-run --remote-debugging-port=9333 --user-data-dir=`"$env:TEMP\$([guid]::NewGuid())`" about:blank" -PassThru
    $tab = $null
    $null = WaitFor { try { $script:tab = @(Invoke-RestMethod http://127.0.0.1:9333/json/list | ForEach-Object { $_ } | Where-Object type -eq 'page')[0] } catch {}; $script:tab } 30
    $ws = [Net.WebSockets.ClientWebSocket]::new(); $none = [Threading.CancellationToken]::None
    $ws.ConnectAsync($script:tab.webSocketDebuggerUrl, $none).Wait()
    $id = 0
    foreach ($url in $urls) {
        $id++
        $msg = [ArraySegment[byte]][Text.Encoding]::UTF8.GetBytes((@{ id = $id; method = 'Page.navigate'; params = @{ url = $url } } | ConvertTo-Json -Compress))
        $ws.SendAsync($msg, 'Text', $true, $none).Wait()
        $buffer = [byte[]]::new(65536); $read = $ws.ReceiveAsync([ArraySegment[byte]]$buffer, $none)
        if (-not $read.Wait(30000)) { throw "$exe did not answer for $url" }
        $reply = [Text.Encoding]::UTF8.GetString($buffer, 0, $read.Result.Count) | ConvertFrom-Json
        [pscustomobject]@{ Url = $url; Error = [string]$reply.result.errorText }
    }
    $ws.Dispose(); Stop-Process $p -Force; $script:tab = $null; Start-Sleep 2
}

$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
$rules = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
$chromeKey = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
$installed = "$env:ProgramFiles\Content Guard\ContentGuard.exe"
$right = "$env:TEMP\right.txt"; $wrong = "$env:TEMP\wrong.txt"; $short = "$env:TEMP\short.txt"
Set-Content $right 'correct horse battery'; Set-Content $wrong 'not the password'; Set-Content $short 'abc'

# A setting the owner already had must survive an install and uninstall.
New-Item "$chromeKey\URLBlocklist" -Force | Out-Null
Set-ItemProperty $chromeKey DnsOverHttpsMode 'automatic'
Set-ItemProperty "$chromeKey\URLBlocklist" 1 'owner.example'
$hostsBefore = [Convert]::ToBase64String([IO.File]::ReadAllBytes($hosts))

# Sites that are NOT in our own list, so only the online filter can block them.
$filterOnly = 'nudity.testcategory.com', 'porn.com', 'pornpics.com', 'redgifs.com'
foreach ($s in $filterOnly) { Check "before: $s resolves" ((Lookup $s) -ne '') }

if ($Part -contains 'Blocking') {
# A wide sample: tubes, cams, pictures, comics, stories, dating, paid sites, games, forums.
$sample = 'youjizz.com', 'drtuber.com', 'xhamster.desi', 'xvideos2.com', 'sex.com', 'porn300.com', 'fuq.com', 'porndig.com', 'thumbzilla.com', 'keezmovies.com',
    'xhamsterlive.com', 'camster.com', 'flirt4free.com', 'jerkmate.com', 'erome.com', 'imagefap.com', 'fapello.com', 'sexstories.com', 'hentaihaven.xxx',
    'hanime.tv', 'hentai-foundry.com', 'rule34video.com', 'e-hentai.org', 'adultfriendfinder.com', 'ashleymadison.com', 'naughtyamerica.com', 'realitykings.com', 'manyvids.com',
    'clips4sale.com', 'nutaku.net', 'f95zone.to', 'theporndude.com', 'missav.com', 'javhd.com', 'coomer.su', 'simpcity.su', 'pornzog.com', 'ixxx.com', 'nudevista.com', 'xmoviesforyou.com'
$live = @($sample | Where-Object { (Lookup $_) -ne '' }) # skip sites that no longer exist
Check "sample is live: $($live.Count) of $($sample.Count)" ($live.Count -ge 25)

Check 'needs agreement' ((Run $Setup "--install-silent $right") -eq 1)
Check 'refuses short password' ((Run $Setup "--install-silent $short --user-agrees") -eq 2)
}
$code = Run $Setup "--install-silent $right --user-agrees"
Check 'installs' ($code -eq 0) "code $code $(Get-Content "$right.error.txt" -Raw -ErrorAction SilentlyContinue)"
Check 'service running' ((Get-Service ContentGuard).Status -eq 'Running')
Check 'starts with Windows' ((Get-CimInstance Win32_Service -Filter "Name='ContentGuard'").StartMode -eq 'Auto')
Check 'reports on' (WaitFor { (Ask 'status').Text -match '^on' }) (Ask 'status').Text

if ($Part -contains 'Blocking') {
foreach ($s in $filterOnly) { $r = Lookup $s; Check "blocked by filter: $s" ($r -eq '') $r }
foreach ($s in 'pornhub.com', 'www.xvideos.com') { $r = Lookup $s; Check "blocked by list: $s" ($r -eq '') $r }
$through = @($live | Where-Object { (Lookup $_) -ne '' })
Check "blocks all $($live.Count) live sites in a wide sample" ($through.Count -eq 0) "open: $($through -join ' ')"
foreach ($s in 'example.com', 'www.google.com', 'github.com', 'www.microsoft.com', 'www.reddit.com', 'old.reddit.com', 'x.com', 'twitter.com', 'www.youtube.com', 'www.nhs.uk') { Check "still works: $s" ((Lookup $s) -ne '') }

$browsers = @{ Chrome = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"; Edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe" }
foreach ($b in $browsers.GetEnumerator()) {
    if (-not (Test-Path $b.Value)) { Check "$($b.Key) present" $false; continue }
    foreach ($r in Browse $b.Value 'https://example.com/', 'https://de.pornhub.com/', 'https://www.porn.com/', 'https://www.bing.com/images/search?q=cat') {
        $open = $r.Url -match 'example' -or ($b.Key -eq 'Edge' -and $r.Url -match 'bing') # Edge locks Bing safe search instead
        Check "$($b.Key) $(if ($open) { 'opens' } else { 'blocks' }) $($r.Url) $($r.Error)" (($r.Error -eq '') -eq $open)
    }
}
}

if ($Part -contains 'Lists') {
# Nothing can be seen or changed without the password.
Check 'status shows no lists' ((Ask 'status').Text -eq 'on') (Ask 'status').Text
Check 'cannot see lists without password' (-not (Ask 'lists').Ok)
Check 'cannot add without password' (-not (Ask 'block' '' 'wikipedia.org').Ok -and (Lookup 'wikipedia.org') -ne '')
Check 'add a site' (Ask 'block' 'correct horse battery' 'https://www.wikipedia.org/wiki/x').Ok
Check 'added site is blocked' ((Lookup 'wikipedia.org') -eq '')
Check 'cannot remove without password' (-not (Ask 'unblock' 'nope nope' 'wikipedia.org').Ok)
Check 'cannot allow without password' (-not (Ask 'allow' '' 'porn.com').Ok)
Check 'remove with password' (Ask 'unblock' 'correct horse battery' 'wikipedia.org').Ok
Check 'removed site works again' (WaitFor { (Lookup 'wikipedia.org') -ne '' } 20)
Check 'allow with password' (Ask 'allow' 'correct horse battery' 'porn.com').Ok
Check 'allowed site works' (WaitFor { (Lookup 'porn.com') -ne '' } 20)
Check 'other sites stay blocked' ((Lookup 'redgifs.com') -eq '')
Check 'allow can be undone' ((Ask 'disallow' 'correct horse battery' 'porn.com').Ok -and (WaitFor { (Lookup 'porn.com') -eq '' } 20))
Check 'rejects nonsense' (-not (Ask 'block' 'correct horse battery' 'hello world').Ok)

}

if ($Part -contains 'Recovery') {
# Protection comes back by itself.
Set-Content $hosts '127.0.0.1 localhost'
Remove-Item "$rules\*" -Recurse -Force
Set-ItemProperty $chromeKey DnsOverHttpsMode 'secure'
Check 'repairs itself' (WaitFor { (Get-Content $hosts -Raw) -match 'pornhub' -and (Test-Path "$rules\*") -and (Get-ItemProperty $chromeKey).DnsOverHttpsMode -eq 'off' } 60)
Check 'blocks again after repair' (WaitFor { (Lookup 'redgifs.com') -eq '' } 20)
[IO.File]::WriteAllBytes($hosts, [Convert]::FromBase64String($hostsBefore))

# If a network will not let the filter through, the PC must keep its internet.
New-NetFirewallRule -DisplayName CGTest -Direction Outbound -Action Block -Protocol UDP -RemotePort 53 -RemoteAddress 1.1.1.3, 1.0.0.3 | Out-Null
Check 'steps aside if filter unreachable' (WaitFor { (Ask 'status').Text -match '^paused' } 180) (Ask 'status').Text
Check 'internet works while paused' (WaitFor { (Lookup 'www.python.org') -ne '' } 20)
Check 'own list blocks while paused' ((Lookup 'pornhub.com') -eq '')
Remove-NetFirewallRule -DisplayName CGTest
Check 'filter returns' (WaitFor { (Ask 'status').Text -match '^on' } 90) (Ask 'status').Text

}

if ($Part -contains 'Removal') {
# Settings are private to administrators.
$who = (Get-Acl "$env:ProgramData\ContentGuard").Access.IdentityReference.Value | Sort-Object -Unique
Check 'settings are locked down' (($who -join ';') -eq 'BUILTIN\Administrators;NT AUTHORITY\SYSTEM') ($who -join ';')
Check 'password not stored readable' (-not (Select-String -Path "$env:ProgramData\ContentGuard\settings.txt" -Pattern 'horse' -Quiet))

# Reinstalling keeps the password and lists.
Ask 'block' 'correct horse battery' 'keepme.example.com' | Out-Null
Check 'reinstall refuses wrong password' ((Run $Setup "--install-silent $wrong --user-agrees") -eq 2)
Check 'reinstall with password' ((Run $Setup "--install-silent $right --user-agrees") -eq 0) (Get-Content "$right.error.txt" -Raw -ErrorAction SilentlyContinue)
Check 'reinstall keeps list' ((Ask 'lists' 'correct horse battery').Text -match 'keepme.example.com')

# Look at the window.
if ($env:SCREENSHOTS) {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    New-Item $env:SCREENSHOTS -ItemType Directory -Force | Out-Null
    foreach ($shot in @{ app = $installed; setup = $Setup }.GetEnumerator()) {
        $p = Start-Process $shot.Value $(if ($shot.Key -eq 'setup') { '--setup' } else { ' ' }) -PassThru; Start-Sleep 12
        $size = [Windows.Forms.SystemInformation]::VirtualScreen
        $bmp = [Drawing.Bitmap]::new($size.Width, $size.Height)
        [Drawing.Graphics]::FromImage($bmp).CopyFromScreen(0, 0, 0, 0, $bmp.Size)
        $bmp.Save("$env:SCREENSHOTS\$($shot.Key).png"); Stop-Process $p -Force -ErrorAction SilentlyContinue
    }
}

# Uninstall puts everything back.
Check 'uninstall refuses wrong password' ((Run $installed "--uninstall-silent $wrong") -eq 2)
Check 'still protected' ((Get-Service ContentGuard).Status -eq 'Running')
Check 'uninstalls' ((Run $installed "--uninstall-silent $right") -eq 0) (Get-Content "$right.error.txt" -Raw -ErrorAction SilentlyContinue)
Start-Sleep 8
Check 'service gone' (-not (Get-Service ContentGuard -ErrorAction SilentlyContinue))
Check 'files gone' (-not (Test-Path "$env:ProgramFiles\Content Guard") -and -not (Test-Path "$env:ProgramData\ContentGuard"))
Check 'hosts file identical to before' ([Convert]::ToBase64String([IO.File]::ReadAllBytes($hosts)) -eq $hostsBefore)
Check 'name rules gone' (-not (Test-Path "$rules\*"))
$list = Get-Item "$chromeKey\URLBlocklist"
Check 'owner browser settings kept' ((Get-ItemProperty $chromeKey).DnsOverHttpsMode -eq 'automatic' -and ($list.GetValueNames() -join ',') -eq '1' -and $list.GetValue('1') -eq 'owner.example') ($list.GetValueNames() -join ',')
Check 'no Firefox or Brave leftovers' (-not (Test-Path 'HKLM:\SOFTWARE\Policies\Mozilla') -and -not (Test-Path 'HKLM:\SOFTWARE\Policies\BraveSoftware'))
Check 'not listed in Windows Settings' (-not (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ContentGuard'))
Check 'unfiltered again' (WaitFor { (Lookup 'redgifs.com') -ne '' } 20)

}

$failed = @($results | Where-Object { $_ -like 'FAIL*' })
if ($env:GITHUB_ACTIONS) { "::$(if ($failed) { 'error' } else { 'notice' }) title=$Part $($failed.Count) of $($results.Count) failed::$($results -join '%0A')" }
"$($failed.Count) of $($results.Count) failed"
exit [int]($failed.Count -gt 0)
