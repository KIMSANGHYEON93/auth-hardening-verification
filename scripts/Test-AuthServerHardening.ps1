<#
.SYNOPSIS
    인증 서버(AD FS·WAP·IIS)의 정보 노출과 레거시 TLS 설정을 점검해 항목별 Pass/Fail을 남긴다.

.DESCRIPTION
    원격 점검 (어디서나 실행):
      - HTTP 응답 헤더: Server, X-Powered-By, X-AspNet-Version, X-AspNetMvc-Version
      - 오류 페이지: 없는 경로 요청 시 드라이브 경로·스택 트레이스·.NET 버전 노출
      - 레거시 TLS: TLS 1.0 / TLS 1.1 핸드셰이크가 거부되는지
    로컬 점검 (-IncludeLocal, 대상 Windows Server에서 관리자 권한으로 실행):
      - SCHANNEL 프로토콜(SSL 2.0/3.0, TLS 1.0/1.1) 서버 측 비활성 여부
      - SCHANNEL Cipher(RC4, Triple DES) 비활성 여부
      - Get-TlsCipherSuite 목록의 약한 Cipher Suite

    결과는 객체로 출력하고, -OutputPath를 주면 CSV로 저장한다.
    Fail이 하나라도 있으면 종료 코드 1을 돌려준다.

    레거시 TLS 원격 점검은 이 스크립트를 실행하는 클라이언트가 TLS 1.0/1.1을 지원해야 의미가 있다.
    클라이언트가 해당 프로토콜을 막고 있으면 결과가 Inconclusive로 남으므로, 최종 판정은 nmap(Invoke-NmapCipherCheck.ps1)으로 한다.

.PARAMETER ComputerName
    점검할 호스트 이름 또는 IP (여러 개 가능)

.PARAMETER TargetList
    ComputerName, Port 열이 있는 CSV 경로

.PARAMETER Port
    HTTPS 포트 (기본 443)

.PARAMETER IncludeLocal
    현재 서버의 SCHANNEL·Cipher Suite 설정도 점검

.PARAMETER OutputPath
    결과 CSV 저장 경로

.EXAMPLE
    .\Test-AuthServerHardening.ps1 -TargetList .\examples\servers.sample.csv -OutputPath .\out\report.csv

.EXAMPLE
    .\Test-AuthServerHardening.ps1 -ComputerName sso.example.com -IncludeLocal

.NOTES
    포트폴리오용 샘플. 본인이 점검 권한을 가진 서버에만 실행할 것.
#>
[CmdletBinding(DefaultParameterSetName = 'ByName')]
param(
    [Parameter(ParameterSetName = 'ByName', Mandatory)]
    [string[]] $ComputerName,

    [Parameter(ParameterSetName = 'ByList', Mandatory)]
    [string] $TargetList,

    [int] $Port = 443,

    [switch] $IncludeLocal,

    [string] $OutputPath,

    [int] $TimeoutSec = 10
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# 인증서 검증은 이 점검의 목적이 아니므로 핸드셰이크 성공 여부만 본다.
$script:AcceptAnyCert = [System.Net.Security.RemoteCertificateValidationCallback] { $true }

$script:DisclosureHeaders = 'Server', 'X-Powered-By', 'X-AspNet-Version', 'X-AspNetMvc-Version'
$script:LeakPatterns = @(
    '[A-Za-z]:\\(?:inetpub|Windows|Program Files|Users)\\'   # 물리 경로
    'Server Error in .* Application'                          # ASP.NET 기본 오류 페이지
    'Stack Trace:'                                            # 스택 트레이스
    'Version Information:\s*Microsoft \.NET Framework'        # .NET 버전
)
$script:WeakCipherPattern = 'RC4|3DES|_DES_|NULL|EXPORT|_MD5$'

function New-Result {
    param($Target, $Check, $Result, $Detail)
    [pscustomobject]@{
        Timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Target    = $Target
        Check     = $Check
        Result    = $Result     # Pass | Fail | Warn | Inconclusive | Error
        Detail    = $Detail
    }
}

function Invoke-RawRequest {
    # PowerShell 5.1과 7에서 같은 동작을 위해 HttpWebRequest를 쓴다. 4xx/5xx도 응답으로 돌려준다.
    param([string] $Uri)

    $req = [System.Net.HttpWebRequest]::Create($Uri)
    $req.Method = 'GET'
    $req.AllowAutoRedirect = $false
    $req.Timeout = $TimeoutSec * 1000
    $req.ServerCertificateValidationCallback = $script:AcceptAnyCert
    try {
        $resp = $req.GetResponse()
    }
    catch [System.Net.WebException] {
        # PowerShell은 .NET 예외를 MethodInvocationException으로 감싸므로 안쪽 WebException을 찾는다.
        $ex = $_.Exception
        while ($ex -and -not ($ex -is [System.Net.WebException])) { $ex = $ex.InnerException }
        if ($null -eq $ex -or $null -eq $ex.Response) { throw }
        $resp = $ex.Response
    }
    try {
        $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
        $body = $reader.ReadToEnd()
        $headers = @{}
        foreach ($k in $resp.Headers.AllKeys) { $headers[$k] = $resp.Headers[$k] }
        [pscustomobject]@{
            StatusCode = [int]$resp.StatusCode
            Headers    = $headers
            Body       = $body
        }
    }
    finally {
        $resp.Close()
    }
}

function Test-ResponseHeaders {
    param([string] $HostName, [int] $Port)

    $target = "${HostName}:$Port"
    try {
        $r = Invoke-RawRequest -Uri "https://${HostName}:$Port/adfs/ls/"
    }
    catch {
        return New-Result $target 'ResponseHeaders' 'Error' $_.Exception.Message
    }

    foreach ($h in $script:DisclosureHeaders) {
        if (-not $r.Headers.ContainsKey($h)) {
            New-Result $target "Header:$h" 'Pass' 'absent'
            continue
        }
        $value = $r.Headers[$h]
        # Server 헤더는 제품·버전이 드러나면 Fail. 빈 값이나 일반 값은 Warn.
        if ($h -eq 'Server' -and $value -notmatch '\d|IIS|HTTPAPI|Kestrel|nginx|Apache') {
            New-Result $target "Header:$h" 'Warn' "present without version: $value"
        }
        else {
            New-Result $target "Header:$h" 'Fail' "present: $value"
        }
    }
}

function Test-ErrorPageDisclosure {
    param([string] $HostName, [int] $Port)

    $target = "${HostName}:$Port"
    $probe = [guid]::NewGuid().ToString('N')
    $paths = "/adfs/ls/$probe", "/$probe.aspx"

    foreach ($p in $paths) {
        try {
            $r = Invoke-RawRequest -Uri "https://${HostName}:$Port$p"
        }
        catch {
            New-Result $target "ErrorPage:$p" 'Error' $_.Exception.Message
            continue
        }
        $hits = @($script:LeakPatterns | Where-Object { $r.Body -match $_ })
        if ($hits.Count -gt 0) {
            New-Result $target "ErrorPage:$p" 'Fail' ("HTTP {0}; matched: {1}" -f $r.StatusCode, ($hits -join ' | '))
        }
        else {
            New-Result $target "ErrorPage:$p" 'Pass' ("HTTP {0}; no path/stack/version disclosure" -f $r.StatusCode)
        }
    }
}

function Test-LegacyTls {
    param([string] $HostName, [int] $Port)

    $target = "${HostName}:$Port"
    $protocols = @(
        @{ Name = 'TLS1.0'; Value = [System.Security.Authentication.SslProtocols]::Tls }
        @{ Name = 'TLS1.1'; Value = [System.Security.Authentication.SslProtocols]::Tls11 }
    )

    foreach ($proto in $protocols) {
        $tcp = New-Object System.Net.Sockets.TcpClient
        try {
            $connect = $tcp.BeginConnect($HostName, $Port, $null, $null)
            if (-not $connect.AsyncWaitHandle.WaitOne($TimeoutSec * 1000)) {
                New-Result $target "Protocol:$($proto.Name)" 'Error' 'TCP connect timeout'
                continue
            }
            $tcp.EndConnect($connect)

            $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $script:AcceptAnyCert)
            try {
                $ssl.AuthenticateAsClient($HostName, $null, $proto.Value, $false)
                New-Result $target "Protocol:$($proto.Name)" 'Fail' "server accepted $($ssl.SslProtocol)"
            }
            catch [System.Security.Authentication.AuthenticationException] {
                # 서버 거부와 클라이언트 측 비활성을 이 방식으로는 완전히 구분할 수 없다.
                New-Result $target "Protocol:$($proto.Name)" 'Pass' 'handshake rejected (confirm with nmap)'
            }
            catch [System.IO.IOException] {
                New-Result $target "Protocol:$($proto.Name)" 'Pass' 'connection closed during handshake (confirm with nmap)'
            }
            catch [System.ComponentModel.Win32Exception], [System.NotSupportedException], [System.ArgumentException] {
                New-Result $target "Protocol:$($proto.Name)" 'Inconclusive' "client cannot offer $($proto.Name): $($_.Exception.Message)"
            }
            finally {
                $ssl.Dispose()
            }
        }
        catch {
            New-Result $target "Protocol:$($proto.Name)" 'Error' $_.Exception.Message
        }
        finally {
            $tcp.Close()
        }
    }
}

function Test-LocalSchannel {
    $target = "$env:COMPUTERNAME (local)"
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'

    foreach ($p in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
        $key = Join-Path $base "Protocols\$p\Server"
        $item = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
        $enabled = if ($item -and ($item.PSObject.Properties.Name -contains 'Enabled')) { $item.Enabled } else { $null }

        if ($enabled -eq 0) {
            New-Result $target "Schannel:$p" 'Pass' 'Server Enabled=0'
        }
        elseif ($null -eq $enabled) {
            # 값이 없으면 OS 기본값을 따른다. 버전에 따라 기본 활성일 수 있으므로 명시적 비활성을 권장.
            New-Result $target "Schannel:$p" 'Warn' 'not explicitly disabled (OS default applies)'
        }
        else {
            New-Result $target "Schannel:$p" 'Fail' "Server Enabled=$enabled"
        }
    }

    $ciphers = Get-ChildItem -Path (Join-Path $base 'Ciphers') -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match '^RC4|^Triple DES' }
    if (-not $ciphers) {
        New-Result $target 'Schannel:Ciphers' 'Warn' 'RC4/Triple DES keys not present (OS default applies)'
    }
    foreach ($c in $ciphers) {
        $props = Get-ItemProperty -Path $c.PSPath -ErrorAction SilentlyContinue
        $enabled = if ($props -and ($props.PSObject.Properties.Name -contains 'Enabled')) { $props.Enabled } else { $null }
        if ($enabled -eq 0) {
            New-Result $target "Schannel:Cipher:$($c.PSChildName)" 'Pass' 'Enabled=0'
        }
        else {
            New-Result $target "Schannel:Cipher:$($c.PSChildName)" 'Fail' "Enabled=$enabled"
        }
    }

    if (Get-Command Get-TlsCipherSuite -ErrorAction SilentlyContinue) {
        $weak = @(Get-TlsCipherSuite | Where-Object { $_.Name -match $script:WeakCipherPattern })
        if ($weak.Count -eq 0) {
            New-Result $target 'CipherSuites' 'Pass' 'no RC4/3DES/DES/NULL/EXPORT suites enabled'
        }
        else {
            New-Result $target 'CipherSuites' 'Fail' ($weak.Name -join ', ')
        }
    }
    else {
        New-Result $target 'CipherSuites' 'Inconclusive' 'Get-TlsCipherSuite not available on this OS'
    }
}

# ---- main ----
$targets = if ($PSCmdlet.ParameterSetName -eq 'ByList') {
    Import-Csv -Path $TargetList | ForEach-Object {
        [pscustomobject]@{
            Host = $_.ComputerName
            Port = if ($_.PSObject.Properties.Name -contains 'Port' -and $_.Port) { [int]$_.Port } else { $Port }
        }
    }
}
else {
    $ComputerName | ForEach-Object { [pscustomobject]@{ Host = $_; Port = $Port } }
}

$results = New-Object System.Collections.Generic.List[object]
foreach ($t in $targets) {
    Write-Verbose "Checking $($t.Host):$($t.Port)"
    Test-ResponseHeaders     -HostName $t.Host -Port $t.Port | ForEach-Object { $results.Add($_) }
    Test-ErrorPageDisclosure -HostName $t.Host -Port $t.Port | ForEach-Object { $results.Add($_) }
    Test-LegacyTls           -HostName $t.Host -Port $t.Port | ForEach-Object { $results.Add($_) }
}
if ($IncludeLocal) {
    Test-LocalSchannel | ForEach-Object { $results.Add($_) }
}

$results | Format-Table Target, Check, Result, Detail -AutoSize | Out-String -Width 220 | Write-Host

if ($OutputPath) {
    $dir = Split-Path -Parent $OutputPath
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    # PowerShell 7에서는 -NoTypeInformation이 기본값이라 5.1에서만 붙인다
    $csvArgs = @{ Path = $OutputPath; Encoding = 'UTF8' }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $csvArgs.NoTypeInformation = $true }
    $results | Export-Csv @csvArgs
    Write-Host "Saved: $OutputPath"
}

$summary = $results | Group-Object Result | ForEach-Object { "{0}={1}" -f $_.Name, $_.Count }
Write-Host ("Summary: " + ($summary -join ', '))

if (@($results | Where-Object Result -eq 'Fail').Count -gt 0) { exit 1 } else { exit 0 }
