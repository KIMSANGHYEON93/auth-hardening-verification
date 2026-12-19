<#
.SYNOPSIS
    nmap ssl-enum-ciphers 스캔 결과를 읽어 레거시 프로토콜·약한 Cipher를 판정한다.

.DESCRIPTION
    nmap을 실행해(-XmlPath를 주면 기존 XML만 분석) 서버가 실제로 협상하는 프로토콜과 Cipher Suite를 모은 뒤
    아래 기준으로 Pass/Fail을 낸다.
      - SSLv3, TLSv1.0, TLSv1.1 협상 가능 → Fail
      - RC4·3DES·DES·NULL·EXPORT·anon Cipher 협상 가능 → Fail
      - nmap이 매긴 최저 등급(least strength)이 A가 아니면 Warn
    Fail이 하나라도 있으면 종료 코드 1을 돌려준다.

.PARAMETER ComputerName
    스캔할 호스트

.PARAMETER Port
    포트 (기본 443)

.PARAMETER XmlPath
    이미 저장한 nmap XML(-oX) 결과 경로. 주면 nmap을 실행하지 않는다.

.EXAMPLE
    .\Invoke-NmapCipherCheck.ps1 -ComputerName sso.example.com

.EXAMPLE
    nmap -Pn -p 443 --script ssl-enum-ciphers -oX scan.xml sso.example.com
    .\Invoke-NmapCipherCheck.ps1 -XmlPath .\scan.xml

.NOTES
    nmap이 PATH에 있어야 한다. 본인이 점검 권한을 가진 서버에만 실행할 것.
#>
[CmdletBinding(DefaultParameterSetName = 'Scan')]
param(
    [Parameter(ParameterSetName = 'Scan', Mandatory)]
    [string] $ComputerName,

    [Parameter(ParameterSetName = 'Scan')]
    [int] $Port = 443,

    [Parameter(ParameterSetName = 'File', Mandatory)]
    [string] $XmlPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$legacyProtocols = 'SSLv3', 'TLSv1.0', 'TLSv1.1'
$weakCipher = 'RC4|3DES|_DES_|NULL|EXPORT|_anon_'

if ($PSCmdlet.ParameterSetName -eq 'Scan') {
    if (-not (Get-Command nmap -ErrorAction SilentlyContinue)) {
        throw 'nmap not found in PATH.'
    }
    $XmlPath = Join-Path ([System.IO.Path]::GetTempPath()) ("ssl-enum-{0}.xml" -f [guid]::NewGuid().ToString('N'))
    & nmap -Pn -p $Port --script ssl-enum-ciphers -oX $XmlPath $ComputerName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "nmap exited with $LASTEXITCODE" }
}

[xml] $doc = Get-Content -Path $XmlPath -Raw
$results = New-Object System.Collections.Generic.List[object]

foreach ($hostNode in $doc.nmaprun.SelectNodes('host')) {
    $addr = $hostNode.SelectSingleNode('address').GetAttribute('addr')
    foreach ($portNode in $hostNode.SelectNodes('ports/port')) {
        $target = '{0}:{1}' -f $addr, $portNode.GetAttribute('portid')
        $sslScript = $portNode.SelectSingleNode("script[@id='ssl-enum-ciphers']")
        if ($null -eq $sslScript) {
            $results.Add([pscustomobject]@{ Target = $target; Check = 'ssl-enum-ciphers'; Result = 'Inconclusive'; Detail = 'no script output (port closed or not TLS)' })
            continue
        }

        foreach ($protoTable in $sslScript.SelectNodes('table')) {
            $proto = $protoTable.GetAttribute('key')
            $cipherNames = @($protoTable.SelectNodes("table[@key='ciphers']/table/elem[@key='name']") | ForEach-Object { $_.InnerText })

            if ($legacyProtocols -contains $proto) {
                $results.Add([pscustomobject]@{ Target = $target; Check = "Protocol:$proto"; Result = 'Fail'; Detail = "negotiable ($($cipherNames.Count) ciphers)" })
            }
            else {
                $results.Add([pscustomobject]@{ Target = $target; Check = "Protocol:$proto"; Result = 'Pass'; Detail = "$($cipherNames.Count) ciphers" })
            }

            $weak = @($cipherNames | Where-Object { $_ -match $weakCipher })
            if ($weak.Count -gt 0) {
                $results.Add([pscustomobject]@{ Target = $target; Check = "Ciphers:$proto"; Result = 'Fail'; Detail = ($weak -join ', ') })
            }
        }

        $least = $sslScript.SelectSingleNode("elem[@key='least strength']")
        if ($least) {
            $grade = $least.InnerText
            $results.Add([pscustomobject]@{
                Target = $target; Check = 'LeastStrength'
                Result = if ($grade -eq 'A') { 'Pass' } else { 'Warn' }
                Detail = "nmap grade $grade"
            })
        }
    }
}

$results | Format-Table Target, Check, Result, Detail -AutoSize | Out-String -Width 220 | Write-Host
if (@($results | Where-Object Result -eq 'Fail').Count -gt 0) { exit 1 } else { exit 0 }
