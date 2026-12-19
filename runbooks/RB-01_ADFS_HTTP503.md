# RB-01 · AD FS 로그인 HTTP 503 대응

| 항목 | 내용 |
|------|------|
| 여는 조건 | AD FS 로그인 페이지 또는 MFA 단계에서 `HTTP 503 Service Unavailable` |
| 적용 범위 | AD FS 2016 이상 + WAP 구성 (내부 AD FS 팜, DMZ WAP) |
| 목표 | 15분 안에 영향 범위(내부/외부, 전체/일부 RP)를 확정하고 30분 안에 우회 또는 복구 |
| 기준 환경 | 개인 테스트 랩에서 절차 검증. 운영 적용 전 각 조직의 변경 절차를 따를 것 |

## 0. 원칙

- 재시작부터 하지 않습니다. 재시작은 증거(이벤트 시퀀스)를 덮습니다. 먼저 시각과 범위를 기록합니다.
- 시각은 KST로 통일하고, 서버 간 시각 차이(time skew)부터 확인합니다.
- 상관 ≠ 인과. 결론에는 근거 이벤트와 반증 조건을 함께 적습니다.

## 1. 범위 확정 (5분)

| 질문 | 확인 방법 | 판단 |
|------|-----------|------|
| 내부망도 실패하나? | 내부 PC에서 `https://<federation-service>/adfs/ls/idpinitiatedsignon` 로그인 | 내부 정상 + 외부 실패 → WAP·DMZ 경로 의심 |
| 모든 RP가 실패하나? | 영향받지 않은 RP 1개로 로그인 | 일부 RP만 실패 → RP 설정·클레임·인증서 쪽 (RB-02) |
| 특정 단계에서만 실패하나? | 1차 인증 후 MFA 단계에서만 503인지 확인 | MFA 단계만 → MFA 공급자·사외 연동 지연 의심 |
| 언제 시작됐나? | 첫 신고 시각과 아래 이벤트의 첫 발생 시각 비교 | 이벤트 첫 발생 시각을 "첫 징후"로 기록 |

> IdpInitiatedSignOn 페이지가 꺼져 있으면 `Set-AdfsProperties -EnableIdPInitiatedSignonPage $true`로 켜야 하지만, 운영 정책상 끈 상태라면 점검이 끝난 뒤 반드시 원복합니다.

## 2. 로그 수집 (5분)

```powershell
# WAP 서버: AD FS Admin 로그에서 장애 시각 ±30분 이벤트
$start = (Get-Date '2000-01-01 13:00')   # 장애 시작 추정 시각으로 바꿀 것
$end   = $start.AddMinutes(60)
Get-WinEvent -FilterHashtable @{
    LogName   = 'AD FS/Admin'
    StartTime = $start
    EndTime   = $end
} | Where-Object { $_.Id -in 222, 230, 415, 224, 422 } |
    Select-Object TimeCreated, Id, LevelDisplayName, Message |
    Sort-Object TimeCreated |
    Export-Csv .\wap-events.csv -NoTypeInformation -Encoding UTF8

# 서버 간 시각 차이
w32tm /stripchart /computer:<adfs-node> /samples:3 /dataonly
```

## 3. 이벤트 해석

| 이벤트 (WAP, AD FS/Admin) | 의미 | 먼저 볼 곳 |
|---------------------------|------|------------|
| 230 | Congestion control이 동작해 요청을 거부함 | WAP→AD FS 왕복 지연, AD FS 의존 서비스(SQL, 특성 저장소, MFA 공급자) 지연 |
| 222 | WAP가 AD FS로 보낸 요청이 시간 초과 | AD FS 서버 부하, 네트워크, L4 상태 |
| 415 | WAP가 AD FS 구성을 가져오지 못함 (구성 동기화 실패) | WAP↔AD FS 프록시 트러스트, 인증서, 연결 |

읽는 순서:

1. 이벤트를 시간순으로 나열하고 **첫 발생 시각**을 표시합니다.
2. 230이 먼저 몰렸다면 "AD FS가 느려져 WAP가 스로틀링" 가설, 415가 먼저라면 "트러스트·구성 동기화 문제" 가설을 세웁니다.
3. 가설마다 반증 조건을 적습니다. 예: 230 가설인데 같은 시각 AD FS 서버의 요청 지연 카운터가 정상이면 가설을 버립니다.

## 4. 원인별 조치

### A. Congestion (230 우세)

1. 각 WAP의 `%windir%\ADFS\Config\microsoft.identityServer.proxyservice.exe.config`에서 `latencyThresholdInMSec`(권장 8000)와 `minCongestionWindowSize`(권장 64)를 확인합니다.
2. L4가 WAP→AD FS 구간에서 세션 고정(stickiness)을 쓰는지 확인합니다. Microsoft 권장은 고정 없이 라운드 로빈 또는 최소 연결입니다.
3. AD FS 의존 서비스(원격 SQL, 특성 저장소, MFA 공급자)의 지연을 성능 카운터로 확인합니다. MFA 단계에서만 503이면 MFA 공급자·사외 연동 구간을 우선 봅니다.

### B. 트러스트·구성 동기화 (415 우세)

1. WAP·AD FS 시각 동기화를 확인합니다.
2. `Get-AdfsCertificate -CertificateType Service-Communications`의 지문과 `netsh http show sslcert`의 certhash가 모든 노드에서 같은지 확인합니다.
3. 해결되지 않으면 `Install-WebApplicationProxy`로 프록시 트러스트를 다시 맺습니다(변경 승인 필요).

### C. 서비스 중단

1. `Get-Service adfssrv, appproxysvc` 상태를 확인합니다.
2. 재시작은 2·3단계 증거를 저장한 뒤에만 합니다.

## 5. 복구 확인

- [ ] 외부망에서 IdpInitiatedSignOn 로그인 성공
- [ ] 영향받았던 RP로 로그인과 MFA 완료
- [ ] 230·222·415가 15분 이상 다시 발생하지 않음
- [ ] 임시로 바꾼 설정(IdpInitiatedSignOn 등) 원복

## 6. 사후 기록 템플릿

| 항목 | 값 |
|------|----|
| 첫 징후 (이벤트 기준) | |
| 첫 신고 | |
| 영향 범위 | 내부/외부, 전체/일부 RP, 인증 단계 |
| 근거 이벤트 | |
| 원인 (확정/추정) | |
| 반증 조건 | |
| 조치 | |
| 재발 방지 | |

## 랩 재현 기록

| 날짜 | 재현 방법 | 관찰한 이벤트 | 결과 |
|------|-----------|---------------|------|
| (작성 예정) | | | |

## 참고

- Microsoft Learn: AD FS troubleshooting – Congestion control
- Microsoft Learn: Troubleshoot Web Application Proxy
- Microsoft Learn: Proxy trust between WAP and the AD FS server is broken
