# RB-02 · AD FS 토큰 발급 실패 대응

| 항목 | 내용 |
|------|------|
| 여는 조건 | 로그인은 되는데 애플리케이션(RP)에서 "Access denied", "An error occurred", MSIS 오류 코드, 또는 SP 쪽 서명·클레임 오류 |
| 적용 범위 | AD FS 2016 이상, SAML 2.0·WS-Fed·OIDC/OAuth 2.0 RP |
| 목표 | 실패가 AD FS 쪽(발급 거부)인지 RP 쪽(수신 거부)인지 10분 안에 가르기 |
| 기준 환경 | 개인 테스트 랩에서 절차 검증. 운영 적용 전 각 조직의 변경 절차를 따를 것 |

## 1. 어디서 실패했나 (5분)

| 증상 | 실패 지점 | 다음 단계 |
|------|-----------|-----------|
| 오류 페이지 URL이 AD FS 서비스 이름 | AD FS가 발급을 거부 | 2장 |
| 오류 페이지 URL이 애플리케이션 주소 | 토큰은 나갔고 RP가 거부 | 4장 |
| OAuth 콜백에서 `invalid_grant` | 코드 교환 단계 실패 | 3장 OAuth 표 |

## 2. AD FS 쪽 로그 (Event ID)

```powershell
# AD FS 서버: Admin 로그의 364(요청 처리 실패)와 메시지 속 MSIS 코드
Get-WinEvent -FilterHashtable @{ LogName = 'AD FS/Admin'; Id = 364; StartTime = (Get-Date).AddHours(-1) } |
    Select-Object TimeCreated, @{ n = 'MSIS'; e = { ([regex]'MSIS\d{4}').Match($_.Message).Value } }, Message |
    Format-List

# 감사 로그를 켠 경우 Security 로그의 1200(토큰 발급), 1202(자격 증명 검증), 411(토큰 검증 실패)
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1200, 1202, 411; StartTime = (Get-Date).AddHours(-1) } |
    Select-Object TimeCreated, Id | Group-Object Id | Select-Object Name, Count
```

| 이벤트 | 의미 | 해석 |
|--------|------|------|
| 364 | 요청 처리 실패 | 메시지 안의 MSIS 코드와 RP 식별자로 원인 분류 |
| 1202 | 자격 증명 검증 성공 | 1202는 있는데 1200이 없으면 인증은 됐고 발급 단계(권한 부여·클레임)에서 막힘 |
| 1200 | 토큰 발급 성공 | 1200이 있는데 사용자가 실패하면 RP 쪽 문제 (4장) |
| 411 | 토큰 검증 실패 | 제출된 토큰·자격 증명이 잘못됨 |

## 3. 원인별 점검

### 권한 부여·클레임

```powershell
$rp = Get-AdfsRelyingPartyTrust -Name '<RP 이름>'
$rp | Select-Object Name, Enabled, AccessControlPolicyName, SignatureAlgorithm, EncryptionCertificate
$rp.IssuanceTransformRules
```

- `AccessControlPolicyName`이 있으면 정책(`$rp.ResultantPolicy`)이 권한을 결정합니다. 사용자가 조건(그룹, 위치, MFA)을 만족하는지 확인합니다.
- 필수 클레임(NameID, UPN, 이메일 등)이 실제로 발급되는지는 테스트용 RP(Dump Token 앱)에 같은 규칙을 걸어 확인합니다.

### OAuth / OIDC

| 오류 | 흔한 원인 | 확인 |
|------|-----------|------|
| `invalid_grant` + 코드 무효 | 코드 재사용·만료, 토큰 요청의 redirect_uri가 인가 요청과 다름 | 클라이언트 로그의 두 요청 redirect_uri 비교 |
| redirect_uri 거부 | 등록된 URI와 정확히 일치하지 않음 (경로·대소문자·끝 슬래시) | `Get-AdfsClient` / `Get-AdfsNativeClientApplication`의 RedirectUri |
| Device Flow 미지원 오류 | AD FS가 해당 grant를 지원하지 않음 | 지원 흐름(Authorization Code + PKCE 등)으로 전환 안내 |

### 인증서·시각

- 토큰 서명 인증서가 자동 롤오버됐는데 RP가 이전 인증서를 들고 있으면 서명 검증에 실패합니다. `Get-AdfsCertificate -CertificateType Token-Signing`의 Primary 지문과 RP에 등록된 지문을 비교합니다.
- AD FS와 RP의 시각 차이가 크면 `NotBefore`/`NotOnOrAfter` 검증에 실패합니다.

## 4. RP 쪽 거부일 때

- [ ] RP가 기대하는 Entity ID(`urn:example:rp` 형식)와 AD FS RP 식별자가 같은가
- [ ] RP가 요구하는 서명 알고리즘(SHA-256)과 RP 신뢰의 `SignatureAlgorithm`이 같은가
- [ ] RP가 암호화를 기대하지 않는데 AD FS에 암호화 인증서가 걸려 있지 않은가
- [ ] NameID 형식이 RP 요구와 같은가

## 5. 복구 확인

- [ ] 실패하던 사용자로 같은 RP 로그인 성공
- [ ] 같은 시각대 364 재발 없음
- [ ] 테스트용으로 바꾼 정책·규칙 원복

## 랩 재현 기록

| 날짜 | 재현 방법 | 관찰한 이벤트·코드 | 결과 |
|------|-----------|--------------------|------|
| (작성 예정) | | | |

## 참고

- Microsoft Learn: Troubleshoot SSO issues with AD FS (Dump Token app)
- Microsoft Learn: Frequently asked questions about AD FS (Event ID 364)
