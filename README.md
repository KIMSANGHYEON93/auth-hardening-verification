# auth-hardening-verification

> AD FS·WAP 기반 엔터프라이즈 SSO의 **보안 조치를 "같은 기준으로 다시 판정할 수 있는 상태"까지 닫는** 점검 스크립트와 장애 대응 런북 모음

엔터프라이즈 인증(AD FS 4.0·WAP·SAML 2.0·OIDC·MFA) 운영과 보안 검증을 해 온 엔지니어의 개인 포트폴리오 저장소입니다.
이 저장소의 코드와 문서는 **회사 원본이 아니며**, 개인 테스트 랩(운영 서버 아님)과 공개 문서를 기준으로 새로 작성했습니다. 자세한 범위는 [DISCLOSURE.md](DISCLOSURE.md)에 있습니다.

## 무엇을 해결하나

| 문제 | 이 저장소의 접근 |
|------|------------------|
| 모의해킹 지적(약한 TLS Cipher·HTTP 응답 헤더·내부 경로 노출)을 "조치했다"고만 보고하고 재검증 기준이 없음 | 서버 목록을 넣으면 항목별 Pass/Fail을 CSV로 남기는 PowerShell 점검 스크립트 |
| 인증 서버는 멈추면 전사 업무가 멈추므로, 조치 자체가 장애가 됨 | L4 노드 절체(Drain) → 조치 → 원격 스캔 → 스크립트 판정 → 복귀의 무중단 절차 |
| HTTP 503·토큰 발급 실패 같은 장애를 사람마다 다른 순서로 봄 | 증상 → 범위 확정 → 로그 상관 분석 → 조치 → 재발 방지 순서의 런북 |

## 실무 성과 요약 (비식별)

아래 수치는 회사 업무에서 나온 결과이며, 고객사·서버명·도메인·IP는 모두 뺐습니다. 이 저장소의 코드는 그 업무 코드를 옮긴 것이 아니라 같은 방식을 새로 구현한 샘플입니다.

| 항목 | 방법 | 결과 |
|------|------|------|
| 모의해킹 지적 조치 여부 점검 | 다수 서버 자동 판별 PowerShell | 수동 점검 대비 소요 시간 **70% 단축** |
| TLS·헤더·경로 노출 조치 | 인증 서버 **12대**, 무중단 5단계 절차 | 서버별 통과 판정 표준화 |
| MFA 교차 인증 우회 취약점 | 인증 수단 조합 예외 TC → 재현 → 수정 → 반복 회귀 | 같은 시나리오 반복 회귀에서 **재발률 0%** |
| 외부망 MFA 단계 HTTP 503 | WAP 이벤트(222·230·415) 시간순 상관 분석 | 영향 범위를 외부망 경로로 한정 |
| 장애 대응 표준화 | 5단계 대응 절차, 4주 OJT 커리큘럼 | 목표 MTTR 30분 이내 (목표치) |

## 저장소 구성

```
auth-hardening-verification/
├─ README.md
├─ DISCLOSURE.md                        # 비식별 기준, 회사 원본 아님
├─ runbooks/
│  ├─ RB-01_ADFS_HTTP503.md             # 외부망 503 / WAP Congestion 장애 대응
│  ├─ RB-02_ADFS_Token_Issuance_Failure.md  # 토큰 발급 실패 (Event 364 등)
│  └─ RB-03_Zero_Downtime_Hardening.md  # 노드 절체 기반 무중단 보안 조치
├─ scripts/
│  ├─ Test-AuthServerHardening.ps1      # 헤더·오류 페이지·레거시 TLS·SCHANNEL 점검
│  └─ Invoke-NmapCipherCheck.ps1        # nmap ssl-enum-ciphers 결과 판정 래퍼
└─ examples/
   └─ servers.sample.csv                # 더미 대상 목록 (문서용 예약 도메인·IP)
```

## How to Run

```powershell
# 1) 원격 점검: 응답 헤더, 오류 페이지 경로 노출, TLS 1.0/1.1 협상 여부
.\scripts\Test-AuthServerHardening.ps1 -TargetList .\examples\servers.sample.csv -OutputPath .\out\report.csv

# 2) 서버 로컬 점검까지 (AD FS/WAP 서버에서 관리자 권한으로 실행)
.\scripts\Test-AuthServerHardening.ps1 -ComputerName sso.example.com -IncludeLocal

# 3) 최종 판정: nmap으로 실제 협상되는 프로토콜·Cipher 확인
.\scripts\Invoke-NmapCipherCheck.ps1 -ComputerName sso.example.com -Port 443
```

- Windows PowerShell 5.1 또는 PowerShell 7 기준입니다. `-IncludeLocal`은 Windows Server에서만 동작합니다.
- 실패 항목이 하나라도 있으면 종료 코드 1을 돌려주므로, 조치 후 재판정이나 CI에 그대로 쓸 수 있습니다.
- 반드시 본인이 점검 권한을 가진 서버에만 실행하세요.

## 판정 기준

| 점검 | Pass 조건 |
|------|-----------|
| 응답 헤더 | `Server`·`X-Powered-By`·`X-AspNet-Version`·`X-AspNetMvc-Version` 헤더가 없거나 제품·버전 정보가 없음 |
| 오류 페이지 | 없는 경로 요청 시 응답 본문에 드라이브 경로(`C:\...`)·스택 트레이스·.NET 버전 정보가 없음 |
| 레거시 TLS | TLS 1.0·1.1 핸드셰이크가 서버에서 거부됨 |
| SCHANNEL (로컬) | SSL 2.0/3.0·TLS 1.0/1.1 서버 측 비활성, RC4·3DES Cipher 비활성 |
| Cipher Suite (로컬·nmap) | RC4·3DES·NULL·EXPORT·DES 계열이 목록에 없음 |

## Lessons

- 보안 조치는 "조치했다"로 끝나지 않습니다. 같은 기준으로 언제든 다시 판정할 수 있어야 끝납니다.
- 인증 서버의 조치는 그 자체가 장애 원인이 될 수 있으므로, 절체·롤백 경로를 먼저 만들고 조치합니다.
- 장애 분석은 추정이 아니라 이벤트 시각을 맞춰 범위를 좁히는 일입니다.

## Tech

AD FS 4.0 · WAP · SAML 2.0 · OIDC/OAuth 2.0 · MFA · IIS · SCHANNEL · PowerShell · nmap
