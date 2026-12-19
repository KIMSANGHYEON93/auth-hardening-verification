# RB-03 · 노드 절체 기반 무중단 보안 조치

| 항목 | 내용 |
|------|------|
| 여는 조건 | 모의해킹·취약점 점검 지적(약한 TLS Cipher, HTTP 응답 헤더, 내부 경로 노출) 조치 |
| 적용 범위 | L4 뒤에 2대 이상으로 구성된 AD FS·WAP·IIS 팜 |
| 원칙 | 한 번에 한 노드. 조치 전 롤백 경로 확보. "조치했다"가 아니라 스크립트·스캔 통과로 완료 판정 |

## 사전 점검

- [ ] 팜의 다른 노드만으로 피크 트래픽을 감당할 수 있는가
- [ ] 변경 대상 레지스트리·web.config 백업 위치를 정했는가
- [ ] 조치 전 기준선: `Test-AuthServerHardening.ps1` 결과 CSV를 저장했는가
- [ ] TLS 1.0 비활성화가 WAP↔AD FS 트러스트나 연동 클라이언트에 영향을 주지 않는지 검증 환경에서 확인했는가 (구형 .NET 클라이언트는 강력한 암호화 설정 필요)

## 절차 (노드 단위 반복)

| 단계 | 행동 | 판정 |
|------|------|------|
| 1 | L4에서 대상 노드를 Drain, 활성 세션이 0이 될 때까지 대기 | L4 세션 수 0 |
| 2 | 레지스트리·설정 백업 (`reg export ...\SCHANNEL`, web.config 복사) | 백업 파일 존재 |
| 3 | 조치: 약한 Cipher·프로토콜 비활성, IIS `removeServerHeader`·`X-Powered-By` 제거, `enableVersionHeader=false`, 사용자 지정 오류 페이지 | 변경 내역 기록 |
| 4 | 재부팅 (SCHANNEL 변경은 재부팅 후 적용) | 서비스 정상 기동 |
| 5 | 원격 판정: `Invoke-NmapCipherCheck.ps1` + `Test-AuthServerHardening.ps1 -IncludeLocal` | Fail 0건 |
| 6 | 내부 IdpInitiatedSignOn과 대표 RP 1개 로그인 | 성공 |
| 7 | L4에 노드 복귀, 다음 노드로 | 트래픽 분산 확인 |

## 롤백

- 5·6단계에서 실패하면 노드를 Drain 상태로 둔 채 백업을 복원하고 재부팅합니다.
- 복원 후 같은 점검을 다시 돌려 기준선과 같은지 확인합니다.

## 완료 기준

- 모든 노드의 점검 CSV에 Fail 0건
- 조치 전후 CSV를 함께 보관 (재판정 근거)
