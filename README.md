# oci-hunt

Oracle Cloud Always Free ARM 인스턴스(VM.Standard.A1.Flex, 2 OCPU / 12 GB)를 자리가 날 때까지 60초마다 만들어 보는 GitHub Actions 워크플로.

- 실행: `.github/workflows/hunt.yml` — 한 번 실행이 5시간 30분 동안 60초마다 시도하고, 30분마다 다음 실행을 깨운다. `concurrency` 로 실행이 겹치지 않는다 (실행 중이면 다음 실행은 대기했다가 이어받음)
- 429(요청 과다)가 뜨면 간격을 60초 → 120초 → 240초 → 최대 5분으로 늘리고, 다른 응답이 오면 다시 60초로 돌아간다
- 코드: `hunter_ci.py`
- 비밀값은 저장소에 없고 모두 **Settings → Secrets and variables → Actions** 에 둔다:
  `OCI_USER`, `OCI_TENANCY`, `OCI_FINGERPRINT`, `OCI_REGION`, `OCI_KEY`, `SSH_PUBLIC_KEY`, `DISCORD_WEBHOOK`(선택)
- 서버를 잡으면 바로 멈추고 디스코드로 알리고(IP 는 안 보냄) 워크플로를 스스로 끈다. 공인 IP 는 오라클 콘솔에서 확인 (공개 로그라 Actions 에는 안 찍음).
- 마인크래프트 포트 25565 를 보안 목록과 서버 iptables 양쪽에서 열어 둔다.
- 자리 없음·요청 과다(429)·오라클 일시 오류(5xx)·연결 끊김은 계속 재시도, 그 밖의 오류(인증 실패, 한도 초과 등)는 실패로 끝나 GitHub 가 메일로 알린다.
