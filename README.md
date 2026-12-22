# oci-hunt

Oracle Cloud Always Free ARM 인스턴스(VM.Standard.A1.Flex, 2 OCPU / 12 GB)를 자리가 날 때까지 5분마다 만들어 보는 GitHub Actions 워크플로.

- 실행: `.github/workflows/hunt.yml` (5분마다, 한 번에 2회 시도)
- 코드: `hunter_ci.py`
- 비밀값은 저장소에 없고 모두 **Settings → Secrets and variables → Actions** 에 둔다:
  `OCI_USER`, `OCI_TENANCY`, `OCI_FINGERPRINT`, `OCI_REGION`, `OCI_KEY`, `SSH_PUBLIC_KEY`, `DISCORD_WEBHOOK`(선택)
- 서버를 잡으면 디스코드로 공인 IP 를 알리고 워크플로를 스스로 끈다.
