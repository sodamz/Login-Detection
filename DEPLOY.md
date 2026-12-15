# Render 무료 배포 가이드

웹 서버는 **Render**(무료), DB는 **TiDB Cloud Starter**(무료, MySQL 호환), 인증 메일은 **Brevo**(무료, 하루 300통)로 올립니다.
Render 무료 서버는 메일 포트(SMTP)를 막아서 Gmail SMTP로는 인증번호를 보낼 수 없습니다. 그래서 메일만 Brevo의 HTTPS API로 보냅니다.

비밀번호와 API 키는 **각 사이트의 설정 화면에만** 넣고, 코드나 채팅에는 넣지 마세요.

---

## 1. TiDB Cloud — 데이터베이스 만들기 (약 5분)

1. https://tidbcloud.com 가입 (GitHub 또는 Google 계정)
2. **Create Cluster → Starter** 선택, 지역은 **AWS Singapore (ap-southeast-1)**
3. 클러스터가 만들어지면 **Connect** 버튼 → 연결 방식 **Java** 선택 → **Generate Password**
4. 화면에 나오는 값을 메모합니다.

| 화면 값 | 예시 | Render에 넣을 이름 |
|---|---|---|
| HOST | `gateway01.ap-southeast-1.prod.aws.tidbcloud.com` | DB_URL 안에 들어감 |
| USERNAME | `2abc123xyz.root` | `DB_USERNAME` |
| PASSWORD | (생성된 비밀번호) | `DB_PASSWORD` |

`DB_URL`은 HOST만 바꿔서 아래처럼 만듭니다. 데이터베이스 `login_detection`은 처음 접속할 때 자동으로 생깁니다.

```
jdbc:mysql://HOST:4000/login_detection?sslMode=VERIFY_IDENTITY&enabledTLSProtocols=TLSv1.2,TLSv1.3&createDatabaseIfNotExist=true&serverTimezone=Asia/Seoul
```

## 2. Brevo — 메일 발송 준비 (약 5분)

1. https://www.brevo.com 가입 (무료 플랜)
2. **Senders, Domains & Dedicated IPs → Senders → Add a sender** 에서 보내는 사람 주소로 본인 Gmail을 등록하고, Gmail로 온 확인 메일의 링크를 누릅니다.
3. **SMTP & API → API Keys → Generate a new API key** 로 키를 만들어 복사합니다. (키는 한 번만 보입니다)

| 값 | Render에 넣을 이름 |
|---|---|
| 등록한 보내는 사람 Gmail 주소 | `MAIL_USERNAME` |
| API 키 | `BREVO_API_KEY` |

> Gmail 주소로 보내면 받는 쪽에서 스팸함으로 갈 수 있습니다. 시연 전에 스팸함도 확인하세요.

## 3. Render — 웹 서버 배포 (약 10분)

1. https://render.com 가입 → GitHub 계정 연결, 이 저장소 접근 허용
2. **New → Blueprint** → 이 저장소 선택 → `render.yaml`을 읽어 `login-detection` 서비스가 나타납니다.
3. 환경변수 값을 입력합니다.

| 이름 | 값 |
|---|---|
| `DB_URL` | 1단계에서 만든 주소 |
| `DB_USERNAME` | TiDB USERNAME |
| `DB_PASSWORD` | TiDB PASSWORD |
| `MAIL_USERNAME` | Brevo에 등록한 보내는 사람 Gmail |
| `BREVO_API_KEY` | Brevo API 키 |
| `PUBLIC_BASE_URL` | 일단 `https://login-detection.onrender.com` (배포 후 실제 주소로 수정) |
| `ADMIN_EMAILS` | 관리자 대시보드를 볼 계정 이메일 (여러 개면 쉼표로 구분) |

4. **Apply** → 첫 빌드는 5~10분 걸립니다. 로그에 `Started LoginDetectionApplication` 이 보이면 성공입니다.
5. 서비스 화면 위쪽의 실제 주소(`https://….onrender.com`)를 확인하고, 다르면 `PUBLIC_BASE_URL`을 그 주소로 고칩니다.

## 4. 잠들지 않게 하기 (선택, 무료)

Render 무료 서버는 15분 동안 접속이 없으면 잠들고, 다시 깨어나는 데 약 1분 걸립니다.
채점 기간 동안은 https://cron-job.org 같은 무료 서비스에서 `https://주소/api/auth/csrf` 를 **10분마다** 호출하게 해 두세요.

## 5. 확인할 것

| 확인 | 기대 결과 |
|---|---|
| 주소 접속 | 로그인 화면이 뜸 |
| 회원가입 → 로그인 | 처음 기기라서 이메일 인증 요구 → 메일 도착 |
| 시연용 위치 선택 | 서울 · 도쿄 · 버지니아 등이 보임 (`LOGIN_NETWORK_SIMULATION=false` 로 끌 수 있음) |
| 관리자 계정 | 대시보드 접근 가능 |

## 문제가 생기면

| 증상 | 원인과 해결 |
|---|---|
| 로그에 `Communications link failure` | `DB_URL`의 HOST, 포트 `4000`, `sslMode` 값을 확인 |
| 로그에 `Access denied` | `DB_USERNAME`(앞에 붙은 접두어 포함), `DB_PASSWORD` 확인 |
| 인증 메일이 안 옴 | Brevo 보내는 사람 인증 여부, `BREVO_API_KEY`, 스팸함 확인. 로그에 `Brevo refused the mail: HTTP 401` 이면 키가 틀림 |
| 메모리 부족으로 재시작 | Render 로그에 `Out of memory` 가 보이면 알려 주세요. Dockerfile의 메모리 설정을 줄입니다 |
