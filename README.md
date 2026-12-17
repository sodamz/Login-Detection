# 로그인 이상 탐지 시스템

> 비밀번호가 맞아도 주인이 아닐 수 있는 로그인을 골라내는 **위험 기반 인증(RBA) 웹 서비스**

로그인할 때마다 실패 이력, 기기, 접속 위치·네트워크, 타이핑 리듬, ML 점수를 보고 위험도를 판정합니다.
평소와 같으면 **바로 허용**, 낯선 점이 있으면 **이메일 추가 인증**, 공격 정황이 뚜렷하면 **차단**합니다.
판정마다 이유를 문장으로 남겨 관리자가 확인할 수 있습니다.

수원대학교 정보보호학과 2026학년도 2학기 캡스톤디자인 · 팀 스텝업

---

## 주요 성과

| 항목 | 결과 |
|---|---|
| 실제 계정 탈취 로그인 추가 인증 | **97.9%** (공개 데이터의 실제 탈취 140건 중 137건) |
| 공격자가 국가·브라우저를 맞춘 최악 조건 | **96.3%** |
| ML 구분 성능 (사용자 단위 5겹 교차 검증) | **AUC 0.92** (이전 모델 0.41) |
| 타이핑 리듬 오류율 (CMU 키스트로크 51명) | **EER 0.099** (기준 논문 0.096) |
| 합성 공격 8,800건 중 놓친 공격 | 2,737건 → **623건** |
| 위험 판정 지연 시간 | p95 **10.5ms** (로그인 전체 p95 84.7ms) |

---

## 파이프라인

![프로젝트 파이프라인](docs/images/pipeline.png)

## 시스템 구성

![시스템 아키텍처](docs/images/architecture.png)

1. 웹 화면이 이메일·비밀번호와 함께 **기기 지문**(화면, 시간대, 언어)과 **타이핑 간격**을 보냅니다.
2. 서버가 비밀번호(BCrypt)를 확인하고 모든 시도를 `login_attempts`에 저장합니다.
3. 규칙 엔진과 ML 모델이 위험도를 판정하고, 결과와 이유를 `detection_results`에 저장합니다.
4. 판정에 따라 바로 허용, 이메일 6자리 인증, 차단 중 하나를 고릅니다.
5. 이메일 인증까지 마친 로그인만 다음 판정의 "평소 모습"이 됩니다. 공격자의 시도가 기준을 오염시키지 못하게 하기 위해서입니다.

---

## 판정 방식

### 1) 위험 점수 (규칙 엔진 `rules-v9`)

| 조건 | 점수 |
|---|---|
| 10분 안에 비밀번호 실패 5회 이상 | +60 |
| 10분 안에 비밀번호 실패 3회 이상 | +30 |
| 처음 보는 IP | +20 |
| 처음 보는 브라우저 | +20 |

**30점 이상이면 추가 인증, 60점 이상이면 차단**합니다.

### 2) 개별 신호 (하나만 걸려도 추가 인증)

비밀번호를 알고 한 번에 들어오는 공격자는 실패 기록이 없어 점수가 0점입니다. 그래서 아래 신호는 점수와 상관없이 하나만 걸려도 이메일 인증을 요구합니다.

| 신호 | 내용 |
|---|---|
| 인증 기록 없음 | 이메일 인증을 마친 로그인이 한 번도 없음 |
| 미등록 기기 | 이메일 인증으로 등록된 신뢰 기기가 아님 |
| 기기 지문 불일치 | 신뢰 기기의 화면·시간대·언어 등이 바뀜 |
| 오타 아닌 실패 | 직전 실패가 한두 글자 오타가 아니라 추측성 입력 |
| ML 점수 초과 | 로지스틱 회귀(`logistic-v10-rba`) 점수가 기준값 0.0031 이상 |
| 위치·네트워크 | 처음 보는 국가, 1,000km 이상 먼 곳, 처음 보는 VPN·클라우드, **불가능한 이동**(500km 이상을 시속 900km보다 빠르게) |
| 타이핑 리듬 | 비밀번호 입력 리듬이 본인 기록과 다름 (척도화 맨해튼 거리) |
| 사용 기록이 적은 계정 + 새 IP | 인증된 로그인이 10회 미만인 계정에 처음 보는 IP로 접속 |

### 3) ML 모델

- 데이터: Wiefling 등이 공개한 실제 로그인 **31,269,264건** (RBA Dataset, CC BY 4.0)
- 특징: 국가, ASN, 브라우저, OS 등이 계정의 이전 로그인과 얼마나 다른지 나타내는 11개 특징
- 모델: 로지스틱 회귀. 라벨된 탈취가 140건뿐이라 단순한 모델로 과적합을 피했고, 계수로 판정 이유를 설명할 수 있습니다.
- 평가: 같은 사용자가 학습과 평가에 섞이지 않도록 **사용자 단위 5겹 교차 검증**

---

## 주요 기능

| 기능 | 설명 |
|---|---|
| 회원가입 · 로그인 | 세션 기반 로그인, CSRF 보호, BCrypt 비밀번호 해시 |
| 이메일 추가 인증 | 6자리 인증번호, 5분 유효, 재발송 60초 제한 |
| 신뢰 기기 | 인증을 마친 브라우저를 토큰 해시(SHA-256)와 기기 지문으로 등록 |
| 로그인 기록 · 신고 | 최근 로그인 기록 확인, 본인이 아니면 신고해 모든 세션 종료 |
| 관리자 대시보드 | 판정 비율, 많이 잡힌 신호, 시도별 판정 이유. 이메일·IP 일부 마스킹 |
| 시연용 접속 위치 | 서울, 도쿄, 미국 버지니아 클라우드 등 위치를 골라 위치 신호를 시연 |

---

## 기술 스택

| 영역 | 기술 |
|---|---|
| Backend | Java 21, Spring Boot 4.0.8, Spring Security, Spring Data JPA, Spring Mail |
| Database | MySQL (실행), H2 (자동 테스트) |
| Frontend | HTML, CSS, JavaScript |
| ML | 로지스틱 회귀 직접 구현 (Java) |

## 데이터베이스

![ERD](docs/images/erd.png)

| 테이블 | 내용 |
|---|---|
| `users` | 계정, BCrypt 비밀번호 해시 |
| `login_attempts` | 모든 로그인 시도 (IP, 브라우저, 성공 여부, 위치, 네트워크 종류, 본인 확인 시각) |
| `detection_results` | 판정 결과 (규칙 버전, 위험 점수, 조치, 이유, ML 모델과 점수) |
| `trusted_devices` | 신뢰 기기 토큰 해시와 기기 지문 |

---

## 실행 방법

### 준비물

- Java 21
- MySQL 8
- 인증번호를 보낼 Gmail 계정과 [앱 비밀번호](https://support.google.com/accounts/answer/185833)

### 1. 데이터베이스 만들기

```sql
CREATE DATABASE login_detection DEFAULT CHARACTER SET utf8mb4;
```

### 2. 설정 파일 만들기

`src/main/resources/application.properties` 파일을 만들고 아래 값을 채웁니다. 비밀번호가 들어가므로 저장소에 올리지 마세요.

```properties
spring.datasource.url=jdbc:mysql://localhost:3306/login_detection?serverTimezone=Asia/Seoul
spring.datasource.username=root
spring.datasource.password=MySQL_비밀번호
spring.jpa.hibernate.ddl-auto=update

spring.mail.host=smtp.gmail.com
spring.mail.port=587
spring.mail.username=보내는_Gmail_주소
spring.mail.password=Gmail_앱_비밀번호
spring.mail.properties.mail.smtp.auth=true
spring.mail.properties.mail.smtp.starttls.enable=true

# 관리자 대시보드를 볼 계정 (쉼표로 여러 개)
login.admin.emails=admin@example.com
# 시연용 접속 위치 선택 (시연할 때만 true)
login.network.simulation=true
```

### 3. 실행

```bash
mvnw.cmd spring-boot:run
```

Windows 기준입니다. macOS·Linux에서는 `sh mvnw spring-boot:run` 을 씁니다. 실행 후 브라우저에서 http://localhost:8080 에 접속합니다.

### 4. 테스트

```bash
mvnw.cmd test
```

메모리 DB(H2)와 가짜 메일 발송기를 쓰므로 MySQL이나 메일 설정 없이 돌아갑니다. 공개 데이터셋이 필요한 평가 테스트 2개는 데이터 경로를 지정하지 않으면 건너뜁니다.

---

## 시연 순서

1. 서울을 골라 로그인 → 처음 기기라서 이메일 인증 → 로그인 완료 (신뢰 기기 등록)
2. 같은 브라우저로 서울에서 다시 로그인 → **바로 허용**
3. 1분 안에 도쿄를 골라 로그인 → **불가능한 이동**으로 이메일 인증 요구
4. 미국 버지니아 클라우드를 골라 로그인 → 위험 점수 0점이지만 개별 신호로 인증 요구
5. 다른 계정으로 비밀번호를 3번 틀린 뒤 맞게 입력 → 30점, 인증 요구. 2번 더 틀리면 → 60점, **차단**
6. 관리자 계정으로 대시보드에서 판정 이유 확인

---

## 한계와 향후 계획

| 한계 | 향후 계획 |
|---|---|
| 실제 탈취 표본이 140건으로 작고, 피해자가 알아챈 탈취만 라벨됨 | 실제 운영 로그를 모아 학습과 분리된 데이터로 재평가 |
| ML 기준값을 평가와 같은 140건으로 정해 결과가 낙관적일 수 있음 | 별도 검증 데이터로 기준값 재설정 |
| 공개 데이터의 위치 값은 가공된 값이고, 시연은 위치 선택으로 진행 | 실제 IP 위치·ASN 데이터베이스 연결 |
| 메일함까지 탈취되면 이메일 인증도 통과될 수 있음 | 인증 앱(TOTP)·패스키 권장, 위험도가 높을수록 강한 인증 |

---

## 참고 자료

- S. Wiefling, P. R. Jørgensen, S. Thunem, L. Lo Iacono, "Pump Up Password Security! Evaluating and Enhancing Risk-Based Authentication on a Real-World Large-Scale Online Service," *ACM TOPS*, 2022. (RBA Dataset, CC BY 4.0)
- K. S. Killourhy, R. A. Maxion, "Comparing Anomaly-Detection Algorithms for Keystroke Dynamics," *IEEE/IFIP DSN*, 2009. https://www.cs.cmu.edu/~keystroke/
- OWASP, Credential Stuffing Prevention Cheat Sheet
- NIST SP 800-63B, Digital Identity Guidelines: Authentication and Lifecycle Management

## 라이선스

| 구성 요소 | 라이선스 |
|---|---|
| Spring Boot, Spring Security, Spring Data JPA, Spring Mail | Apache License 2.0 |
| MySQL Connector/J | GPLv2 with Universal FOSS Exception |
| H2 Database | MPL 2.0 / EPL 1.0 |
| RBA Dataset | CC BY 4.0 |
