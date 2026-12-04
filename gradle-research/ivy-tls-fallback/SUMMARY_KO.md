# Gradle — 중첩 Ivy 메타데이터 하위리소스 TLS 실패 시 저장소 fallback (CANDIDATE-04)

**상태:** ⚠️ 미공개. Gradle과 조율 공개(coordinated disclosure) 전까지 비공개 유지. 공개 금지.
**확인 버전:** Gradle 9.9.2 (OpenJDK 25/macOS 및 OpenJDK 21/Linux에서 독립 재현).
**리포터 평가 심각도(잠정):** CVSS v4.0 **8.6 (High)** — 벤더 배정 아님.
**현실적 CVE 개수:** **1개** (원인 하나, 패치 하나), 벤더 수용 여부에 조건부.
**이 요약 작성일:** 2026-12-04.

지금까지 찾은 전부를 한 파일로 정리한 것. 직접 검증 결과와, 이전에 내가 틀렸던 주장 하나의 정정까지 포함.

---

## 1. 한 문단 요약

Gradle은 저장소로의 **직접** TLS/전송 실패는 치명적(저장소 비활성화) 오류로 처리한다(9.8.1에서 수정,
GHSA-j5m7-59rp-24f5). 그러나 도달 가능한 저장소가 제공한 Ivy 디스크립터가 **파싱 중 원격 하위리소스**를
참조할 때 — `<configurations><include url="https://…"/>` 또는 `<info><extends … location="https://…"/>`
— 그 하위리소스를 가져오다 발생한 **TLS/인증서 실패**가 `MetaDataParseException`으로 감싸인다. 그러면
Gradle의 실패 분류기가 이를 전송 실패가 아니라 *잘못된 메타데이터*로 취급해 첫 번째 저장소를 **비활성화하지
않고**, 오류를 버린 뒤 같은 좌표(coordinate)를 **더 뒤에 있는, 덜 신뢰되는 저장소**에서 resolve한다.
플러그인 resolution에서는 그 뒤 저장소의 코드가 빌드 configuration 단계의 `Plugin.apply`에서, 어떤 태스크가
돌기도 전에 **실행**된다.

## 2. 근본 원인 (파서가 아니라 분류기에 있음)

**(a) 분류기는 `HttpErrorStatusCodeException`으로 도착한 전송 실패만 인식한다.**
`org.gradle.internal.resolve.ResolveExceptionAnalyzer#isCriticalFailure` (HEAD `767e7480`):

```java
public static boolean isCriticalFailure(Throwable throwable) {
    HttpErrorStatusCodeException httpError = findCause(HttpErrorStatusCodeException.class, throwable);
    if (httpError != null) return indicatesUnusableRepository(httpError);
    if (isUnusableMetadata(throwable)) return false;   // 체인에 MetaDataParseException 있으면 => 비(非)치명적
    return true;
}
```

`ConnectionFailureRepositoryDisabler#tryDisableRepository`는 `isCriticalFailure(reason)`가 참일 때
(또는 재시도 소진 시)에만 저장소를 비활성화한다. 비치명적이면 저장소가 그대로 살아 있어
`RepositoryChainComponentMetaDataResolver`가 다음 저장소를 시도하고, 매칭되면 첫 실패를 버린다.

**(b) 그 중첩 하위리소스 fetch는 `HttpErrorStatusCodeException`을 절대 만들지 못한다.**
`<include url>` / `<extends location>`은 `org.gradle.internal.resource.transfer.UrlExternalResource#openResource`가
가져오는데, 이건 **생(raw) `java.net.URLConnection`**을 열고 `java.net`/`javax.net` 예외를 그대로 던진다.
`HttpErrorStatusCodeException`은 Gradle의 Apache-HttpClient 전송에서만 생성되며 이 경로는 그걸 안 쓴다.

**(c) 실패가 SAX 파싱 중 `MetaDataParseException`으로 감싸인다.**
두 방아쇠 모두 `IvyXmlModuleDescriptorParser.Parser#parse()` 안에서 실행되고, 그 `withContent` 블록이
`catch (Exception e) { throw new MetaDataParseException("Ivy file", getResource(), e); }` 한다.

결국 중첩 fetch의 TLS 실패는 체인에 `MetaDataParseException`은 있고 `HttpErrorStatusCodeException`은 없는
형태 ⇒ `isCriticalFailure`가 `false` ⇒ fallback.

## 3. 정확한 경계 (검증됨 — 그리고 이전 주장 정정)

직접 재현 결과, fallback은 중첩 fetch 전반이 아니라 **예외 타입에 한정**됨:

- **`javax.net.ssl.SSLHandshakeException` (TLS/인증서) → fallback (취약).** 이건 `SSLException`/`IOException`
  이고 **`SocketException`이 아니다.** 그래서 `NetworkingIssueVerifier.isLikelyTransientNetworkingIssue(...)`가
  false → **재시도 안 함**, **비활성화 안 됨** → `MetaDataParseException` 단락(short-circuit) 도달 → 비치명적
  → 조용히 fallback (exit 0).
- **`java.net.ConnectException` (연결 거부) → 빌드 실패, fallback 없음 (안전).** 이건 `SocketException`이라서
  Gradle이 재시도 후 저장소를 비활성화(`ConnectionFailureRepositoryDisabler … has been disabled … due to
  connectivity issues`)하고 빌드를 **실패(exit 1)**시킨다.

> **정정 (정직성 노트):** 이전 초안에서 "중첩 fetch 실패면 뭐든 fallback 된다"고 했는데 **틀렸다.** 연결 거부는
> 안전하게 처리된다. 직접 테스트로 바로잡았다. 원래의 TLS 한정 프레이밍이 옳았고, 연결-거부 실행은 이제 결함이
> **예외 타입 분류 갭**임을 증명하는 강력한 **대조군**이 됐다. DNS `UnknownHostException`도 비-`SocketException`
> `IOException`이라 같은 논리로 fallback될 **가능성**은 있으나 PoC로 증명되지 않았고 주장하지 않는다.

## 4. 두 개의 방아쇠 (원인 하나, 패치 하나)

1. **`<configurations><include url="https://…"/>`** — `IvyXmlModuleDescriptorParser.Parser#includeConfStarted`
   → `UrlExternalResource.open(url)`.
2. **`<info><extends organisation=… module=… revision=… location="https://…"/>`** — `#extendsStarted`
   → `#parseOtherIvyFileOnFileSystem` → `UrlExternalResource.open(url)` (저장소 기반 부모 resolution보다 먼저 시도).

둘 다 **절대(absolute) URL**을 파싱 중 inline으로 가져와 같은 wrap 지점에 걸린다. (상대 경로 include/extends는
로컬 캐시 디스크립터의 `file:` URL 기준으로 풀려 네트워크에 안 닿는다.)

## 5. 위협 모델 & 영향

전제조건: (1) 빌드가, 첫 번째(신뢰) 저장소에서 **절대-URL `<include url>` 또는 `<extends location>`을 가진
Ivy 디스크립터**를 가진 좌표를 resolve함; (2) 같은 빌드/`pluginManagement`에 선언된 **뒤쪽 저장소**가 **같은
좌표**를 제공 가능; (3) content filtering이나 dependency verification이 아티팩트를 고정하지 않음.

하위리소스 엔드포인트에서 **TLS/인증서류 실패**를 유발할 수 있는 공격자(네트워크 위치에서 미신뢰 인증서 제시,
또는 만료/오설정 악용)는 Gradle이 첫 저장소를 건너뛰고 뒤쪽 저장소에서 resolve하게 만든다. 공격자가 그 뒤쪽
저장소를 제어/퍼블리시할 수 있으면 아티팩트를 바꿔치기한다. **플러그인**이면 바꿔치기된 코드가 configuration
단계 `Plugin.apply`에서 실행된다. 단순 연결 끊기/거부로는 **안 됨**(위의 안전 대조군 참고).

## 6. PoC & 검증

자체완결·로컬 전용: 루프백 HTTPS 서버 3개(첫 Ivy 저장소, 뒤 Maven 저장소, include 엔드포인트), 합성 픽스처,
외부 서비스 접촉 없음. Python 3, OpenSSL, `javac`/`keytool` 있는 JDK, `GRADLE_HOME`에 Gradle 9.9.2 필요.

```sh
export GRADLE_HOME=/absolute/path/to/gradle-9.9.2
python3 poc/prepare_tls.py
INCLUDE_MODE=tls RUN_BOTH=1 SWAP_SERVER_CERT=1 python3 poc/ivy-include-failure-probe.py   # 의존성
python3 poc/plugin-fallback-probe.py                                                      # 플러그인 RCE
INCLUDE_MODE=refused python3 poc/ivy-include-failure-probe.py                             # 안전 대조군
```

직접 실행 결과 (Gradle 9.9.2 / OpenJDK 21 / Linux, 2026-11-28):

| 실행 | Exit | 선택/실행된 것 | fallback? |
| --- | ---: | --- | --- |
| 의존성, include TLS **신뢰** | 0 | `trusted-first-repository`; 뒤 저장소 요청 0건 | 아니오 |
| 의존성, include TLS **미신뢰** (같은 URL, 같은 디스크립터 SHA `c05203e1…`) | 0 | `untrusted-secondary-repository` | **예** |
| 플러그인, include TLS **신뢰** | 0 | `PLUGIN_APPLIED_TRUSTED`; 뒤 저장소 0건 | 아니오 |
| 플러그인, include TLS **미신뢰** | 0 | **`PLUGIN_APPLIED_SECONDARY` 실행됨** | **예 (코드 실행)** |
| 의존성, include **연결 거부** | **1** | 빌드 실패, 뒤 저장소 0건 | **아니오 (안전)** |

로그 시그니처 (미신뢰 TLS): `Using group:thing:1.0 from Maven repository 'maven'` →
`Discarding resolve failure.` → `MetaDataParseException … Caused by: SSLHandshakeException … PKIX path
validation failed`. 증거: `poc/evidence/`(원본) 및 `poc/evidence/verify-2026-11-28-jdk21/`.

**대조군:** 직접 외부 저장소 TLS 실패(`OUTER_BAD_CERT=1`)는 fallback 없이 exit 1(9.8.1 수정이 직접 경로엔
유효 → 이 중첩 경로는 별개임을 확인); dependency verification(`VERIFY_WRONG=1`)은 바꿔치기된 JAR를 막고
`Plugin.apply` 전에 exit 1.

## 7. 제안 수정 (뿌리에서 한 군데)

`ResolveExceptionAnalyzer#isCriticalFailure`에서 `isUnusableMetadata`로 `false`를 반환하기 전에, 체인
어디든 진짜 전송 실패가 있으면 `true`를 반환하라. Gradle은 이미
`NetworkingIssueVerifier#isLikelyTransientNetworkingIssue(Throwable)`(체인 재귀)를 가지고 있는데 이 경로에서
호출하지 않는다. 연결-거부 대조군으로 확인된 정확한 갭: 그 헬퍼는 `SocketException`을 매칭(그래서
`ConnectException`/`SocketTimeoutException`은 이미 처리됨)하지만 **`javax.net.ssl.SSLException`과
`java.net.UnknownHostException`을 빠뜨린다** — 바로 이것들이 `MetaDataParseException` 단락으로 새어나가는
비-`SocketException` 전송 실패다. 이것들을 치명적으로 처리하면 두 방아쇠 모두 뿌리에서 닫힌다. 보조 증상: 로그에
`IllegalStateException: Can't overwrite cause with … SSLHandshakeException`(wrap 중 cause 체인 훼손)이 보임.
제안 회귀 테스트: HTTPS 저장소 2개, 고정 Ivy 디스크립터 + 고정 절대 include URL, include 엔드포인트에서만 실패
유발, 뒤 저장소가 절대 요청되지 않음을 단언.

## 8. 범위 경계 (정직한 한계)

- 취약 표면은 Ivy 파서의 **절대-URL** `<include>`/`<extends>` inline fetch로 한정. **실제 *배포된* Ivy
  메타데이터에 절대-URL config include/extends가 얼마나 흔한지는 불명** — Apache Ivy는 보통 퍼블리시 시 include를
  inline한다. 이게 현실 노출도를 좌우하는 핵심 미해결 질문이며, 흔하다고 주장하지 않는다.
- **영향 없음 (소스 검증):** Maven parent/import-BOM POM(`PomReader`는 이미 받은 바이트를 로컬 파싱; parent/BOM은
  별도 의존성 resolution으로 처리돼 전송 오류가 정상적으로 드러남), Gradle Module Metadata(`.module`, 자체완결).
- 취약으로 주장하는 건 TLS 케이스뿐. DNS는 추론이지 증명 아님. 생-`URLConnection` fetch의 HTTP 상태코드 동작은 미검증.

## 9. 심각도, CWE, CVE

- **CVSS v4.0 (리포터 평가, 잠정):** `CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:H/SA:N` = **8.6 High**. 위 범위 한계에 조건부; 벤더 배정 아님.
- **CWE:** 주 **CWE-755**(예외 조건 부적절 처리); 보조 **CWE-494**(무결성 검사 없는 코드 다운로드); 관련 **CWE-829**.
- **CVE 개수:** 현실적으로 **1개.** `<include>`와 `<extends>` 방아쇠는 원인·패치가 하나라 표준 카운팅상 CVE 하나.
  `IllegalStateException` cause 훼손은 품질 버그지 별도 보안 CVE 아님. 최종 개수·수용은 벤더/CNA 결정.

## 10. 선행 연구 관계

- **GHSA-j5m7-59rp-24f5** (직접 SSL 연결 fallback, 9.8.1 수정): `OUTER_BAD_CERT` 대조군이 직접 경로는 수정됨을
  확인 → 이건 남아 있는 별개의 중첩 하위리소스 경로.
- **이슈 #37163** (HTTP 403 fallback): 다른 오류 경로.
- 공개 검색으로 이 정확한 경로는 안 나옴; 비공개 보고는 안 보여서 독창성 보장은 불가.

## 11. 공개(disclosure) 방법 (그리고 값어치 지키기)

1. `github.com/gradle/gradle` → **Security → "Report a vulnerability"** (비공개 GHSA 초안).
2. `SUBMISSION.md` 붙여넣고 `poc/`(스크립트+증거) 첨부.
3. 벤더가 CNA로서 트리아지 후 CVE 배정; 크레딧은 advisory에 기록됨.
4. **벤더가 수정/공개하기 전까지 비공개 유지.** 선공개는 사용자를 위험에 빠뜨리고 대부분의 크레딧/바운티 자격을
   박탈한다. 크레딧은 유력; 현금 바운티는 Gradle이 유료 프로그램을 운영할 때만(제출 시점 확인).

### 제출 전 체크리스트
- [ ] *배포된* Ivy 메타데이터에서 절대-URL config include/extends 실제 사례 ≥1개 찾기, 못 찾으면 "이론적 도달
      가능성"으로 톤 낮추고 영향 문구 하향. (미해결 항목 #1 — 남은 유일한 숙제.)
- [ ] 제출 시점 최신 Gradle 릴리스에서 재확인.
- [ ] CVSS 최종 확정(High 하단 … Medium 상단 방어 가능), 리포터 평가로 명시.
- [ ] 첨부물 개인 식별자 스크러빙 확인.
