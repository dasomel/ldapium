# ldapium HTTP API

ldapium 웹 콘솔이 사용하는 `/api` JSON API를 스크립트와 AI 에이전트가 쓸 수 있도록 정리한 문서입니다.
기본 인증은 **세션 쿠키**입니다. 선택(기본 꺼짐)으로 Keycloak 서비스 계정의 bearer 토큰을 읽기 전용 GET 8개와, 별도 스위치(`MACHINE_WRITE_ENABLED`, 기본 꺼짐)가 켜진 경우 단건 쓰기 10개에 한해 받을 수 있습니다([머신 bearer 인증](#머신-bearer-인증-기본-꺼짐)). 그 기능을 켜지 않은 서버의 동작은 달라지지 않습니다.

- 기계 판독용 명세 (OpenAPI 3.1, 실행 중인 빌드와 항상 일치): `GET /api/v1/openapi.json`
- AI용 요약 인덱스: `GET /llms.txt`
- 서버/버전 탐색 (공개): `GET /api/v1/meta`
- 명세는 `ui/backend/internal/httpapi/openapi/openapi.json`에 있으며, 라우트와 어긋나면 `api_contract_test.go`가 실패합니다.

## 개요

| 항목 | 내용 |
|---|---|
| Base | 콘솔과 같은 origin, 경로 `/api` |
| 형식 | 요청/응답 모두 JSON (`Content-Type: application/json`) |
| 인증 | 쿠키 `ldapium_session` (HttpOnly, SameSite=Lax). 선택(기본 꺼짐): 읽기 전용 GET 8개(+ 별도 스위치로 쓰기 10개)에 한한 머신 bearer — [머신 bearer 인증](#머신-bearer-인증-기본-꺼짐) |
| 권한 | LDAP 모드: 로그인한 DN의 ACL. SSO 모드: 서비스 계정의 ACL |

OpenAPI 문서의 표식: `security: []` = 공개, `x-admin: true` (+ `x-required-role`) = 관리자 DN 필요, 그 외 = 세션 필요.

## 인증 흐름

`GET /api/v1/meta`의 `authMode`를 먼저 확인합니다. `ldap`이면 스크립트 로그인이 가능하고, `sso`이면 브라우저 OIDC 로그인만 가능합니다.

```bash
BASE=http://localhost:8080

# 1. 로그인 (쿠키 저장). 실패가 반복되면 429 + Retry-After
# 비밀번호를 명령줄 인자(-d '{"password":…}')에 쓰지 않습니다: 인자는 ps로 보입니다. 0600 파일에서 읽습니다.
LOGIN=$(umask 077; mktemp)
printf '{"identity":"cn=admin,dc=example,dc=org","password":%s}' "$(printf %s "$LDAP_ADMIN_PASSWORD" | jq -Rs .)" > "$LOGIN"
curl -sS -c jar.txt -H 'Content-Type: application/json' -d @"$LOGIN" "$BASE/api/login"
rm -f "$LOGIN"

# 2. 쿠키로 호출
curl -sS -b jar.txt "$BASE/api/me"
curl -sS -b jar.txt "$BASE/api/users"

# 3. 로그아웃 (204)
curl -sS -b jar.txt -c jar.txt -X POST "$BASE/api/logout"
```

## 엔드포인트

공개: `GET /api/v1/meta`, `/api/v1/openapi.json`, `/api/auth/config`, `/api/health/ldap`, `POST /api/login`, `POST /api/logout`, `GET /api/sso/start`, `/api/sso/callback`. 나머지는 세션 필요.

| 그룹 | 엔드포인트 |
|---|---|
| Discovery | `GET /api/v1/meta`, `GET /api/v1/openapi.json`, `GET /api/auth/config`, `GET /api/health/ldap` |
| Auth | `POST /api/login`, `POST /api/logout`, `GET /api/me`, `GET /api/sso/start`, `GET /api/sso/callback` |
| Server | `GET /api/server-settings`, `GET /api/monitor`, `GET /api/audit/actions` |
| Directory | `GET /api/tree`, `GET /api/entry`, `POST /api/entry/move`, `GET /api/password-policies` |
| Users | `GET/POST/PUT/PATCH/DELETE /api/users`, `POST /api/users/password`, `/lock`, `/unlock` |
| Groups | `GET/POST/PUT/PATCH/DELETE /api/groups`, `POST/DELETE /api/groups/members` |
| Application profiles (`x-admin`) | `GET /api/v1/application-profile-types`, `GET /api/v1/applications`, `GET/PUT /api/v1/applications/integration-methods[/{method}]`, `GET/PUT/DELETE /api/v1/applications/{id}/integration-profile`, `GET .../keycloak-roles`, `GET .../roles`, `GET .../integration-status`, `POST .../integration-verify`, `POST .../keycloak-role-operations`, `GET .../configuration-export`, `POST .../mapping-preview` |
| Backups (`x-admin`) | `GET /api/v1/backups`, `PUT /api/v1/backups/policies`, `PUT /api/v1/backups/connections`, `DELETE /api/v1/backups/connections/{id}`, `POST /api/v1/backups/jobs/{kind}`, `GET /api/v1/backups/jobs`, `GET /api/v1/backups/jobs/{id}`, `POST /api/v1/backups/jobs/{id}/cancel` |

프로필/백업 그룹은 설정된 관리자 DN만 호출할 수 있으며(403), 기능이 꺼져 있으면 404입니다.

## 목록 페이지네이션 (users, groups)

`GET /api/users`, `GET /api/groups`는 파라미터 없이 부르면 예전과 **바이트 단위로 같은** 응답(`{users|groups, truncated}`, 최대 5000건)을 돌려줍니다. `limit`, `cursor`, `q`, `sort` 중 **하나라도** 보내면(값이 비어 있어도) 커서 모드이며, 5000건 상한 없이 처음부터 끝까지 순회할 수 있습니다.

| 파라미터 | 의미 |
|---|---|
| `limit` | 페이지 크기 1-200 (기본 50) |
| `cursor` | 직전 응답의 `nextCursor` (불투명 토큰) |
| `q` | 부분 문자열 필터, 64자 이하·유효한 UTF-8·제어 문자 불가, 앞뒤 공백 제거. users는 `uid`·`cn`·`mail`·`displayName`, groups는 `cn`·`description`에 대소문자 무시로 매칭. `*()\` 등은 문자 그대로 매칭 |
| `sort` | 기본 키만 허용(users `uid`, groups `cn`, 오름차순). 다른 값은 422 |

응답: `{"users":[...], "truncated":false, "hasMore":true, "nextCursor":"v2...."}`. `truncated`는 커서 모드에서 항상 `false`, 이어짐은 `hasMore`입니다. `nextCursor`는 `hasMore`가 `true`일 때만 있습니다.

```bash
cursor=""
while :; do
  page=$(curl -sS -b jar.txt --get "$BASE/api/users" \
    --data-urlencode "limit=200" --data-urlencode "q=" --data-urlencode "cursor=$cursor")
  echo "$page" | jq -r '.users[].dn'
  [ "$(echo "$page" | jq -r .hasMore)" = true ] || break
  cursor=$(echo "$page" | jq -r .nextCursor)
done
```

- **계속 여부는 `hasMore`로만 판단**하세요. 페이지가 `limit`보다 짧거나 비어 있어도 `hasMore`가 `true`일 수 있습니다(페이지를 조립하는 사이 엔트리가 바뀐 경우). `nextCursor`는 항상 전진합니다.
- **순서**: (소문자로 바꾼 가장 작은 `uid`(groups는 `cn`), 소문자 DN)의 바이트 사전식 오름차순. `uid`가 없는 사용자는 맨 앞(키 `""`)에 DN 순으로 옵니다.
- **커서**는 로그인 세션, 리소스(users/groups), `q`에 묶입니다. 재로그인하면(같은 DN이라도 새 세션) 이전 커서는 무효이며 순회를 처음부터 다시 시작해야 합니다. 같은 `q`를 모든 페이지에 다시 보내세요. 변조·잘림·다른 세션/리소스/`q`의 커서는 원인 구분 없이 400 `cursor_invalid`입니다. 커서에는 비밀이 없고(위치만 담음), HMAC은 무결성과 결속을 위한 것입니다.
- **동시 변경 보장**(스냅샷이 아님): 순회 내내 존재하고 정렬 키·DN이 바뀌지 않은 엔트리는 **정확히 1회** 반환됩니다. 현재 커서 위치 뒤에 추가된 엔트리는 나올 수 있고, 위치 이하에 추가된 엔트리는 이번 순회에 나오지 않습니다. 자기 페이지를 읽기 전에 삭제된 엔트리는 나오지 않고, 이미 반환된 엔트리는 반환된 채로 남습니다. 이름이 바뀌거나 정렬 키가 바뀐 엔트리는 두 번(앞 위치 → 뒤 위치) 또는 한 번도 안(뒤 → 앞) 나올 수 있습니다.
- **비용**: 페이지마다 후보 전체를 한 번 훑습니다(페이지당 O(N), 전체 순회 O(N²/limit)). 요청당 후보 100000건, 요청 deadline 30초로 제한됩니다. 같은 로그인 세션의 다른 요청은 디렉터리 연결을 청크(RFC 2696 한 페이지, 최대 5초) 단위로만 기다립니다. 같은 세션에서 동시에 두 커서 요청을 보내면 두 번째는 첫 번째가 끝나기를 기다립니다. `q`로 후보를 좁히면 비용이 줄어듭니다.
- **서버 크기 제한**: OpenLDAP의 `olcSizeLimit`(기본 10000)은 페이지 크기가 아니라 paged search **전체**에 적용됩니다. 관리자 DN(rootDN)은 면제이지만 일반 사용자·SSO 서비스 계정은 후보가 10000건을 넘으면 첫 페이지부터 **422 `size_limit_exceeded`**를 받습니다(부분 결과 없음). 해결: `q`로 후보를 10000건 이하로 좁히거나, 제한이 없는 신원(관리자 DN)으로 호출하거나, 운영자가 `LDAP_PAGED_TOTAL_LIMIT`(차트 `ldap.limits.pagedTotal`)을 켜는 것입니다. 이 값을 켜면 인증된 모든 사용자가 ACL이 허용하는 범위를 끝까지 페이징할 수 있으므로 기본은 꺼져 있습니다([`image/README.md`](../image/README.md)).
- 커서 모드의 항목에도 레거시 목록과 같은 `etag`(읽을 수 있을 때)가 있고, 같은 항목의 `GET /api/entry` `ETag` 헤더와 같은 값입니다. 그대로 `If-Match`에 보내 조건부 쓰기를 할 수 있습니다.
- `userPassword`는 커서 모드에서도 요청·반환되지 않습니다.

커서 모드의 오류는 모든 `/api` 오류와 같은 [오류 봉투](#오류-형식)입니다. 아래 코드는 코드 표에 등록되어 있습니다.

| 상태 | `code` | `retryable` | 원인 |
|---|---|---|---|
| 400 | `cursor_invalid` | false | 변조·잘림·알 수 없는 버전·다른 세션/리소스/`q`·재로그인·`SESSION_SECRET` 교체·2048바이트 초과 |
| 422 | `validation_failed` | false | `limit` 범위·형식, `q` 길이·인코딩·제어 문자, 기본 키가 아닌 `sort` (메시지에는 필드명만) |
| 422 | `size_limit_exceeded` | false | 디렉터리 크기 제한(위 설명) |
| 422 | `scan_limit_exceeded` | false | 후보가 요청당 100000건 초과 — `q`로 좁히기 |
| 503 | `scan_timeout` | true | 요청 deadline 30초 초과 — `q`로 좁히거나 나중에 재시도 (`Retry-After: 30`) |
| 503 | `unavailable` | true | 같은 세션의 다른 커서 요청이 끝나지 않음 (`Retry-After`) |
| 503 | `directory_busy` | true | 디렉터리 서버가 busy(LDAP 51)로 응답해 요청을 수행하지 않음 (`Retry-After`, 아래 표) |

커서 목록은 두 단계(키 스캔, `entryUUID` 조회)로 읽으므로 **비-root 신원은 목록에 나올 모든 엔트리의 `entryUUID` 읽기 권한이 필요합니다**(항목 ETag에는 `entryCSN`도 필요). `entryUUID`를 읽을 수 없는 엔트리가 하나라도 있으면 그 엔트리를 조용히 빼지 않고(누락 금지) 목록 전체가 500 `internal`로 끝나며, 서버 로그에 `entryUUID of "<dn>" is not readable by this identity`가 남습니다. ACL을 직접 좁힌 배포는 목록을 읽는 신원에 두 속성의 `read`를 허용해야 합니다.

커서 한 개는 2048바이트가 상한입니다. 상한은 인코딩 **후** 바이트 기준입니다. 정렬 키(`uid`/`cn`)·소문자 DN·`q`의 합이 일반 ASCII(`& < >` 포함)이면 약 1430바이트, `"`·`\`가 많으면 약 710바이트(2배), 제어 문자가 많으면 약 240바이트(6배), UTF-8이 아닌 값이 있으면 약 1060바이트까지입니다. 이를 넘는 위치에서는 다음 커서를 만들 수 없어 그 목록 요청이 500 `internal`로 끝납니다(상세는 서버 로그). 정상적인 디렉터리에서는 일어나지 않는 크기입니다. 이전 형식(`v1.`) 커서는 `cursor_invalid`입니다.

## 오류 형식

모든 `/api` 오류(4xx/5xx, 알 수 없는 경로, 허용되지 않는 메서드, 패닉 포함)는 하나의 JSON 본문입니다.

```json
{
  "error": "profile changed; reload before saving",
  "message": "profile changed; reload before saving",
  "code": "revision_conflict",
  "requestId": "5nQe3kXyZpLwTqA0vB9cJmRdUsHf2GoE",
  "retryable": false
}
```

| 필드 | 의미 |
|---|---|
| `error` | 사람이 읽는 문구(주 필드). 4xx는 핸들러의 문구, 5xx는 `code`별 고정 문구이며 내부 오류 내용은 담지 않습니다 |
| `message` | `error`와 동일한 값의 사본. **deprecated alias**이며 `/api/v1`에서는 유지하되 새 클라이언트는 `error`를 읽으세요 |
| `code` | 안정적인 snake_case 코드. 아래 표의 닫힌 집합이며 이름은 바뀌지 않고 새 코드는 추가만 됩니다. 모르는 코드는 상태 코드로 처리하세요 |
| `requestId` | `X-Request-Id` 응답 헤더와 같은 값. 서버 로그에서 원인을 찾을 때 사용합니다 |
| `retryable` | 같은 요청을 그대로 다시 보내면 성공할 수 있는지 |

예외(봉투가 아닌 것): 성공·리다이렉트(`/api/sso/*`), `GET /api/health/ldap`의 프로브 본문 `{"reachable": bool}`(200/503), 본문이 없는 응답(OPTIONS 204, HEAD). 이들도 `X-Request-Id` 헤더는 가집니다.

`retryable`이 `true`인 429와 일시적 503에는 `Retry-After`(정수 초)가 항상 있고, 그 외 응답에는 없습니다. `412`/`428`은 다시 읽은 뒤 새 요청이 필요하므로 `false`, `500`은 일부만 적용됐을 수 있으므로 `false`입니다. `502 upstream_failed`는 GET/HEAD에서만 `true`입니다.

| `code` | 상태 | 발생 |
|---|---|---|
| `invalid_request` | 400 | 본문 파싱 실패, 필수 값 누락, 입력 검증, 표에 없는 4xx |
| `invalid_credentials` | 401 | 로그인/비밀번호 확인 실패 |
| `current_password_rejected` | 400 | 본인 비밀번호 변경에서 현재 비밀번호를 디렉터리가 받아들이지 않음(`oldPassword`가 있는 Password Modify의 LDAP 결과 53). 원인이 모호합니다: 현재 비밀번호가 틀렸을 때와 서버에서 현재 비밀번호 검증이 켜져 있지 않을 때 slapd가 같은 결과를 냅니다. 현재 비밀번호가 맞아도 호출자가 대상의 `userPassword`를 읽을 수 없거나 대상에 `userPassword`가 없을 때도 같은 결과가 납니다. 그래서 문구는 고정이고 "틀렸다"고 단정하지 않습니다(`retryable: false`). 400인 이유는 다른 입력·정책 거절과의 일관성입니다. `oldPassword`가 있고 slapd 진단이 `unwilling to verify old password`일 때만 이 코드가 되며, 다른 이유의 결과 53(예: 읽기 전용 DB의 `operation restricted`), `oldPassword` 없는 요청의 결과 53, 그 밖의 분류되지 않은 오류는 계속 500 `internal`입니다(slapd가 문구를 바꾸면 500으로 퇴행하며 잘못된 400은 되지 않음) |
| `token_invalid` | 401 | 머신 bearer 토큰 검증 실패(서명·`alg`·`typ`·`iss`·`aud`·`azp`/`client_id`·서비스 계정 규칙·`scope`·시간 규칙 중 하나라도), 또는 형식이 틀리거나 중복된 `Authorization`. 본문은 사유를 말하지 않는 고정 문구이고 쿠키로 폴백하지 않습니다(머신 인증을 켠 서버에서만, [머신 bearer 인증](#머신-bearer-인증-기본-꺼짐)) |
| `token_expired` | 401 | 다른 모든 검증을 통과했지만 `exp`(+skew)가 지난 토큰. 새 토큰을 받으세요 |
| `scope_denied` | 403 | 토큰은 유효하지만 허용 목록에 없는 오퍼레이션(쓰기·비밀번호·백업·프로파일·`entry/move`·`getMe` 포함 모든 비-GET과 허용되지 않은 GET)이거나, 토큰 scope와 서버의 client 상한의 교집합에 필요한 scope가 없음. bind·핸들러 실행 전에 거부됩니다 |
| `unauthenticated` | 401 | 세션 쿠키 없음 또는 서명 불일치 |
| `session_expired` | 401 | 세션 만료 |
| `forbidden` | 403 | 디렉터리 ACL 거부, Keycloak 경계 |
| `admin_required` | 403 | 프로필/백업 관리자 DN이 아님 |
| `origin_mismatch` | 403 | 쓰기 요청의 `Origin`이 서버 origin과 다름(프로필·백업·Keycloak 쓰기는 항상, 그 외 쓰기는 `Origin` 헤더가 있을 때) |
| `not_found` | 404 | 대상 없음, 알 수 없는 경로 |
| `feature_disabled` | 404 | 기능이 꺼져 있음(프로필, 백업, SSO, 비밀번호 로그인) |
| `method_not_allowed` | 405 | 허용되지 않는 메서드(`Allow` 헤더) |
| `conflict` | 409 | 디렉터리 상태와 충돌 |
| `already_exists` | 409 | 이미 있음 |
| `backup_busy` | 409 | 백업이 실행 중(`retryable: true`). `active_job_id`·`active_kind`가 실행 중인 job을 가리킨다(조회용이며 내 요청의 job이라는 증명은 아니다) |
| `job_not_found` | 404 | 형식이 맞지 않거나 보관에 없는 백업 job ID |
| `job_not_cancellable` | 409 | 실행 중이 아닌 job(이미 `cancelled`는 200 멱등) 또는 재기동 뒤 인수한 고아 워커 job |
| `persistence_unavailable` | 503 | 시작·취소 요청 기록을 쓸 수 없음: 워커를 시작하지 않았고 신호도 보내지 않았다(`retryable: true`, `Retry-After: 30`) |
| `revision_conflict` | 412 | `If-Match` 불일치 |
| `partial_failure` | 500 | 사용자 생성 후 비밀번호 단계가 끝나지 않음(`retryable: false`). 오류 본문의 유일한 예외로 `state`와 `dn` 키가 더 있음(아래 "사용자 생성 실패 처리") |
| `unsupported_media_type` | 415 | `Content-Type`이 `application/json`이 아님 |
| `validation_failed` | 422 | 형식은 맞지만 검증 실패 |
| `idempotency_key_conflict` | 409 | 같은 `Idempotency-Key`의 같은 요청이 아직 처리 중(`retryable: true`) |
| `idempotency_key_reused` | 422 | 같은 키가 다른 요청(method·경로·쿼리·본문)에 쓰임 |
| `idempotency_outcome_unknown` | 409 | 쓰기 결과를 알 수 없음(연결 유실·패닉) 또는 기록의 지문 키가 더 이상 없음. 리소스를 읽어 확인(`retryable: false`) |
| `idempotency_capacity` | 503 | 멱등 기록 저장소가 가득 참: 새 키만 거부(`retryable: true`, `Retry-After`) |
| `idempotency_unsupported` | 422 | 이 서버에서 멱등 기능이 꺼져 있는데 키가 붙음 |
| `idempotency_key_required` | 428 | 머신 쓰기의 `Idempotency-Key` 누락 |
| `if_match_required` | 428 | `If-Match` 필요 |
| `login_rate_limited` | 429 | 로그인 실패 제한(`retryable: true`, `Retry-After`) |
| `password_change_rate_limited` | 429 | 비밀번호 변경 실패 제한(세션+DN 단위, `retryable: true`, `Retry-After`) |
| `machine_rate_limited` | 429 | 머신 bearer 요청이 IP 실패 throttle(서명·JWKS 이전) 또는 검증된 client의 rate/동시 실행 한도에 걸림(`retryable: true`, 정확한 `Retry-After`) |
| `internal` | 500 | 예상 못 한 실패(문구 고정, `requestId`로 로그 조회) |
| `upstream_failed` | 502 | Keycloak 작업 실패 |
| `keycloak_disabled` | 503 | Keycloak 관리자 연결 비활성(`retryable: false`) |
| `unavailable` | 503 | 일시적 의존성 장애(`retryable: true`, `Retry-After`) |
| `directory_busy` | 503 | 디렉터리 서버가 busy(LDAP 51)로 응답했고 아무것도 수행하지 않음(`retryable: true`, `Retry-After`). 복제 노드의 시계가 자기 최신 변경이나 대상 항목의 마지막 변경보다 뒤처지면 이 응답으로 쓰기를 거부합니다(#541). 시계가 앞섰던 시간만큼 계속될 수 있으므로 `Retry-After`는 그때 성공한다는 뜻이 아닙니다([`troubleshooting.md`](troubleshooting.md#a-clock-was-set-back)). 멱등 키는 소모되지 않습니다 |
| `cursor_invalid` | 400 | 목록 커서 변조·잘림·다른 세션/리소스/`q` (원인 구분 없음) |
| `size_limit_exceeded` | 422 | 디렉터리 크기 제한이 커서 스캔을 막음(부분 결과 없음) |
| `scan_limit_exceeded` | 422 | 커서 스캔 후보가 요청당 100000건 초과 |
| `scan_timeout` | 503 | 커서 목록이 요청 deadline(30초)을 넘김(`retryable: true`, `Retry-After`) |

후속 변경(#214–#217)이 쓸 이름(`token_invalid`, `token_expired`, `scope_denied`, `cursor_invalid`, `size_limit_exceeded`, `idempotency_*` 외의 이름)은 예약되어 있으며, 처음 방출하는 변경이 이 표·OpenAPI `Error.code` enum·코드 골든 목록을 함께 갱신합니다. 새 오류 조건은 코드 한 줄을 추가하고, 5xx 문구는 고정 표에 추가합니다.

4xx 문구에는 DN·비밀이 없습니다. LDAP 서버가 돌려준 진단 문구는 해당 코드의 고정 문구(예: `invalid input`)로 대체되고 원문은 `requestId`와 함께 서버 로그에만 남습니다. 단 비밀번호 변경 화면이 사용자에게 보여 주는 알려진 비밀번호 정책 문구(ppolicy·ppm의 고정 문구, 예: `Password fails quality checking policy`)는 DN을 제거한 형태로 그대로 전달됩니다. 목록에 없는 새 문구는 검토 후 추가될 때까지 가려집니다.

존재하지 않는 `/api` 경로는 404, 허용되지 않는 메서드는 405 (`Allow` 헤더 포함)입니다.
HEAD는 GET 핸들러가 있는 모든 경로에서 본문 없이 GET과 동일하게 동작하며, OPTIONS는 등록된 `/api` 경로에서 204 No Content와 `Allow` 헤더를 반환합니다.

## ETag / If-Match

프로필, 통합 방식, 백업 설정은 낙관적 동시성 제어를 사용합니다.

```bash
# 읽기: ETag 응답 헤더가 현재 revision
curl -si -b jar.txt "$BASE/api/v1/applications/grafana/integration-profile" | grep -i '^etag'
# ETag: "3"

# 쓰기: If-Match에 그 값을 그대로. 새로 만들 때는 "0"
curl -sS -b jar.txt -X PUT \
  -H 'Content-Type: application/json' -H "Origin: $BASE" -H 'If-Match: "3"' \
  -d @profile.json "$BASE/api/v1/applications/grafana/integration-profile"
```

- **쓰기 Origin 게이트:** 로그인·로그아웃을 포함한 모든 상태 변경 요청(POST/PUT/PATCH/DELETE)은 `Origin` 헤더가 **있으면** 서버 자신의 origin(스킴·Host)과 같아야 하고, 아니면 핸들러 실행 전에 403 `origin_mismatch`입니다(`Origin: null`, 빈 값, `Origin` 헤더가 둘 이상인 요청 포함). `Origin` 헤더가 없는 요청(curl, 스크립트, 서비스)은 영향이 없어 위 로그인 예시처럼 그대로 동작합니다. 이 게이트는 끌 수 없습니다. **영향:** `Origin`을 항상 보내는 비브라우저 HTTP 클라이언트는 그 값을 서버 origin으로 맞추거나 헤더를 빼야 합니다. 리버스 프록시/Ingress는 브라우저가 보낸 `Host`를 그대로 전달하고 TLS 종단 시 `X-Forwarded-Proto: https`를 붙여야 합니다(서버는 `Host`와 `X-Forwarded-Proto` 계열 헤더로 자기 origin을 계산하고, 비교 전에 호스트 대소문자·후행 점·기본 포트(:80/:443)·IPv6 표기를 정규화하며 `X-Forwarded-Host`는 쓰지 않습니다). `Host`를 재작성하면 정상 UI 쓰기도 403이 됩니다.
- 쓰기 엔드포인트(프로필, 방식, 백업, Keycloak, 매핑 미리보기)는 `Origin`이 서버 자신의 origin과 같아야 하고(아니면 403) `Content-Type: application/json`이어야 합니다(아니면 415).
- `If-Match` 누락 428, revision 불일치 412, 형식 오류는 엔드포인트에 따라 400 또는 428.
- Keycloak 역할 작업은 정수 revision 대신 스냅샷의 따옴표 붙은 64자리 hex fingerprint(ETag)를 사용합니다.
- 응답 본문의 `revision`, `status`는 서버가 관리하므로 요청에 넣으면 거부됩니다.

### 사용자·그룹·엔트리 이동의 조건부 쓰기 (opt-in)

사용자·그룹 목록 항목에는 `etag` 필드가, `GET /api/entry`에는 `ETag` 응답 헤더가 있습니다. 값은 항목의 `entryCSN`을 따옴표로 감싼 강한 ETag이며(예: `"20261006123456.123456Z#000000#001#000000"`), 정수 `revision`을 쓰는 프로필·백업과는 별개입니다. 읽을 수 없으면(ACL) 생략됩니다. 응답 본문의 `attributes`에는 들어가지 않습니다.

```bash
curl -si -b jar.txt "$BASE/api/entry?dn=uid=jdoe,ou=people,dc=example,dc=org" | grep -i '^etag'
# ETag: "20261006123456.123456Z#000000#001#000000"

curl -sS -b jar.txt -X PATCH -H 'Content-Type: application/merge-patch+json' \
  -H 'If-Match: "20261006123456.123456Z#000000#001#000000"' \
  -d '{"dn":"uid=jdoe,ou=people,dc=example,dc=org","mail":"new@example.org"}' "$BASE/api/users"
```

- `If-Match`는 선택입니다. 헤더가 없거나 `*`이면 예전과 같이 무조건 적용됩니다. 적용 대상: `PUT`/`PATCH`/`DELETE`(사용자·그룹), `POST /api/users/lock`·`/unlock`, `POST`/`DELETE /api/groups/members`(그룹의 ETag), `POST /api/entry/move`.
- 머신 쓰기 준비 가드는 정확히 하나의 강한 `entryCSN` 태그만 허용합니다. 누락·빈 값은 428 `if_match_required`, `*`·약한 태그·목록·반복 헤더·잘못된 형식은 400 `invalid_request`입니다. 이 가드는 아직 요청 경로에 연결되지 않았고 머신 쓰기 오퍼레이션은 계속 403입니다. 사람 요청의 선택적 조건은 유지됩니다.
- 조건은 디렉터리가 쓰기 연산 안에서 직접 평가합니다(LDAP Assertion Control, RFC 4528, critical). 읽기-비교-쓰기 틈이 없어 같은 ETag로 동시에 쓰면 정확히 하나만 성공하고 나머지는 412입니다. 불일치는 412 `revision_conflict`이며 아무것도 쓰이지 않습니다.
- 약한 태그(`W/`), 태그 목록, 따옴표 없는 값, 형식 오류, 반복된 `If-Match`는 400입니다. `POST /api/users/password`는 `If-Match`를 지원하지 않으며(RFC 3062 확장 연산에 조건을 실을 수 없음) 보내면 400입니다.
- ETag는 디렉터리 내부 기록(비밀번호 정책의 실패한 바인드 기록, 선택적 lastbind)에도 바뀝니다. 이 경우 불필요한 412가 나올 수 있으며, 다시 읽고 재시도하면 됩니다. 그룹 구성원 변경은 구성원 사용자 항목의 ETag를 바꾸지 않습니다.
- **ETag의 보장 범위(한계):** ETag는 항목의 `entryCSN`이며, **그 항목에 직접 쓰인 속성**의 변경만 반영합니다. 디렉터리가 CSN 없이 바꾸는 값은 반영하지 않습니다: 사용자의 `memberOf`(memberof 오버레이), 그리고 refint가 삭제된 사용자를 그룹 `member`에서 지우는 변경. 따라서 refint 정리 뒤에도 낡은 태그의 그룹 `PUT`/`DELETE`가 통과할 수 있고, `GET /api/entry`는 그 경우 서로 다른 표현에 같은 ETag를 돌려줍니다. 원자적인 부분(조건 평가와 쓰기가 한 연산)은 영향받지 않으며, 직접 쓴 속성에 대한 보장만 유효합니다. `memberOf`·구성원 목록은 필요할 때 다시 읽으세요.
- **복제 한계:** 다중 provider 복제 환경에서는 조건이 쓰기를 받는 노드에서만 평가됩니다. 다른 노드에서 읽은 태그는 아직 반영되지 않아 정상 쓰기도 412가 될 수 있고, 같은 태그로 서로 다른 노드에 동시에 쓰면 둘 다 통과한 뒤 `entryCSN` 시각 기준 last-write-wins로 한쪽이 조용히 사라질 수 있습니다. 단일 쓰기 노드로 라우팅하세요.

### PUT과 PATCH

`PUT /api/users`는 본문에 없는 선택 필드(`givenName`, `mail`, `department`, `organization`, `organizationalUnit`)를 **삭제**합니다. `PUT /api/groups`는 생략한 `description`을 삭제합니다. 일부 필드만 바꾸려면 `PATCH`(JSON Merge Patch, `application/merge-patch+json` 또는 `application/json`)를 쓰세요. 키 없음 = 유지, 문자열 = 설정, `null` = 삭제입니다. 빈 문자열, `uid`, `password`, 알 수 없는 키, `cn`/`sn` 삭제, 바꿀 필드가 없는 본문은 400입니다.

### 사용자 생성 실패 처리

비밀번호가 있는 `POST /api/users`는 Add 후 비밀번호 설정 두 단계입니다. 비밀번호 단계 전에 새 항목이 이 요청이 만든 손대지 않은 항목임을 확인합니다(`entryUUID`·`entryCSN`·`creatorsName`·`modifiersName`·`createTimestamp`·`modifyTimestamp`, Add와 같은 세션 잠금 안에서 읽음). 비밀번호 단계가 실패하면 그 신원에 묶인 조건부 삭제로 항목을 지웁니다.

| 결과 | 응답 | 의미 |
|---|---|---|
| 되돌림 | 평범한 오류 봉투(정책 거부는 400 `invalid_request`, 권한은 403 `forbidden`, 그 외 500 `internal`), 문구가 `user not created`로 시작(500은 고정 문구) | 항목이 남지 않음. 다시 시도해도 안전. 디렉터리 진단은 허용 목록(예: ppolicy/ppm 정책 문구, DN 제거)만 노출 |
| 되돌릴 수 없음 | 500 `partial_failure` + `"state":"partial"`, `dn` | 검증된 삭제가 거부됨. 항목이 남아 있고 비밀번호가 적용됐는지는 알 수 없음. 항목을 조회한 뒤 `POST /api/users/password`로 설정하거나 `DELETE /api/users?dn=` |
| 확인 불가 | 500 `partial_failure` + `"state":"unknown"`, `dn` | 보상 삭제를 보냈으나 응답을 받지 못해 항목이 남았는지 알 수 없음. 먼저 항목이 있는지 조회 |
| 신원 변경 | 500 `partial_failure` + `"state":"identity_changed"`, `dn` | Add 직후 읽은 항목이 이 요청이 만든 손대지 않은 항목임을 증명하지 못함(다른 생성자·수정자, 생성 후 수정, 교체, 읽기 불가). **비밀번호를 설정하지 않았고 아무것도 삭제하지 않았습니다.** 그 항목을 신뢰하기 전에 확인 |

`partial_failure`는 오류 봉투 다섯 키 외에 `state`와 `dn`을 싣는 유일한 응답입니다(`dn`은 201이 돌려줬을 값). 본문 문구는 고정이며 `state`가 구분합니다.

**남는 경쟁(해결 불가):** 신원 확인과 비밀번호 설정(RFC 3062 확장 연산) 사이 수 밀리초는 닫을 수 없습니다. go-ldap v3.4.14의 `PasswordModifyRequest`는 제어를 실을 수 없어(`UserIdentity`/`OldPassword`/`NewPassword`만 있음) assertion을 붙일 수 없습니다. 그 사이 다른 관리자가 항목을 교체하면 그 항목에 비밀번호가 설정될 수 있습니다. 같은 바인드 DN의 다른 세션이 만든 수정은 `modifiersName`으로 구별되지 않습니다. 신원 읽기와 보상 삭제에는 컨텍스트·타임아웃이 없어 공유 연결을 그 시간만큼 점유하며(기존 공유 연결 한계, 컨텍스트 인식 검색 래퍼는 #215 D215-13 계획), 이 변경에서 새 메커니즘을 만들지 않았습니다.

## Idempotency-Key

응답이 유실된 뒤 재시도가 두 번 실행되지 않게 하는 선택 헤더입니다(change package `api-conditional-writes`, 결정 D216-6~D216-12).
적용 대상: `POST`/`PUT`/`PATCH`/`DELETE /api/users`, `POST /api/users/password`, `/api/users/lock`, `/api/users/unlock`, `/api/groups`(POST/PUT/PATCH/DELETE), `/api/groups/members`(POST/DELETE), `POST /api/entry/move`, `POST /api/v1/backups/jobs/{kind}`. 그 밖의 라우트와 `GET`/`HEAD`/`OPTIONS`에서는 무시됩니다.

```bash
curl -b jar -H "Idempotency-Key: $(uuidgen)" -H 'Content-Type: application/json' \
  -d '{"uid":"jdoe","cn":"J Doe","sn":"Doe"}' http://localhost:8080/api/users
```

- 키: 한 개, 16-128자, `[A-Za-z0-9._~:-]`(따옴표 문자열 허용). 형식 위반·중복 헤더는 400.
- 범위: (요청한 신원, 키). 다른 신원이 같은 키를 써도 독립이며 첫 신원의 결과·존재 여부는 드러나지 않습니다.
- 같은 키 + 같은 요청(method, 경로, 정렬된 쿼리, 정규화한 JSON 본문; `If-Match`는 제외)은 최초의 상태·본문·`Location`을 `Idempotent-Replayed: true`와 함께 재생하고 디렉터리에 다시 쓰지 않습니다. 재생은 `If-Match` 평가보다 먼저입니다. 같은 키 + 다른 요청은 422 `idempotency_key_reused`, 아직 처리 중이면 409 `idempotency_key_conflict`(`retryable`).
- 본문: 키가 붙은 요청의 본문은 정확히 하나의 JSON 값이어야 합니다. 뒤따르는 데이터, 잘못된 JSON, 중복(대소문자만 다른 것 포함) 필드명, DELETE의 본문, `application/json`이 아닌 Content-Type은 핸들러 실행 전에 400 `invalid_request`이며 키를 점유하지 않습니다. 키가 붙은 요청의 본문 상한은 64KiB이고 초과도 413이 아니라 400 `invalid_request`입니다(변경 문서 D216-7).
- 저장되는 결과: 2xx, `partial_failure`, `idempotency_outcome_unknown`(연결 유실·패닉으로 결과를 모를 때; 같은 키는 같은 응답을 재생하고 두 번째 실행은 없음). 쓰기에 도달하기 전에 거부된 요청(검증·인증·`If-Match` 412)과 디렉터리의 확정 오류 응답(404, 409, 403 등)만 저장하지 않으므로 같은 키로 다시 시도할 수 있습니다. 서버 오류가 디렉터리의 확정 응답인지 알 수 없으면(응답 유실 포함) 불확정으로 기록합니다. 요청 중 클라이언트가 끊겨도 쓰기는 끝까지 수행되고 결과가 기록됩니다. 처리 중 기록은 시간으로 풀리지 않습니다.
- 비밀: 기록에는 요청 본문·비밀번호·`generatedPassword`·요청자 DN이 없습니다(키·요청 지문은 HMAC 값뿐). `POST /api/users/password`는 명시적 `password`일 때만 키를 받고(재생 본문은 `{}`), 빈 `password`+키는 422 `validation_failed`.
- 저장소: 프로세스 메모리, 기본 TTL 24h(`UI_IDEMPOTENCY_TTL`, 1m-7d), 전체 10,000건·신원당 1,000건. 상한에 도달하면 **새 키만** 503 `idempotency_capacity`(`Retry-After`)로 거부하고 만료되지 않은 기록은 쫓아내지 않습니다.
- **한계:** 기록은 재시작·복제본 간에 유지되지 않습니다. 재시작 뒤 같은 키로 재시도하면 새 요청으로 실행되어(생성은 409 `already_exists`, 삭제는 404) 오늘의 동작이 됩니다. 중단된 요청이 디렉터리에 남긴 효과는 복구할 수 없습니다. 그래서 `UI_IDEMPOTENCY_ENABLED`(기본 `false`, 차트 `ui.idempotency.enabled`)가 켜져 있을 때만 키를 처리하고, 꺼져 있으면 키가 붙은 쓰기를 조용히 무시하지 않고 422 `idempotency_unsupported`로 거부합니다. 차트는 복제본이 1개일 때만 켭니다. 활성 여부는 `GET /api/server-settings`의 `idempotencyEnabled`.
- 백업 시작(`POST /api/v1/backups/jobs/{kind}`)은 메모리 스위치와 무관하게 키를 **영속 job 기록**에 둡니다(키 해시·지문·`key_id`만, API로는 나오지 않음). 같은 키 + 같은 kind는 같은 job의 `202` + `Location`을 재생하고(본문의 `status`는 그 시점의 현재 상태, 재시작 뒤에도 유효, 다른 키는 `backup_busy`가 우선), 다른 kind는 422 `idempotency_key_reused`입니다. 영속 지문 키 `UI_IDEMPOTENCY_KEY_FILE`이 없으면 키는 422 `idempotency_unsupported`로 거부됩니다(차트는 백업이 켜지면 백업 PVC의 `.idempotency/key`로 지정). 키 파일은 0600, 디렉터리 0700, 첫 기동에 한 번 생성되며 두 줄(`current`, `previous`)로 회전합니다. 기록의 `key_id`에 맞는 키가 없으면 409 `idempotency_outcome_unknown`입니다. job 기록은 job 보관(최대 200건·90일)을 따릅니다.

## 제한

| 항목 | 값 |
|---|---|
| `GET /api/users`, `/api/groups` | 파라미터 없음: 최대 5000건, 초과 시 `truncated: true`. `limit`/`cursor`/`q`/`sort`를 보내면 커서 모드: 페이지당 `limit` 1-200 (기본 50), 순회 길이 제한 없음([목록 페이지네이션](#목록-페이지네이션-users-groups)) |
| `GET /api/audit/actions` | `limit` 1-200 (기본 50), `before`에 이전 응답의 `nextBefore` |
| `POST /api/users/password` | `current_password_rejected` 연속 발생 시 세션+DN 단위 429 (`Retry-After`), 차단 중에는 올바른 암호도 429로 거부되며 윈도우 통과 후 성공 시 초기화. (`UI_PASSWORD_CHANGE_FAILURE_LIMIT`, `UI_PASSWORD_CHANGE_FAILURE_WINDOW`, 기본 10회/1m). 반복 실패는 세션도 계정도 잠그지 않습니다: bind 잠금은 ppolicy 소관이고 이 limiter는 암호 변경 엔드포인트만 제한합니다. 예산은 세션+DN 단위, 프로세스 메모리, pod별이며 재시작 시 초기화되고 새 로그인은 새 예산으로 시작합니다(세션 간 DN별 카운터는 공격자가 피해자 본인의 암호 변경을 잠글 수 있어 채택하지 않음) |
| 로그인 | IP별 실패 횟수 제한, 초과 시 429 + `Retry-After` |
| 요청 본문 | 프로필 64KiB, 방식/연결 32KiB, 정책/역할 작업/미리보기 16KiB |
| 매핑 미리보기 | `claim_values` 최대 100개 |

## 상태 코드

| 코드 | 의미 |
|---|---|
| 200 / 201 / 202 / 204 | 성공 / 생성됨 / 비동기 시작됨(백업) / 본문 없음 |
| 303 | SSO 콜백 결과 리다이렉트 (성공 시 `/`, 실패 시 `/login?sso_error=`) |
| 400 / 415 / 422 | 잘못된 요청(형식이 틀린 `If-Match`·`Idempotency-Key` 포함) / 잘못된 Content-Type / 검증 실패(`idempotency_key_reused`·`idempotency_unsupported` 포함) |
| 401 / 403 | 세션 없음·만료 / 권한 없음(ACL, 관리자 DN, Origin) |
| 404 / 405 | 대상 없음·기능 비활성·알 수 없는 경로 / 허용되지 않는 메서드 |
| 409 / 412 / 428 | 충돌(`idempotency_key_conflict`·`idempotency_outcome_unknown` 포함) / revision·ETag 불일치(`revision_conflict`) / If-Match 필요(프로필·백업) |
| 500 | 예상치 못한 실패, 또는 `partial_failure`(사용자 생성 후 비밀번호 단계 미완료) |
| 429 / 502 / 503 | 로그인 제한·머신 bearer 제한(`Retry-After`) / Keycloak 실패 / Keycloak 연결 비활성, 커서 목록의 `scan_timeout`·`unavailable`, 디렉터리 busy(`directory_busy`), 머신 요청의 서명 키 조회 불가·LDAP bind 실패·동시성 소진 |

## 안전 규칙

- `userPassword`는 어떤 응답에도 포함되지 않습니다(해시 포함).
- `POST /api/users/password`에서 `password`를 생략하면 서버가 생성한 `generatedPassword`를 한 번 반환합니다. 비밀로 취급하고 로그에 남기지 마세요.
- 삭제, 엔트리 이동, Keycloak 역할 작업, 백업 실행은 되돌릴 수 없습니다. 맹목적 재시도 금지.

## CORS (기본 꺼짐)

기본값에서는 어떤 응답에도 `Access-Control-*`·`Vary: Origin` 헤더가 붙지 않고, `OPTIONS`는 위 설명대로 204와 `Allow`만 반환합니다. 환경 변수 `CORS_ALLOWED_ORIGINS`(쉼표 구분, 정확한 `scheme://host[:port]`만; 브라우저가 생략하는 기본 포트 `:80`/`:443`은 정규화로 제거됨)를 설정하면 켜집니다. `*`, `null`, 경로·쿼리·프래그먼트·사용자 정보, 빈 항목, 빈·범위 밖(1–65535 아님) 포트, 비 ASCII(IDN) 항목은 기동을 거부합니다(브라우저는 Origin에 punycode `xn--` 형태를 보내므로 그 형태로 적습니다). 차트는 `ui.cors.allowedOrigins`입니다.

- **읽기 전용입니다.** 목록에 있는 Origin에만 `Access-Control-Allow-Origin: <그 Origin>`·`Access-Control-Allow-Credentials: true`·`Access-Control-Expose-Headers: X-Request-Id, Retry-After, ETag`가 `GET`/`HEAD` 응답(오류 응답 포함)에 붙습니다. 일치하지 않는 Origin, `null`, 쓰기 메서드(POST/PUT/PATCH/DELETE) 응답에는 `Access-Control-*`가 붙지 않습니다.
- `Vary: Origin`은 활성화되면 **모든** 응답(Origin이 없는 요청, 일치·불일치, `OPTIONS` 포함)에 붙습니다. 공유 캐시가 한 Origin의 응답을 다른 Origin에 재사용하지 않게 하기 위해서입니다.
- 프리플라이트(`OPTIONS` + `Access-Control-Request-Method`)는 목록의 Origin이 `GET`·`HEAD`·`OPTIONS`를 요청할 때만 핸들러 앞에서 204로 허용합니다(`Allow-Methods: GET, HEAD, OPTIONS`, `Allow-Headers: Content-Type, Accept`, `Max-Age: 600`). 쓰기 메서드의 프리플라이트는 `Access-Control-*` 없이 일반 `OPTIONS`(204 + `Allow`)로만 답하므로 브라우저가 차단합니다.
- 쿠키는 `SameSite=Lax` 그대로입니다. 다른 사이트(registrable domain이 다른 origin)의 fetch/XHR에는 세션 쿠키가 실리지 않으므로, 이 목록은 같은 사이트의 다른 origin(예: `console.example.com` → `ldapium.example.com`)에서 읽기를 허용하는 용도입니다. 머신 클라이언트는 `Origin`을 보내지 않아 CORS가 필요 없습니다.
- 이 목록은 **쓰기에 아무 영향도 주지 않습니다.** 위 **쓰기 Origin 게이트**는 목록과 무관하게 서버 자신의 origin만 통과시키므로, 목록의 Origin이 보낸 쓰기(프리플라이트 없는 단순 POST, `/api/logout` 포함)도 403 `origin_mismatch`입니다. 교차 출처 쓰기 UI는 지원하지 않습니다.

## /metrics (프로세스 지표)

UI 백엔드 프로세스의 Prometheus 지표(`ldapium_ui_*`: 요청 수·지연·진행 중 요청, API 오류 코드별 수, 로그인 실패 사유별 수, 디렉터리 호출 수·지연, 활성 세션 수, Go·프로세스 컬렉터)입니다. slapd 지표는 기존 `openldap_exporter` 사이드카(포트 9330)가 냅니다.

- **기본 꺼짐.** 환경 변수 `METRICS_ADDR`(`host:port`, 예: `127.0.0.1:9331`)를 설정한 때만 별도 리스너가 뜨고 `GET /metrics`만 응답합니다(그 밖의 경로 404). 지표 포트는 공개 UI 포트(8080, `LISTEN_ADDR`)와 달라야 하며 같으면 기동이 거부됩니다. 인증은 없으므로(Prometheus 관례) 네트워크 경계로 보호합니다. 차트는 `ui.metrics.*`로 별도 Service·NetworkPolicy(허용 피어 필수)를 만들고 ServiceMonitor/PodMonitor는 기본 꺼짐입니다.
- **공개 포트의 `/metrics`**는 항상 `application/json` 404 오류 봉투(`code: not_found`)입니다. SPA의 `index.html`이 아닙니다.
- 라벨은 닫힌 집합입니다: `route`는 등록된 라우트 패턴 또는 `unmatched`, `method`는 GET/POST/PUT/PATCH/DELETE 또는 `other`, `code`는 위 오류 코드 표, 로그인 실패 `reason`은 `invalid_credentials`·`rate_limited`·`malformed`·`upstream`. 사용자·uid·DN·IP·요청 경로 원문·쿼리·오류 문자열은 라벨에도 값에도 들어가지 않습니다.

## 머신 bearer 인증 (기본 꺼짐)

> 인증은 **기본 꺼짐**이고, 머신 **쓰기**는 별도 스위치 `MACHINE_WRITE_ENABLED`(역시 기본 꺼짐)가 켜진 서버에서만 아래 10개 오퍼레이션에 열립니다(비밀번호 설정 `setPassword`는 `MACHINE_WRITE_CRED_ENABLED`도 켜져야 함). 잠금 해제·백업·프로파일·`PUT`·`entry/move`는 어떤 경우에도 머신으로 호출할 수 없습니다. 인증된 머신 읽기 요청은 전용 읽기 전용 LDAP 계정(`MACHINE_LDAP_BIND_DN`)으로, 쓰기 요청은 구획별 별도 쓰기 계정 — 사용자·그룹 쓰기는 `MACHINE_WRITE_DATA_BIND_DN`(`W_data`), `lockUser`는 `MACHINE_WRITE_LOCK_BIND_DN`(`W_lock`), `setPassword`는 `MACHINE_WRITE_CRED_BIND_DN`(`W_cred`) — 으로 요청마다 bind해 실행됩니다. 운영자 문서: [Keycloak client 설정](machine-keycloak-client.md) · [LDAP 계정과 ACL](machine-ldap-account.md) · [롤백·긴급 차단·호환성](machine-auth-operations.md). 설계와 결정: [`CHANGE.md`](changes/machine-principal-auth/CHANGE.md), [`ADR.md`](changes/machine-principal-auth/ADR.md). **실제 Keycloak을 띄운 라이브 e2e와 release 게이트는 이 문서 작성 시점에 병합되지 않았습니다**([`IMPLEMENTATION-STATUS.md`](IMPLEMENTATION-STATUS.md)).

켜지 않으면(`MACHINE_AUTH_ENABLED` 미설정) `Authorization` 헤더는 완전히 무시되고 기존 동작·응답은 달라지지 않습니다. 켜면 Keycloak 서비스 계정 access token(`client_credentials`)을 `Authorization: Bearer <jwt>`로 보낼 수 있습니다.

- **허용 읽기 오퍼레이션 8개(모두 GET):** `listUsers`(`directory.users.read`), `listGroups`(`directory.groups.read`), `listTree`(`directory.tree.read`), `getEntry`(`directory.entry.read`), `listPasswordPolicies`(`directory.policies.read`), `getMonitor`(`server.monitor.read`), 그리고 opt-in `listAuditActions`(`audit.read`)·`getServerSettings`(`server.settings.read`). OpenAPI에서 이 8개와 아래 쓰기 10개만 `security`에 `machineBearer`와 `x-machine-scope`를 가집니다(OpenAPI 선언은 스위치와 무관). 나머지 보호 오퍼레이션 27개(`PUT` 사용자·그룹, 잠금 해제, 백업·프로파일·`entry/move`·`getMe`)는 어떤 scope로도 403 `scope_denied`이고, **쓰기 스위치가 꺼져 있으면 10개 쓰기도 403 `scope_denied`**입니다(기본). 잠금 해제(`unlockUser`)는 사람 전용입니다(D379-7).
- **허용 쓰기 오퍼레이션 10개(`MACHINE_WRITE_ENABLED=true`일 때만):** `createUser`(`directory.users.create`, **비밀번호 없이**: 본문에 `password`가 있으면 거부), `patchUser`(`directory.users.update`), `deleteUser`(`directory.users.delete`, 컨테이너·리프가 아닌 항목은 거부), `addGroupMember`(`directory.groups.members.add`), `removeGroupMember`(`directory.groups.members.remove`), v2b의 `createGroup`(`directory.groups.create`, 본문 `{cn, description?}`, 새 그룹의 유일한 초기 `member`는 고정 placeholder `MACHINE_WRITE_GROUP_SEED_DN`이고 쓰기 계정이 아니며(seed는 `MACHINE_WRITE_DATA_BIND_DN`과 같은 컨테이너의 직계 자식이어야 기동한다 — #394), 생성된 그룹은 운영자가 `MACHINE_WRITE_GROUPS`에 DN을 넣기 전에는 머신이 쓸 수 없음 — D379-3/4), `patchGroup`(`directory.groups.update`, 본문 `{dn, description}`만, `cn`은 400 — D379-5), `deleteGroup`(`directory.groups.delete`, D379-6), `lockUser`(`directory.users.lock`, 별도 `W_lock` 신원 `MACHINE_WRITE_LOCK_ENABLED` 필요, 본문 `{dn}`, `MACHINE_WRITE_PRIVILEGED_GROUPS` 그룹의 멤버는 잠그지 않음 — D379-7/8; 표지를 Add로만 쓰므로 이미 표지로 잠긴 계정은 204, ppolicy가 타임스탬프로 잠근 계정은 409 — #394; 중첩 그룹과 읽은 뒤 추가된 멤버십은 보지 못하는 수용한 잔여 위험이 있음), v2c의 `setPassword`(`directory.users.password.write`, 아래 "머신 비밀번호 설정"). 잠금 **해제**는 머신으로 열리지 않으며 `POST /api/users/unlock`은 항상 403 `scope_denied`·bind 0입니다. 모두 단건이며 client별 `MACHINE_WRITE_SUBTREES`의 **엄격한 하위**만 쓸 수 있고(상한 자신 거부), 보호 DN(`M`·쓰기 계정·관리자·서비스 계정·rootdn·복제 신원·특권 그룹)과 `MACHINE_WRITE_GROUPS`에 없는 그룹은 연결 이전에 403입니다. `Idempotency-Key`는 필수(없으면 428 `idempotency_key_required`)이고, 그룹 멤버 추가·제거(`addGroupMember`/`removeGroupMember`)는 client별 `MACHINE_WRITE_GROUPS`에 있는 그룹에만 허용되며 목록이 비어 있으면 그 client의 멤버 추가·제거는 전부 403입니다(안전한 기본값). `deleteUser`는 리프 사용자 항목만 지웁니다(자식이 있는 항목은 LDAP이 거부, 그룹·컨테이너 DN은 대상 클래스 단언으로 거부). 허용 subtree 안에서 대상 항목이 디렉터리에 없으면(LDAP noSuchObject) 쿠키 경로와 같은 404 `not_found`입니다(재시도 불가한 영구 상태이며 키는 소모되지 않음). 타임아웃·연결 유실 등 실제 디렉터리 실패는 계속 503 `unavailable`이고, 허용 subtree 밖의 없는 대상은 존재 여부를 드러내지 않도록 가드의 403이 먼저입니다. 이 매핑은 신원 사전 읽기를 거치는 모든 쓰기(`patchUser`, 멤버 추가·제거 포함)에 적용됩니다. `createUser`·`createGroup`·`setPassword`를 뺀 7개는 정확히 하나의 강한 `entryCSN` `If-Match`가 필수입니다(없으면 428 `if_match_required`, `*`·약한 태그·여러 값은 400 `invalid_request`, 불일치 412). 쓰기 예산은 읽기와 분리됩니다(`MACHINE_WRITE_RATE_LIMIT_RPS`/`_BURST`/`MACHINE_WRITE_GLOBAL_SLOTS`, client당 동시 쓰기 1; 초과 429 `machine_rate_limited`). 감사 줄에는 쓰기 필드가 붙습니다([`audit-event-schema.md`](audit-event-schema.md)).
- **쓰기 스위치는 스스로 거부합니다:** `MACHINE_WRITE_ENABLED=true`는 `MACHINE_AUTH_ENABLED`, `UI_IDEMPOTENCY_ENABLED`(단일 replica), `MACHINE_WRITE_DATA_BIND_DN`/`_PASSWORD`, 쓰기 한도, 한 client 이상의 `MACHINE_WRITE_SUBTREES`와 쓰기 scope가 든 `MACHINE_ALLOWED_CLIENTS` 상한 중 하나라도 없으면 기동 실패합니다. 스위치가 꺼져 있으면 `MACHINE_WRITE_*`는 읽지도 검증하지도 않고, 상한의 쓰기 scope는 아무것도 허용하지 않습니다(긴급 차단은 이 플래그만 끄는 재배포). 위 10개에 속하지 않는 쓰기 scope(잠금 해제)를 상한에 적으면 스위치와 무관하게 기동 실패합니다. 비밀번호 scope는 `MACHINE_WRITE_CRED_ENABLED`가 꺼져 있어도 기동합니다(그때 `setPassword`는 bind 없이 403 `scope_denied` — 긴급 차단, T026-D1/F1). 쓰기 ACL·긴급 차단 절차: [`machine-write-account.md`](machine-write-account.md), [`machine-auth-operations.md`](machine-auth-operations.md).
- **머신 비밀번호 설정 `setPassword`(v2c, 기본 꺼짐):** `MACHINE_WRITE_ENABLED`와 `MACHINE_WRITE_CRED_ENABLED`가 모두 켜지고 client 상한에 `directory.users.password.write`가 있을 때만 동작합니다(설정·LDAP 준비: [`machine-write-account.md`](machine-write-account.md) 8절). **신규 계정의 초기 비밀번호만** 설정합니다: 같은 client가 `createUser`에 `"credentialPending": true`를 실어 만든 계정(쓰기 계정 `W_data`가 만들었고, 그 client 태그의 대기 표지와 대기 비밀번호 정책을 가지며, 비밀번호가 아직 없고, `MACHINE_WRITE_PRIVILEGED_GROUPS` 그룹의 직접 멤버가 아니고, `MACHINE_WRITE_CRED_SUBTREES` 안)이 아니면 403입니다. 설정을 마친 계정도 403입니다: 성공한 설정은 대기 표지를 지우므로 두 번째 요청은 표지 검사에서 거부됩니다. 409 `conflict`는 비밀번호는 있는데 표지가 남은 계정(설정 후 정리가 실패한 stuck 항목, `machine-write-account.md` 8.9)에만 나옵니다. 기존 계정의 재설정·SSO 사용자에게 비밀번호 부여는 머신으로 할 수 없습니다(사람 경로). 본문은 정확히 `{dn, password}`(`oldPassword`·빈 값·생략·그 밖의 필드는 400, 서버 생성 없음), `Idempotency-Key` 필수(428), `If-Match`는 400입니다. 별도 신원 `W_cred`로 실행하며, 비밀번호 정책은 디렉터리만 강제합니다(거부는 400 `invalid_request`; 앱은 `MACHINE_WRITE_CRED_MIN_LENGTH` 바이트 미만도 400). 응답은 `{}`이고 비밀번호는 응답·감사·멱등 저장·로그 어디에도 남지 않습니다(같은 키·같은 본문 재생은 `{}`, 같은 키·다른 비밀번호는 422). 비밀번호 전역 예산(`MACHINE_WRITE_CRED_RATE_LIMIT_RPS`, 기본 1 rps)과 대상별 직렬화는 429 `machine_rate_limited` + `Retry-After`. 서버는 기동 시·요청마다·60초마다 디렉터리 전제(ACL 원문·정책·accesslog 비노출·카나리)를 검사하고, 실패하면 기동 거부 / 503입니다. 성공 뒤 대기 표지·정책 정리는 응답과 분리돼 실패해도 200이고 감사 `cleanup=failed`·주기 스윕이 처리합니다. 서버는 기동 시와 60초마다 `W_cred`가 무잠금 정책(가이드 8.1)을 갖는지도 검사하고, 아니면 기동 거부 / 비밀번호 오퍼레이션 503입니다. 긴급 차단은 `MACHINE_WRITE_CRED_ENABLED=false` 재배포(403 `scope_denied`, 기동 성공, `W_cred` bind 0) 또는 `W_cred` 회전(503) — [`machine-auth-operations.md`](machine-auth-operations.md).
- **v2c를 켜면 머신 `deleteUser`가 좁아집니다(Q16, 2026-10-14 유지보수자 수용).** v2c LDAP 규칙(`machine-write-account.md` 8.4의 M-3 완화)을 설치한 배포에서는 머신 `deleteUser`(그리고 쓰기 계정 `W_data`로 LDAP에 직접 하는 modrdn — 머신 API에는 이름 변경 오퍼레이션이 없음)가 **`W_data`가 만든 항목에만** 동작합니다. 관리자 등 다른 신원이 만든 사용자(클래스 무관)·컨테이너를 지우려 하면 디렉터리가 LDAP 50으로 거부하고 응답은 403 `forbidden`입니다(그룹은 제외: v2b `deleteGroup`). v2c를 켜지 않은 배포와 `W_data`가 만든 사용자는 바뀌지 않습니다. 이유: 유출된 쓰기 자격 증명으로 관리자가 만든 계정을 지우고 같은 DN의 대기 계정으로 다시 만들어 비밀번호를 설정하는 탈취를 막기 위함입니다. 앱 경로 403은 라이브 드릴로 실측했습니다(관리자가 만든 사용자 403·항목 유지, `W_data`가 만든 사용자 204).
- **`mail`·`uid` 바꿔치기 위험(수용, 2026-10-14 유지보수자 확인)**: v2c를 켜면 유출된 쓰기 자격 증명(`W_data` + `password.write` client)으로 관리자가 만든(특권 포함) 사용자의 `mail`·`uid`를 다른 값으로 바꾼 뒤 그 **옛 값**을 가진 대기 계정을 만들어 초기 비밀번호를 설정할 수 있습니다. **로그인 이름을 `mail`·`uid`로 해석하는 애플리케이션(SSO·LDAP 로그인)은 그 신원으로 로그인시킬 수 있어 위험합니다.** 그런 소비자는 사용자를 `entryUUID` 같은 불변 식별자로 묶거나 `mail`·`uid` 변경을 감사에서 경보해야 하며, 둘 다 할 수 없으면 v2c를 켜지 않습니다([`machine-write-account.md`](machine-write-account.md) 8절).
- **유효 권한 = 토큰 scope ∩ 서버의 client 상한**(`MACHINE_ALLOWED_CLIENTS`=`clientId=scope,scope;…`).
- **쿠키와 bearer는 섞지 않습니다.** 유효 형식의 `Authorization`과 `ldapium_session` 쿠키가 함께 오면 400, 형식이 틀리거나 `Authorization` 줄이 둘 이상이면 쿠키 유무와 무관하게 401 `token_invalid`(쿠키 폴백 없음), 로그인·로그아웃·SSO 4개 경로에 `Authorization`이 있으면 400입니다. bearer 요청은 `Set-Cookie`를 받지 않고 CORS는 확장되지 않습니다(프리플라이트의 `authorization`은 허용 헤더가 아님). 상태 변경 요청의 `Origin` 게이트는 그대로 가장 바깥입니다.
- **검증 실패는 401**(`token_invalid`, 순수 만료만 `token_expired`), **서명 키 조회 장애는 503 + `Retry-After`**, 정상 조회 뒤의 알 수 없는 `kid`는 401입니다. 토큰 정책(`aud` 정확 멤버십, `azp`==`client_id`, 서비스 계정 판별, 수명 상한·skew, `alg` allowlist)과 JWKS 상태 기계는 CHANGE.md가 정본입니다.
- **실행(머신 전용 LDAP 계정):** 요청마다 `MACHINE_LDAP_BIND_DN`으로 bind했다가 응답·취소·패닉에서 닫습니다. 전역 LDAP 슬롯(`MACHINE_MAX_CONCURRENCY`, 기본 8)을 bind **이전**에 비차단으로 잡고(없으면 503 + `Retry-After: 1`), `MACHINE_REQUEST_TIMEOUT`(기본 10s) 하나가 dial·bind·검색 전부의 deadline입니다. bind 실패·디렉터리 중단·deadline 초과는 503이며 다른 신원으로 폴백하지 않습니다. 읽기 전용은 LDAP ACL이 강제합니다(절차와 확정 LDIF는 [`machine-ldap-account.md`](machine-ldap-account.md), 규칙 정본은 패키지의 CHANGE.md). ACL은 모든 LDAP 노드에 적용·확인해야 합니다.
- **민감 base 경계:** `getEntry`·`listTree`는 `LDAP_BASE_DN` 밖의 DN(`cn=accesslog`·`cn=config`·`cn=Monitor` 포함, 대소문자·공백·escape 변형도 파싱 후 비교)을 LDAP 연결을 열기 전에 403 `scope_denied`로 거부합니다. `listTree`는 자식이 1000개를 넘으면 422 `size_limit_exceeded`(본문이 배열이라 잘라 내지 않고 거부). `getMonitor`는 `audit.read`가 유효 scope에 없으면 accesslog를 읽지 않아 `recentLogs`가 비어 있습니다. 사람 세션의 응답은 그대로입니다.
- **제한(단위 4, 모두 프로세스(replica)별 상태, 대기열 없이 즉시 거부):** 순서는 ① `Authorization` 문법 → ② **IP 실패 throttle**(서명·JWKS 이전) → ③ 전역 인증 동시성(`MACHINE_MAX_AUTH_CONCURRENCY`, 기본 16, 초과 시 503 + `Retry-After: 1`) → ④ 검증 → ⑤ **검증된 client**의 token bucket(`MACHINE_RATE_LIMIT_RPS`/`_BURST`)과 client 동시 실행(`MACHINE_CLIENT_CONCURRENCY`) → ⑥ 전역 LDAP 슬롯. 검증을 통과하지 못한 토큰의 `azp`는 어떤 client 상태도 만들거나 소모하지 않습니다. IP 키는 `c.RealIP()`(IPv6는 /64 묶음)이며 `UI_TRUSTED_PROXIES`가 신뢰 프록시를 정합니다(명시 CIDR 목록이면 목록의 범위만 신뢰하고, 목록 밖 사설·loopback peer의 `X-Forwarded-For`는 무시). **IP 실패 throttle:** 슬라이딩 윈도우 `MACHINE_AUTH_FAILURE_WINDOW`(기본 60s, 경계 포함) 안에 실패 `MACHINE_AUTH_FAILURE_LIMIT`(기본 10)회가 되면 이후 요청은 검증 전에 429 `machine_rate_limited`입니다. 실패는 형식 오류 `Authorization`과 검증 401뿐이고(403·429·503·취소·성공은 세지 않음), 진행 중 요청은 슬롯을 예약해 동시 폭주가 한도를 넘지 못하며 예약은 어떤 종료 경로에서도 정확히 한 번 반납됩니다(누락돼도 `인증 deadline 10s + MACHINE_REQUEST_TIMEOUT + 1s` 뒤 만료; 인증 단계는 10s deadline을 넘으면 503으로 닫히고 실패로 세지 않음). `Retry-After`는 가장 오래된 관련 실패가 윈도우에서 빠질 때까지의 초(최소 1), 예약만 가득 찬 경우는 1입니다. 성공은 카운터를 초기화하지 않으므로 한도에 걸린 IP는 유효 토큰도 429입니다. 추적 IP 수는 `MACHINE_IP_LIMITER_MAX`(기본 10000)로 유계이고 가득 찬 채 모두 차단 상태면 새 IP는 거부됩니다. **한계:** client별 budget은 limiter 예산만 격리합니다. LDAP·JWKS·전역 동시성 같은 공유 자원은 격리되지 않습니다.
- **커서:** 머신 주체의 `cursor`는 issuer+client id에 묶입니다. 토큰을 갱신해도 이어서 조회할 수 있고, 다른 client나 사람 세션에서 재생하면 400 `cursor_invalid`입니다.
- **감사:** `Authorization`을 실은 모든 요청(조기 반환 포함)은 로그 한 줄(`event=machine_access`)을 남깁니다. 형식은 [`audit-event-schema.md`](audit-event-schema.md)의 "머신 접근 이벤트".
- **시작 조건(`MACHINE_AUTH_ENABLED=true`):** issuer는 https만(로컬 테스트용 `MACHINE_OIDC_INSECURE_HTTP=true` 예외, 기동 시 WARN), audience·허용 client·머신 bind DN·`MACHINE_LDAP_ROOT_DNS`(`;` 구분, 리터럴 `;`는 `\3B`) 필수, bind DN이 관리자·서비스 계정·rootdn과 ParseDN 동등이면 기동 실패, `UI_TRUSTED_PROXIES`가 `private`(기본)이면 기동 실패, `MACHINE_CLOCK_SKEW` 0–60s, `MACHINE_TOKEN_MAX_TTL` 1ms–1h(양끝 포함).

### 머신 호출 예 (Keycloak `client_credentials`)

전제: Keycloak에 [전용 service account client](machine-keycloak-client.md)(audience mapper 포함)가 있고, ldapium이 `MACHINE_ALLOWED_CLIENTS`에 그 client와 scope를 갖고 있습니다.
**audience mapper가 없으면 토큰의 `aud`가 `"account"`뿐이라 모든 요청이 401입니다**(`MACHINE_OIDC_AUDIENCE`는 `aud` 배열의 정확한 멤버여야 하고, `account` 자체는 audience로 쓸 수 없습니다).

```bash
ISSUER=https://sso.example.com/realms/example      # = MACHINE_OIDC_ISSUER_URL (토큰 iss와 바이트 단위로 같아야 함)
BASE=https://ldapium.example.com

# 1. 토큰을 헤더 파일로 받는다 (secret은 파일에서 읽고, 토큰은 변수·argv에 두지 않는다)
HDR=$(umask 077; mktemp)
curl -sS -X POST "$ISSUER/protocol/openid-connect/token" \
  -d grant_type=client_credentials -d client_id=svc-reporting \
  --data-urlencode client_secret@/run/secrets/svc-reporting \
  | jq -r '"Authorization: Bearer " + .access_token' > "$HDR"

# 2. bearer로 호출 (쿠키를 함께 보내면 400). 헤더는 파일에서 읽는다
curl -sS -H @"$HDR" "$BASE/api/users?limit=50"
curl -sS -H @"$HDR" "$BASE/api/entry" --get \
  --data-urlencode "dn=uid=jdoe,ou=people,dc=example,dc=org"
rm -f "$HDR"
```

토큰과 secret은 명령줄 인자(`-H "Authorization: Bearer $TOKEN"`, `-d client_secret=…`)에 쓰지 마세요. 인자는 같은 호스트의 다른 사용자가 프로세스 목록(`ps`)으로 볼 수 있습니다. `curl -H @file`(curl 7.55+)과 `--data-urlencode name@file`은 파일에서 읽고, 파일은 `umask 077`로 만들어 쓰고 바로 지웁니다.

한 번 받은 토큰은 `exp`까지 재사용하고(Keycloak 기본 300초, ldapium 상한 `MACHINE_TOKEN_MAX_TTL`), 만료 전에 새로 받으세요. 401 `token_expired`를 받으면 새 토큰으로 한 번만 재시도합니다. 다른 401은 재시도해도 같습니다.
list의 `cursor`는 토큰을 갱신해도 이어집니다(issuer+client에 묶임).

### 오류 코드와 상태 코드 (머신 요청)

| 상태 · `code` | 의미 | 재시도 |
|---|---|---|
| 400 `invalid_request` | 유효 형식 `Authorization`과 `ldapium_session` 쿠키를 함께 보냄(쿠키 이름이 있으면 값·개수와 무관), 또는 로그인·로그아웃·SSO 4개 경로에 `Authorization`을 보냄. 쿠키는 발행·삭제되지 않음 | 쿠키를 빼고 |
| 401 `token_invalid` | 토큰이 검증을 통과하지 못함: 서명·`alg`·`typ`·`kid`·`iss`·`aud`·`azp`/`client_id`·서비스 계정 규칙·`scope`·시간 규칙·수명 상한, 허용 목록 밖 client, 알 수 없는 `kid`(키를 정상 조회한 뒤), 또는 형식이 틀렸거나 둘 이상인 `Authorization`(쿠키로 폴백하지 않음). 본문은 사유를 말하지 않고(사유는 감사 로그의 `reason`), 검증 실패 응답에는 `WWW-Authenticate: Bearer error="invalid_token"`가 붙음 | 아니오(토큰·설정을 고친 뒤) |
| 401 `token_expired` | 다른 규칙은 모두 통과했고 `exp`(+`MACHINE_CLOCK_SKEW`)만 지남 | 새 토큰으로 |
| 403 `scope_denied` | 토큰은 유효하지만 (a) 허용 오퍼레이션(읽기 8개, 쓰기 스위치가 켜진 경우 쓰기 10개)이 아닌 오퍼레이션·쓰기 스위치가 꺼진 서버의 비-GET(HEAD 포함)·미등록 경로, (b) 필요한 scope가 토큰 scope ∩ 서버 client 상한에 없음, (c) `getEntry`/`listTree`의 `dn`이 `LDAP_BASE_DN` 밖(`cn=accesslog`·`cn=config`·`cn=Monitor` 포함). bind·핸들러 실행 전에 거부됨 | 아니오 |
| 429 `machine_rate_limited` | (a) 같은 IP의 실패가 한도(기본 60초에 10회)에 도달 — 서명·JWKS 작업 **이전**에 거부되므로 유효 토큰도 걸림, (b) 검증된 client의 rate/burst/동시 실행 한도. `Retry-After` 정수 초가 항상 있음 | `Retry-After` 후 |
| 503 `unavailable` | (a) 서명 키(JWKS/discovery) 조회 불가 또는 backoff 중 — `Retry-After`, (b) 전역 인증 동시성 또는 전역 LDAP 슬롯 소진 — `Retry-After: 1`, (c) 머신 LDAP bind 실패·디렉터리 중단·`MACHINE_REQUEST_TIMEOUT` 초과(다른 신원으로 폴백하지 않음) | `Retry-After` 후 |
| 503 `directory_busy` | 디렉터리가 busy(LDAP 51)로 응답: 요청은 수행되지 않음. 시계가 뒤처진 노드의 쓰기 거부가 여기에 해당(#541) | `Retry-After` 후(시계 문제라면 더 오래) |
| 422 `size_limit_exceeded` | `listTree`의 자식이 1000개를 넘음(머신 요청만. 잘라 내지 않고 거부) | 아니오 |

비-머신 오류(404 `not_found`, 400 `cursor_invalid` 등)는 위 표의 [오류 형식](#오류-형식)과 같습니다.

**제한(rate limit)의 범위:** 모든 한도는 **프로세스(replica)별**입니다. replica가 둘이면 한도도 둘입니다. client별 budget은 limiter 예산만 격리하며 LDAP·JWKS·전역 동시성은 client 사이에 격리되지 않습니다. IP 키는 `UI_TRUSTED_PROXIES`로 정해지므로 ingress가 클라이언트가 보낸 `X-Forwarded-For`를 덮어쓰거나 정리해야 합니다.

**감사와 그 한계:** `Authorization`을 실은 요청은 핸들러에 도달하는 한 정확히 로그 한 줄(`event=machine_access`)을 남깁니다([`audit-event-schema.md`](audit-event-schema.md)).
Go HTTP 서버가 핸들러 이전에 거절하는 요청(헤더 초과 431, 잘못된 요청 줄 400, 헤더 읽기 timeout, TLS·HTTP/2 사전 오류)은 이 줄도, 접근·오류 로그도 남기지 않습니다. 직접 노출 구성에서는 어디에도 기록되지 않으며, 기록이 필요하면 ingress/프록시의 접근 로그를 켜야 합니다.

**알려진 제한:** [`machine-auth-operations.md`](machine-auth-operations.md)와 변경 패키지의 `TASKS.md` "알려진 제한과 후속 과제"를 보세요. 요약: opt-in scope(`audit.read`, `server.settings.read`)는 서버 상한에 명시하지 않으면 꺼져 있고, 머신 ACL은 `LDAP_REPLICATION_IDENTITY=prepare`와 함께 쓰지 않습니다.

## 아직 지원하지 않는 것

머신 bearer는 기본 꺼짐이며, 별도 스위치(`MACHINE_WRITE_ENABLED`, 기본 꺼짐)를 켠 경우의 단건 쓰기 10개(초기 비밀번호 설정 `setPassword` 포함)를 제외한 쓰기·비밀번호 재설정·백업은 어떤 경우에도 지원하지 않습니다. 웹 UI는 아직 서버 커서를 쓰지 않고 클라이언트 측 페이징을 유지합니다(API 소비자용).
설계 방향은 [`docs/changes/api-integration/PLAN.md`](changes/api-integration/PLAN.md)를 참고하세요.

머신 쓰기 준비 middleware는 `Idempotency-Key` 누락을 428 `idempotency_key_required`로 거부하고, 기록 주체를 검증된 issuer/client 쌍으로 분리합니다. 사람 요청의 선택적 헤더와 DN 주체는 유지합니다. 머신 쓰기 오퍼레이션 10개는 `MACHINE_WRITE_ENABLED=true`일 때만 열리고(기본 꺼짐), 인가(scope·쓰기 subtree·보호 DN·그룹 허용 목록)는 재생보다 먼저 실행됩니다.
