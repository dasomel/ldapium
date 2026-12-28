# ldapium Helm chart

`image/`의 OpenLDAP 2.6.16 서버(패치 4건 포함, #432, #539, #545, #560)를 StatefulSet으로 배포하고, 선택적으로 관리 UI(`ui/`)를 함께 배포합니다.

English | **한국어**

## 빠른 시작

로컬 chart:

```bash
# 비밀번호는 다른 사용자가 볼 수 있는 인자가 아니라 stdin으로 Helm에 전달합니다.
printf 'auth:\n  adminPassword: "%s"\n' "$(openssl rand -base64 24)" |
helm install ldap charts/ldapium \
  --set image.repository=<your-registry>/ldapium \
  -f -
```

OCI registry에서 릴리스 chart를 설치하는 경우:

```bash
printf 'auth:\n  adminPassword: "%s"\n' "$(openssl rand -base64 24)" |
helm install directory oci://ghcr.io/dasomel/charts/ldapium \
  --version 0.4.1 \
  --namespace directory --create-namespace \
  --set 'ldap.rootDN=dc=example\,dc=org' \
  -f -
```

비밀번호는 release의 관리자 Secret(`<release>-ldapium-admin`, 키 `admin-password`)에서 다시 읽습니다.

```bash
kubectl -n directory get secret directory-ldapium-admin \
  -o jsonpath='{.data.admin-password}' | base64 -d
```

기본 관리자 비밀번호는 없습니다(새 단독 이미지는 비밀번호를 생성·보존할 수 있지만, 복제는 명시적인 공유 비밀번호가 필요함). `auth.adminPassword`와 `auth.existingSecret`이 모두 없으면 실제 `helm install`은 64자 비밀번호를 한 번 생성해 `<release>-ldapium-admin` Secret(`helm.sh/resource-policy: keep`)에 저장하고 업그레이드 때 `lookup`으로 재사용합니다. `lookup`이 비는 오프라인 렌더(`helm template`, ArgoCD, `--dry-run=client`)와 새 namespace(`--create-namespace`)에서는 매 렌더마다 다른 비밀번호가 만들어져 데이터 볼륨이 잠기므로 chart가 렌더링을 중단합니다. 이때는 `auth.existingSecret`(권장) 또는 `auth.adminPassword`를 지정하십시오. 업그레이드 시 관리자 Secret이 없어도 생성하지 않고 중단합니다(원래 비밀번호를 지정).

## HA / Replication

`replicaCount > 1`이면 StatefulSet에 N개의 pod가 생성되고 multi-provider replication이 자동으로 활성화됩니다. peer 목록은 `replicaCount`와 headless Service를 기준으로 자동 구성됩니다.

```yaml
replicaCount: 3
```

replication을 강제로 켜거나 끄려면 `replication.enabled`를 명시할 수 있습니다.

> **복제 구성의 재시작·업그레이드 전에 읽으십시오.** 다른 노드에 쓰기가 들어오는 중에 한 노드가
> 재시작(장애, 업그레이드, eviction 포함)되면, 성공 응답을 받은 항목이 일부 또는 모든 노드에서 조용히
> 사라지거나([#545](https://github.com/dasomel/ldapium/issues/545)) 삭제한 항목이 되살아날 수
> 있습니다([#536](https://github.com/dasomel/ldapium/issues/536)). `contextCSN`은 모든 노드에서 같아집니다.
> 0.4.1까지는 경보가 울리지 않습니다. 0.4.1 다음 릴리스부터는 항목 **개수**가 다를 때 알리는 경보가 있지만
> (새 이미지와 chart, PrometheusRule 사용 시), 경보가 없다고 해서 노드가 일치한다는 뜻은 아닙니다. 완전한 수정은 없습니다. 0.4.0을 포함한 이전 릴리스에는 수정이 없고, 0.4.1부터는
> #545의 원인 하나만 패치했으며([한계](../../docs/changes/issue-545/CHANGE.md#limits)) #536은 다루지
> 않습니다. #545는 0.3.3에서 확인했고, #536이 0.3.3에도 있다는 것은 추정입니다.
>
> 예방: 백업을 만들어 안전한 곳에 보관하고, 쓰기(비밀번호 정책 상태를 기록하는 로그인 포함)를 멈추고,
> 노드 사이 네트워크가 정상일 때만 재시작하십시오. `helm upgrade`는 비교 없이 pod를 차례로 교체하며
> 차트에는 이를 멈추는 설정이 없으므로, rollout이 끝날 때까지 쓰기를 멈춘 뒤 모든 노드를 비교하십시오.
> 비교(main 브랜치 checkout, `python3` 필요):
> `scripts/replication-sessionlog.sh check -n <namespace> -r <release>`.
> 모든 노드에서 사라진 항목은 노드 비교로는 보이지 않으므로 백업이나 기대 목록과 대조해야 합니다.
> 스크립트 없이 비교하는 명령과 복구 방법:
> [troubleshooting.md](../../docs/troubleshooting.md#before-you-restart-a-replicated-node)(영문).

## 주요 값

| 값 | 기본값 | 설명 |
|---|---|---|
| `replicaCount` | `1` | LDAP 서버 replica 수 |
| `image.repository` | `ghcr.io/dasomel/ldapium` | 서버 이미지 |
| `image.tag` | Chart의 `version` | 이미지 tag. chart와 이미지는 같은 `vX.Y.Z` 태그로 함께 릴리스되며, OpenLDAP 버전은 `appVersion`입니다 |
| `ldap.rootDN` | `dc=example,dc=org` | LDAP base DN |
| `ldap.dbMaxSize` | `""` | → `LDAP_DB_MAX_SIZE` (`olcDbMaxSize`, 바이트). 비어 있으면 `persistence.data.size`에서 계산. 첫 bootstrap 때만 적용 |
| `ldap.maxOpenFiles` | `4096` | → `LDAP_MAX_OPEN_FILES`: slapd의 fd 상한이자 연결 테이블 크기(fd당 약 680바이트)를 결정. 올리면 `resources.limits.memory`도 함께 올리십시오 |
| `ldap.passwordHash` | `{ARGON2}` | → `LDAP_PASSWORD_HASH`. 평문 비밀번호 변경과 bootstrap 관리자 해시에 쓰는 해시 방식. 첫 bootstrap 때만 적용 |
| `ldap.uniqueAttributes` | `uid,mail` | → `LDAP_UNIQUE_ATTRIBUTES`. `unique` overlay가 강제하는 속성. 비우면 첫 bootstrap 때 overlay를 만들지 않음 |
| `ldap.passwordPolicyEnabled` | `true` | → `LDAP_PASSWORD_POLICY_ENABLED`. 기본 ppolicy entry(잠금, 이력) 생성 |
| `ldap.passwordFailureInterval` | `900` | → `LDAP_PASSWORD_FAILURE_INTERVAL` (ppolicy가 실패한 bind를 잊기까지의 시간, 초) |
| `ldap.limits.idleTimeout` / `writeTimeout` | `600` / `30` | → `LDAP_IDLE_TIMEOUT` / `LDAP_WRITE_TIMEOUT` (초). [Hardening](#hardening) 참고 |
| `ldap.limits.connMaxPending` / `connMaxPendingAuth` | `100` / `1000` | → `LDAP_CONN_MAX_PENDING` / `LDAP_CONN_MAX_PENDING_AUTH` |
| `ldap.limits.sockbufMaxIncoming` / `sockbufMaxIncomingAuth` | `262143` / `4194303` | → `LDAP_SOCKBUF_MAX_INCOMING` / `LDAP_SOCKBUF_MAX_INCOMING_AUTH` (바이트) |
| `ldap.limits.maxFilterDepth` | `20` | → `LDAP_MAX_FILTER_DEPTH` |
| `ldap.limits.pagedTotal` | `""` | → `LDAP_PAGED_TOTAL_LIMIT`, 값이 있을 때만 렌더링. 상태 없는 계약: `""` = 손대지 않음(`olcLimits` 규칙을 읽지도 바꾸지도 않음), 2147483647 이하의 양의 정수 또는 `unlimited` = 운영자 규칙 뒤에 `users size.prtotal=<값>` 규칙 정확히 하나(인증된 일반 신원도 paged search에서 `olcSizeLimit`(10000)을 넘겨 읽을 수 있음, 관리자 DN은 원래 면제), `off` = 그 규칙 제거. 켜져 있는 동안 selector `users`는 예약됩니다(다른 모양의 `users` 규칙이 있으면 기동 중단). 운영자의 DN/그룹 규칙이 우선합니다(slapd는 첫 일치 규칙만 적용). 적용·검증이 하나라도 실패하면 기동을 중단합니다. `values.schema.json`이 `1.5`, `0`, 음수, 더 큰 수를 렌더 단계에서 거부합니다. paged가 아닌 검색은 기존 상한을 유지하며, 설정하면 인증된 모든 사용자가 ACL이 허용하는 범위를 끝까지 페이징할 수 있으므로 API 클라이언트가 비관리자로 전체를 순회해야 할 때만 설정하십시오(미설정 시 `GET /api/users?limit=`는 `size_limit_exceeded`를 반환). 규칙을 없애려면 값을 비우는 것이 아니라 `off`로 설정하십시오. 이미지 README의 "Paged-search total" 참고 |
| `ldap.lastBind.enabled` / `precision` | `false` / `3600` | → `LDAP_LASTBIND_ENABLED` / `LDAP_LASTBIND_PRECISION` (`pwdLastSuccess`, entry별 갱신 최소 간격(초)). opt-in. **replication 사용 시 끄십시오**(분리 중 비밀번호 변경이 되돌려질 수 있음, [Hardening](#hardening) 참고). replication과 함께 켜면 `ldap.lastBind.allowWithReplication=true`가 없는 한 렌더링이 실패합니다. |
| `ldap.hardening.requireTls` | `false` | → `LDAP_REQUIRE_TLS`. opt-in. `tls.enabled` 필요, `metrics.enabled`와 충돌 |
| `ldap.hardening.disallowAnonBind` | `false` | → `LDAP_DISALLOW_ANON_BIND`. opt-in. `ldap.anonymousReadBase`가 설정되었거나, `ui.enabled`이면서 `ui.ldap.userSearchFilter`가 비어 있지 않으면 chart가 실패 |
| `ldap.hardening.requireAuthc` | `false` | → `LDAP_REQUIRE_AUTHC`. opt-in. `disallowAnonBind`와 동일한 guard |
| `tls.ecName` | `""` | → `LDAP_TLS_EC_NAME`, 비어 있지 않을 때만 설정. 곡선을 하나로 고정하면 해당 곡선을 지원하지 않는 클라이언트(X25519/P-256 전용)가 끊길 수 있음 |
| `ldap.modules.*` | [Overlay modules](#overlay-modules) 참고 | → `LDAP_PPM_*`, `LDAP_DEREF_ENABLED`, `LDAP_CONSTRAINT_*`, `LDAP_NESTGROUP_ENABLED`, `LDAP_DYNLIST_ENABLED`, `LDAP_SSSVLV_MAIN_ENABLED`, `LDAP_OTP_ENABLED` |
| `networkPolicy.enabled` | `false` | 서버 pod용 NetworkPolicy 생성. [Hardening](#hardening) 참고 |
| `networkPolicy.ingressFrom` | `[{podSelector: {}}]` | 389/636 접근을 허용할 NetworkPolicy `from` peer 원문 (기본값: 같은 namespace). 비어 있으면 안 됨: `from: []`은 전체 허용을 의미하므로 chart가 렌더링 대신 실패함 |
| `networkPolicy.monitoringNamespaceSelector` | `kubernetes.io/metadata.name: monitoring` | 9330 포트 scrape를 허용할 namespace (`metrics.enabled`일 때만) |
| `auth.adminPassword` | `""` | 관리자 비밀번호(chart가 만드는 Secret). 오프라인 렌더에서는 `existingSecret`이 없으면 필수, 실제 install에서 비우면 생성 후 유지 |
| `auth.existingSecret` | `""` | 기존 Secret에서 비밀번호 사용 (key 기본값 `auth.existingSecretKey=admin-password`) |
| `tls.enabled` | `false` | 636 포트에서 LDAPS를 제공하고 replication을 `ldaps://`로 전환. [TLS](#tls) 참고 |
| `tls.existingSecret` | `""` | `tls.crt`/`tls.key`(선택 `ca.crt`)가 든 Secret, `/etc/openldap/tls`에 마운트 |
| `backup.enabled` | `false` | backup CronJob 활성화 |
| `ui.enabled` | `false` | 관리 UI 활성화 |
| `ui.basePath` | `""` | → `UI_BASE_PATH`. 공유 ingress에서 UI/API를 제공할 경로(예: `/ldapium`). 빈 값은 origin 루트. 프록시는 접두사를 제거하지 않고 전달해야 하며, 쿠키와 probe 경로도 접두사를 따릅니다. 모든 `ui.ingress` 경로와 SSO redirect URI에 접두사를 포함하십시오. 형식과 검증 규칙은 [영문 설정 표](README.md#values) 참고 |
| `ui.ldap.userSearchFilter` | `(uid=%s)` | → `LDAP_USER_SEARCH_FILTER`. 비우면 전체 DN 로그인만 가능 |
| `ui.machineAuth.enabled` | `false` | machine bearer 인증(Keycloak 서비스 클라이언트용, 읽기 전용 HTTP API) opt-in. 끄면 아무것도 렌더링하지 않음. 켜면 `ui.trustedProxies=private`(기본값)은 거부됩니다 |
| `ui.sso.enabled` | `false` | Keycloak OIDC SSO 활성화 |

전체 값은 `values.yaml`에서 확인하십시오.

### 복제 세션 로그 (#524)

새 클러스터는 syncprov 세션 로그를 만들지 않습니다. 0.3.3까지의 릴리스로 만든 멀티 프로바이더 클러스터는
반드시 `scripts/replication-sessionlog.sh`로 전환하십시오([안내](../../docs/upgrading.md#replication-session-log-524)).
업그레이드만으로는 바뀌지 않습니다. `replication.sessionlog`(기본 미설정 = 0)와
`replication.sessionlogPeerCheck`(기본 `true`)는 노드가 overlay를 **만들 때만** 적용됩니다. 복제가 별도
bind DN/비밀번호를 `ldap://`로 쓰면 `replication.sessionlog: 0`을 명시해야 새 pod가 시작합니다.
세션 로그를 쓰면 따라잡는 중인 provider가 받은 삭제가 peer에 남을 수 있습니다([#545 한계](../../docs/changes/issue-545/CHANGE.md#limits)).
새 pod가 시작을 거부하면 `helm upgrade`나 rolling restart를 하지 말고
[이 절차](../../docs/upgrading.md#a-node-that-refuses-to-start)를 따르십시오.

### 시계 경보 (#541)

`LDAPiumClockBehindContextCSN`(critical, 복제 설치에서 `metrics.prometheusRule.enabled`)는 provider가 가진 최신
`contextCSN`이 그 pod의 시계보다 `replicationClockBehindThreshold`초(기본 5) 넘게 앞선 적이
`replicationClockBehindWindow`(기본 15m) 안에 있으면 울립니다. 그 상태에서 받은 쓰기는 다른 노드에서 유실될 수
있습니다. 쓰기를 멈추고, 노드를 재시작하지 말고, 비교하십시오([대응과 놓치는 경우](../../docs/troubleshooting.md#a-clock-was-set-back)).
0.4.1 다음 릴리스의 이미지가 필요합니다.

### 시계 가드 (#541)

노드의 시계가 자기 최신 변경(또는 바꾸려는 항목의 마지막 변경)보다 뒤처진 동안에는, 다른 노드가 무시할 쓰기를
busy(LDAP 51)로 거부합니다. 시계가 앞섰던 시간만큼 계속될 수 있습니다. `replication.clockGuard`
(기본 미설정 = 이미지 기본값 `true`) → `LDAP_REPLICATION_CLOCK_GUARD`. `false`면 그 쓰기를 다시 받고, 다른
노드에서 유실될 수 있습니다. standalone에는 렌더링하지 않습니다. 0.4.1 다음 릴리스의 이미지가 필요합니다
([거부의 의미와 대응](../../docs/troubleshooting.md#a-clock-was-set-back)). 모든 유실을 막지는 않습니다.

## TLS

`tls.enabled=true`이면 `tls.existingSecret`을 `/etc/openldap/tls`에 마운트하고 636 포트에 LDAPS 리스너를 추가하며, replication 설치에서는 모든 `olcSyncrepl` provider를 `ldaps://`로 전환합니다. 이미지는 `LDAPTLS_REQCERT=demand`를 설정하므로 설정된 CA로 검증되지 않는 인증서는 평문으로 되돌아가지 않고 연결이 실패합니다. TLS가 켜져 있으면 `olcTLSProtocolMin: 3.3`(TLS 1.2)이 항상 설정되며 값으로 바꿀 수 없습니다.

Secret 키: `tls.crt`(필수), `tls.key`(필수), `ca.crt`(`tls.caFile`을 설정할 때). 인증서는 Service 이름(`<release>-ldapium.<ns>.svc.<clusterDomain>`)과 syncrepl이 쓰는 pod별 headless 이름(`*.<release>-ldapium-headless.<ns>.svc.<clusterDomain>`)을 모두 포함해야 합니다.

`slapd`는 키를 시작 시 한 번만 읽으므로 인증서 갱신은 Secret 갱신 후 `kubectl -n <ns> rollout restart statefulset/<fullname>`까지 두 단계입니다. `replicaCount > 1`이면 PodDisruptionBudget 아래 순차 재시작이라 LDAPS가 계속 응답하고, 단일 replica는 pod 재시작 시간만큼 중단됩니다. **CA**를 교체할 때는 옛 CA와 새 CA를 함께 담은 `ca.crt`로 재시작, 새 CA로 발급한 leaf로 재시작, 옛 CA 제거의 세 단계를 거치십시오. 한 번에 바꾸면 이미 재시작한 pod의 인증서를 아직 재시작하지 않은 pod가 신뢰하지 않아 replication이 끊깁니다.

## 실제 운영 시 주의사항

- `helm upgrade --reuse-values`는 새 chart default를 자동으로 가져오지 않습니다.
- `--set`에서 DN 안의 쉼표는 값 구분자로 처리될 수 있으므로 DN은 values 파일로 관리하는 것이 안전합니다.
- replication은 backup이 아닙니다. 별도의 backup 기능을 활성화하십시오.
- TLS 설정은 렌더링뿐 아니라 실제 클러스터에서 end-to-end 동작을 확인해야 합니다.

## 설치 검증

```bash
helm test <release> --namespace <namespace> --logs
```

테스트는 다음을 확인합니다. 관리자로 bind한 root DSE 검색, 관리자 bind, root DN 존재, OU/사용자/그룹 생성 후 삭제, 테스트 사용자의 `memberOf` 생성(memberof overlay 로드 여부), 중복 `uid`와 중복 `mail`이 각각 constraint violation으로 거부되고 기준 entry가 유지되는지(unique overlay 로드 여부), 복제 환경에서 모든 peer에 entry가 도달하는지. 쓰기 검사는 `ou=helm-test,<rootDN>`을 만들었다가 지우며, 이전 실행의 잔재가 있으면 먼저 삭제합니다. 쓰기를 원치 않으면 `--set tests.write=false`로 읽기 전용 검사만 실행하십시오. `tests.timeoutSeconds`(기본 `60`)는 각 대기(서버 응답, peer별 복제 수렴)의 한도이며, `tls.enabled`이면 테스트 pod는 `ldaps://`로 접속합니다. 실패한 테스트 pod는 로그가 곧 리포트이므로 삭제되지 않습니다.

## Hardening

**Group A, 기본 활성.** `ldap.limits.*`는 항상 렌더링되며, 이미지는 이 값들을 **매** 시작 시 `cn=config`에 반영하므로 values 변경이나 chart 업그레이드는 다음 pod 재시작 때 적용됩니다. `ldap.passwordFailureInterval`은 다릅니다. 첫 bootstrap 때만 기본 ppolicy entry에 기록되므로, 이후 변경하려면 `pwdFailureCountInterval`을 `ldapmodify`로 수정하거나 새 볼륨을 사용해야 합니다. 업그레이드하면 기존 설치본의 wire 동작이 바뀝니다. 600초 넘게 유휴 상태인 연결은 닫히고(health check를 하지 않는 pooled client는 요청 한 건이 실패할 수 있음), 20단계를 넘게 중첩된 filter는 거부됩니다. `connMaxPending*`와 `sockbufMaxIncoming*`는 slapd의 컴파일 기본값을 명시적으로 고정할 뿐 새로 제한을 거는 것이 아닙니다. opt-in을 끄면 이미지가 쓴 값과 정확히 같을 때만 `cn=config`에서 제거하고, 운영자가 `ldapmodify`로 넣은 값은 그대로 둡니다. `ldap.lastBind.*`는 opt-in(`false`)입니다. 활성화하면 bind 성공 시 entry별로 `ldap.lastBind.precision`초에 최대 한 번 `pwdLastSuccess`를 갱신하며, 이 쓰기는 replication됩니다. **경고:** multi-provider 배포에서는 lastBind를 끄십시오. 관찰된 1회 실행(반복 검증 없음)에서, 네트워크 분리 중 한 노드의 bind가 더 최신 `entryCSN`으로 `pwdLastSuccess`를 기록했고, 재연결 후 last-write-wins가 다른 노드의 비밀번호 변경을 되돌렸습니다(새 비밀번호는 실패하고 옛 비밀번호가 두 노드 모두에서 통과). 분리 중 다른 노드에서 한 비밀번호 변경과 잠금이 취소될 수 있습니다. replication이 켜져 있으면 `ldap.lastBind.allowWithReplication=true`가 없는 한 chart 렌더링이 실패합니다. `tls.ecName`은 기본적으로 설정되지 않습니다. 곡선을 하나(예: `secp384r1`)로 고정하면 X25519나 P-256만 제공하는 클라이언트가 끊길 수 있습니다.

**Group B, opt-in, 정상 동작하던 클라이언트를 깨뜨릴 수 있음.** 모두 기본값은 `false`입니다.

| Flag | 영향 |
|---|---|
| `ldap.hardening.requireTls` | chart의 metrics exporter sidecar를 포함해 평문 `ldap://` 클라이언트 전부. `tls.enabled=true`가 아니면 chart 렌더링이 실패하고, `metrics.enabled=true`일 때도 실패합니다. backup CronJob, `helm test` pod, UI 기본 URL은 `tls.enabled`이면 이미 `ldaps://`로 전환됩니다. |
| `ldap.hardening.disallowAnonBind` / `requireAuthc` | SSSD, Keycloak federation, UI의 bare-uid 로그인(`ui.ldap.userSearchFilter`)이 의존하는 익명 uid-to-DN 조회. 둘 중 하나를 `ldap.anonymousReadBase`와 함께 설정하거나, `ui.enabled`이면서 `ui.ldap.userSearchFilter`가 비어 있지 않으면 chart 렌더링이 실패합니다(전체 DN 로그인을 쓰려면 `""`로 설정). 해당 클라이언트를 bind DN 방식으로 옮기는 일은 사용자 책임입니다. |

`requireTls`를 쓰면 UI도 TLS 연결이 필요합니다. `ui.ldap.url`을 비워 두면 자동으로 `ldaps://`가 사용됩니다(`tls.enabled`가 필수이므로). `ui.ldap.url`을 평문 `ldap://` URL로 지정했다면 `ui.ldap.startTLS=true`(CA가 private이면 `ui.ldap.tlsCACert`도)를 설정해야 하며, 그러지 않으면 chart 렌더링이 거부됩니다. `ui/README.md`(`LDAP_START_TLS`)를 참고하십시오.

**NetworkPolicy.** `networkPolicy.enabled=true`는 서버 pod를 선택하므로 해당 pod에 대해 ingress default-deny가 적용됩니다. 허용 대상은 다음과 같습니다. `networkPolicy.ingressFrom`에서 오는 389/636(기본값: release namespace의 모든 pod), chart 자체의 서버 pod(replication), `ui.enabled`일 때 UI pod, `backup.enabled`일 때 backup pod, `metrics.enabled`일 때 `networkPolicy.monitoringNamespaceSelector`에서 오는 9330. egress는 제한하지 않습니다. CNI가 NetworkPolicy를 적용하지 않는 클러스터에서는 효과가 없습니다. `ingressFrom`을 좁힌다면 LDAP 클라이언트(SSSD gateway, Keycloak)가 있는 namespace를 모두 나열하십시오.

## Rollback / downgrade

구버전 이미지는 신버전이 `cn=config`에 쓴 속성을 **무시하지 않습니다**. `ldap.modules.ppmEnabled=true`(기본)이면 업그레이드된 볼륨에 `olcPPolicyCheckModule: /usr/lib/openldap/ppm.so`가 남고(`nestgroup` 활성 시 `nestgroup.la`도), `ppm.so`가 없는 구버전 이미지는 slapd가 시작하지 못합니다(config 로드 시 `lt_dlopen ... file not found`, crash loop). 이 모듈들이 없는 이미지로 롤백하기 전에 `ldap.modules.ppmEnabled=false`(및 켠 opt-in 모듈 전부 `false`)로 **신버전 이미지에서 한 번 재시작**해 reconcile이 배선을 제거하게 한 뒤 롤백하십시오. 실제로 확인: reconcile이 ppolicy overlay의 `olcPPolicyCheckModule`과 기본 policy의 `pwdUseCheckModule`/`pwdCheckModuleArg`를 제거했고, 이후 구버전 이미지가 같은 볼륨에서 정상 기동했습니다.

## Overlay modules

`ldap.modules.*`는 이미지 env 변수에 일대일로 대응합니다. 값을 바꾸면 다음 재시작 때 `cn=config`가 변경됩니다.

| 값 | 기본값 | Env | 용도 |
|---|---|---|---|
| `ppmEnabled` / `ppmMinClasses` | `true` / `1` | `LDAP_PPM_ENABLED` / `LDAP_PPM_MIN_CLASSES` | 비밀번호 품질 검사. 더 많은 문자 종류를 요구하려면 `ppmMinClasses`를 올립니다. ppm은 ASCII 문자 종류만 세므로 `ppmMinClasses` > 1이면 한글만으로 된 암호문은 거부됩니다. chart는 env를 항상 설정하므로 값이 매 시작 시 기본 policy에 다시 적용됩니다(offline 쓰기, 노드별, replication 안 됨). 다운그레이드 전에 `ppmEnabled=false`가 필요합니다(아래 참고). |
| `derefEnabled` | `true` | `LDAP_DEREF_ENABLED` | 클라이언트가 참조된 entry(group member)를 한 번의 search로 가져오게 합니다. |
| `constraintEnabled` / `constraintMailRegex` | `true` / `^[^@[:space:]]+@[^@[:space:]]+$` | `LDAP_CONSTRAINT_ENABLED` / `LDAP_CONSTRAINT_MAIL_REGEX` | 쓰기 시 형식이 잘못된 `mail`을 거부합니다. |
| `nestgroupEnabled` | `false` | `LDAP_NESTGROUP_ENABLED` | 중첩 group 확장. memberof와 상호작용하므로 사용 전에 `memberOf` 결과를 확인하십시오. |
| `dynlistEnabled` | `false` | `LDAP_DYNLIST_ENABLED` | 동적 group: `groupOfURLs` 구성원을 search 시점에 계산합니다. replication이 켜져 있으면 렌더링이 실패합니다(계산된 값이 syncrepl 스트림에 들어감). |
| `sssvlvMainEnabled` | `false` | `LDAP_SSSVLV_MAIN_ENABLED` | Server-side sort / virtual list view. 정렬 search마다 메모리를 사용하므로 필요한 클라이언트가 있을 때만 활성화하십시오. |
| `otpEnabled` | `false` | `LDAP_OTP_ENABLED` | OTP overlay. 해당 schema와 사용자별 OTP 데이터를 미리 준비해야 합니다. |

## Keycloak SSO

`ui.sso.enabled=true`이면 UI는 Keycloak OIDC authorization-code + PKCE 흐름을 사용합니다. 별도 confidential client secret과 LDAP service account를 사용하며 관리자 비밀번호를 재사용하지 않습니다.

예시는 영문 `README.md`와 `values.yaml`의 최신 설정을 기준으로 사용하십시오.
