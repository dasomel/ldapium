# 변경 기록

이 문서는 ldapium의 주요 변경 사항을 한국어로 정리합니다. 형식은 [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/)를 따르고 버전은 Semantic Versioning을 사용합니다.

English | **한국어**

하나의 Git tag `vX.Y.Z`가 Helm chart와 두 컨테이너 이미지를 같은 버전으로 배포합니다. `appVersion`은 빌드에 포함되는 OpenLDAP 버전을 의미합니다.

## [Unreleased]

### 추가

- 알림 `LDAPiumClockBehindContextCSN`(critical, 복제 설치, `metrics.prometheusRule.enabled`): provider가 자기
  시계보다 앞선 `contextCSN`을 가지고 있을 때 알립니다(시계를 뒤로 돌림, 빠른 시계의 교정, 빠른 peer).
  그 상태에서 받은 쓰기는 다른 노드에서 유실될 수 있습니다. 새 이미지와 새 chart가 모두 필요하며,
  상태만 알립니다. #541은 열려 있습니다([대응](docs/troubleshooting.md#a-clock-was-set-back)).
- 이미지의 metrics exporter가 `openldap_replication_csn_ahead_seconds`를 내보냅니다. `openldap_exporter`에
  세 번째 패치를 적용합니다.
- 알림 `LDAPiumReplicationEntryCountDivergence`(복제 설치, `metrics.prometheusRule.enabled`):
  provider들의 `contextCSN`은 같은데 항목 수가 다를 때 알립니다. 새 이미지와 새 chart가 모두
  필요합니다. 개수만 비교하며 불일치를 막지는 않습니다
  ([#536](https://github.com/dasomel/ldapium/issues/536),
  [놓치는 경우](docs/troubleshooting.md#replication)).
- 이미지의 metrics exporter가 `openldap_mdb_entries{context}`를 내보냅니다.
  `openldap_exporter` v2.9.32에 패치를 적용합니다.

### 수정

- multi-provider 노드에서 다른 consumer의 refresh를 기다린 적이 있는 복제 consumer가 나중에 두 번
  시작되면 slapd가 SIGSEGV(exit 139)로 비정상 종료할 수 있었습니다. 이미지에
  `image/patches/openldap-2.6.16-refresh-paused.patch`를 추가로 적용합니다. 새 이미지가 필요합니다.
  재현은 스크립트로 만든 peer와 재시도 1초 설정에서 했고, 실제 slapd peer로는 재현하지 못했습니다
  ([#566](https://github.com/dasomel/ldapium/issues/566),
  [대응](docs/troubleshooting.md#replication)).
- 새 클러스터에서 serverID 1 노드가 `contextCSN`을 저장하기 전까지는 metrics exporter에 이 노드의
  `openldap_monitor_replication`과 `openldap_replication_delta`가 없어 복제 알림이 평가할 값이
  없었습니다. 이제 이미지의 exporter는 값으로 필터링하지 않고 읽습니다(두 번째 패치). 새 이미지가
  필요합니다. 그 결과 `LDAPiumReplicationPeerMissing`은 첫 쓰기 전에도 serverID 1에 대해 발생할 수
  있습니다([#519](https://github.com/dasomel/ldapium/issues/519)).

### 변경

- **호환되지 않는 변경: 다중 제공자 클러스터는 시계가 뒤처진 동안 쓰기를 거부합니다**
  ([#541](https://github.com/dasomel/ldapium/issues/541)). 다른 노드가 무시해 성공 응답 후 유실되던
  쓰기가 이제 결과 51(busy)을 받고 아무것도 바뀌지 않습니다. 시계가 앞섰던 시간만큼 계속될 수 있습니다.
  한 시간 앞섰다면 약 한 시간이며, 그동안 해당 항목의 잠긴 계정은 그 노드에서 잠금을 풀 수 없습니다.
  `LDAP_REPLICATION_CLOCK_GUARD=false`(차트 `replication.clockGuard`)면 유실을 포함한 이전 동작으로
  돌아갑니다. 이미지에는 패치 `image/patches/openldap-2.6.16-clock-guard.patch`가 포함됩니다.
  문제를 완화할 뿐 끝내지는 않습니다. 이전 이미지 노드, 오프라인 도구, 아직 받지 못한 변경, 비정상 종료 후 peer 없이
  쓰는 노드는 막지 못합니다. 단독 서버는 영향이 없습니다([대응](docs/troubleshooting.md#writes-are-refused-with-busy-51)).
- UI와 API는 busy 상태의 디렉터리에 500 대신 503 `directory_busy`(재시도 가능)로 응답합니다.
- **호환되지 않는 변경: 서버가 LDAP 트랜잭션을 거부합니다**
  ([#560](https://github.com/dasomel/ldapium/issues/560)). RFC 5805 트랜잭션 안에서 보낸 변경(예:
  `ldapmodify -E txn=commit`)은 이제 결과 코드 53을 받고 아무것도 바뀌지 않습니다. 단독 구성과 기존
  볼륨에도 적용됩니다. 트랜잭션 없이 일반 변경을 보내십시오. 이전에는 실패한 트랜잭션의 변경이 다른
  노드에 남았고, 단독 서버에서도 그룹 참조가 지워지거나 바뀔 수 있었습니다. root DSE에는 트랜잭션
  연산이 더 이상 표시되지 않습니다. 이미지에는 네 번째 패치
  `image/patches/openldap-2.6.16-no-transactions.patch`가 포함됩니다. 이전 이미지를 쓰는 노드는 여전히
  트랜잭션을 받습니다. 이미 손상된 데이터는 복구하지 않습니다. **트랜잭션을 썼을 수 있다면 업그레이드
  전에 손상 여부를 확인하십시오.** 노드를 교체하면 마지막 정상 사본이 사라질 수 있습니다
  ([절차](docs/troubleshooting.md#ldap-transactions)).

## [0.4.1] — 2026-12-28

0.4.0의 데이터 안전 및 보안 업데이트이며 새 설정은 없습니다. `appVersion`은 `2.6.16` 그대로입니다.

- **0.4.0에서:** 다중 제공자 클러스터는 업그레이드하는 동안 계속 쓰기를 멈추고 전후로 노드를 비교합니다.
  0.4.0 노드는 아직 보호되지 않기 때문입니다([절차](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/upgrading.md#040--041)). 단독 구성은 할 일이 없습니다.
- **0.3.3 이하에서:** [0.4.0의 조치](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/upgrading.md#033--040)가 필요합니다.

### 알려진 문제

- 다중 제공자 클러스터: 다른 노드에 쓰는 동안 노드를 재시작하면(드물게는 재시작 없이 동시 쓰기가 많을 때도) 삭제한 항목이 여전히 되살아날 수 있고
  ([#536](https://github.com/dasomel/ldapium/issues/536)), 항목이 여전히 사라질 수 있습니다
  ([#545](https://github.com/dasomel/ldapium/issues/545). 원인 하나만 수정, 아래 참고). 이때도 `contextCSN`은 같고 경보가 울리지 않습니다.
  [재시작 전 절차](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/troubleshooting.md#before-you-restart-a-replicated-node)를 따르십시오.
- 세션 로그를 쓰면 따라잡는 중인 노드의 삭제가 peer에 전달되지 않을 수 있습니다
  ([#557](https://github.com/dasomel/ldapium/issues/557)). 세션 로그를 제거하십시오
  ([안내](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/upgrading.md#replication-session-log-524)).
- 시작 중인 slapd를 멈추면 비정상 종료할 수 있습니다. 알려진 데이터 손실은 없습니다
  ([#554](https://github.com/dasomel/ldapium/issues/554)).
- multi-provider 노드가 peer들이 다시 연결하는 동안 exit code 139로 비정상 종료할 수 있습니다.
  Kubernetes가 다시 시작합니다. 릴리스 뒤에 발견했고 다음 릴리스에서 고칩니다
  ([#566](https://github.com/dasomel/ldapium/issues/566)).
- 다중 제공자 클러스터(이전 릴리스에도 해당):
  - 어느 노드든 시계가 뒤로 가면(앞서 있던 시계를 교정한 경우 포함) 이후 쓰기가 다른 노드에서 빠질 수
    있고 `contextCSN`은 같게 보이며, 재시작하면 쓰기를 받은 노드에서도 삭제될 수 있습니다
    ([#541](https://github.com/dasomel/ldapium/issues/541)). 시계는 뒤로 건너뛰지 않도록 slew로만
    맞추십시오. 건너뛴 뒤에는 쓰기를 멈추고, 노드를 재시작하지 말고, 노드를 비교하십시오.
  - 노드 재시작 중 하위 항목이 많은 상위 항목의 이름을 바꾸면 일부 노드에서 하위 항목이 빠질 수
    있습니다([#542](https://github.com/dasomel/ldapium/issues/542)). 피하고, 이후 노드를 비교하십시오.
  - 멈췄던(frozen) 노드가 변경을 더 받지 못할 수 있습니다([#546](https://github.com/dasomel/ldapium/issues/546)).
  - 같은 항목을 두 노드에서 동시에 삭제하고 수정하면 노드가 서로 달라질 수 있습니다
    ([#548](https://github.com/dasomel/ldapium/issues/548)).
  - 복제 identity가 `admin`(기본) 또는 `prepare`일 때, 큰따옴표가 든 admin 또는 복제 비밀번호는 잘못
    기록됩니다. 큰따옴표가 없는 비밀번호를 쓰십시오.

### 수정

- **아직 따라잡는 중인 노드가 보내지 않은 항목까지 최신이라고 peer에게 알리지 않습니다**(#545의 성공
  응답을 받은 항목이 조용히 사라지는 원인 중 하나이며, #545는 계속 열려 있습니다). 이미지에 세 번째 패치
  `image/patches/openldap-2.6.16-catch-up-claim.patch`를 포함합니다. 모든 노드에 새 이미지가 필요하고,
  업그레이드 중에는 여전히 패치 전 노드가 돌고 있으므로 [이전과 같이](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/troubleshooting.md#before-you-restart-a-replicated-node)
  쓰기를 멈추고 노드를 비교하십시오. 이미 사라진 항목은 복구되지 않고, 오래된 volume에서 복원한 노드는
  여전히 항목이 빠질 수 있으며, 삭제한 항목은 여전히 되살아날 수 있고(#536) 두 경우에는 이전에 되살아나지
  않던 항목도 되살아납니다. 크기 제한이 있는 consumer는 error 4를 받을 수 있습니다. 전체 한계:
  [변경 기록](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/changes/issue-545/CHANGE.md#limits). 디스크와 wire 형식은 바뀌지 않습니다.
- 다중 제공자 클러스터에서 새로 만들거나 다시 만든 노드가 첫 복사를 마치고도 로그 없이 닫힌 채로 남아,
  컨테이너를 재시작해야 열리는 경우가 있었습니다(#552). 임시 slapd를 시작한 지 몇 밀리초 안에 보낸 종료
  신호가 사라지는 것이 원인입니다. 0.4.0이 해당합니다([조치 방법](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/troubleshooting.md#an-unfinished-first-synchronisation)).
  0.3.3에서는 seed 파일이 있는 컨테이너를 최초 시작 중 그 순간에 멈추면 강제 종료된 뒤 다시 시작되지 않을 수 있었습니다.

### Security

- 두 이미지와 SSSD e2e 클라이언트의 Debian `trixie-slim` 베이스를 `faa19aa`로 다시 고정했습니다.
  glibc(CVE-2026-136270), zstd(CVE-2026-124851), shadow(CVE-2026-150246)의 수정이 들어 있습니다.
  ldapium에서 악용할 수 있는 경로는 알려진 것이 없습니다(#515).
- 의존성과 베이스 이미지의 보안 업데이트는 더 이상 7일을 기다리지 않습니다
  ([정책](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/dependency-policy.md#cooling-window)).

## [0.4.0] — 2026-12-27

보안 및 데이터 안전 릴리스입니다. **0.3.3에서 올릴 때는 조치가 필요하며**, 0.x 단계이므로 아래에
적은 일부 동작이 바뀝니다. `appVersion`은 `2.6.16` 그대로입니다.

### 업그레이드 시 필요한 조치

0.3.3에서 올릴 때의 요약([전체 절차](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/upgrading.md#033--040)):

1. 백업하고 검증합니다.
2. 멀티 프로바이더: 쓰기를 멈추고 모든 노드의 항목을 비교합니다(#545, #536, #534). 5번이
   끝날 때까지 쓰기를 멈춘 상태로 둡니다.
3. 멀티 프로바이더: 업그레이드 **전에** 세션 로그를 끕니다(#524, 아래).
4. replication identity가 `prepare`나 `dedicated`이면 6번을 지금 먼저 하고, 예상하지 않은
   `authzTo`/`authzFrom` 값을 삭제합니다. 둘 다 노드가 재시작되기 전에 끝냅니다.
5. 업그레이드한 뒤 노드를 다시 비교합니다.
6. 단일 노드를 포함한 모든 기존 볼륨: 모든 노드에서
   [본인 수정 ACL 규칙](https://github.com/dasomel/ldapium/blob/v0.4.0/image/README.md#access-control-acl)을 교체하고 저장된 값을 확인합니다(아래
   Security). 교체하지 않으면 이전 권한이 그대로 남습니다.
7. 백업·증적 파일은 이제 소유자 전용입니다. 다른 사용자로 읽는 작업이 있는지 확인하십시오.

세부 사항:

- **멀티 프로바이더 복제의 데이터 유실(#524): 기존 클러스터는 모두 전환해야 합니다.** 0.3.3까지의
  릴리스가 만든 syncprov 세션 로그가 있으면, 내려가 있던 프로바이더가 변경 사항을 영구히 놓칠 수 있고
  `contextCSN`은 같아 경보가 울리지 않습니다. 업그레이드해도 저장된 설정은 바뀌지 않으므로
  **업그레이드 전에** `v0.4.0`
  checkout의 `scripts/replication-sessionlog.sh`를 실행하고, 어떤 노드든 재시작하기 전에 끝내십시오
  ([안내](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/upgrading.md#replication-session-log-524)). 단일 replica 설치는 영향이 없습니다.
- 새 클러스터는 세션 로그를 만들지 않습니다. `LDAP_REPLICATION_SESSIONLOG`(차트
  `replication.sessionlog`), `LDAP_REPLICATION_SESSIONLOG_PEER_CHECK`, `_WAIT`가 추가됩니다. 새로
  만들거나 재구축하거나 추가한 노드는 peer의 설정을 따르며, 안전하게 물어볼 수 없으면 시작을 거부할 수
  있습니다.
- peer끼리 세션 로그 설정이 다르면 새 overlay 생성을 거부합니다. 이 조회는 admin 비밀번호를 peer에
  보냅니다(`ldaps://`에서는 `dedicated` identity도 해당). 저장된 설정이 peer와 다르면 시작할 때
  `MIXED` 경고를 남기지만, 복제가 이미 그 비밀번호로 bind하는 구성에서만 그렇습니다. 그 밖에는
  `scripts/replication-sessionlog.sh status`를 사용하십시오.
- 시작을 거부한 노드는 다른 노드를 재시작하지 않고 복구합니다
  ([안내](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/upgrading.md#a-node-that-refuses-to-start)). 이때는 단순 `helm upgrade`를 쓰지 마십시오.
- **serverID 1은 peer가 증명되지 않으면 디렉터리를 만들지 않습니다(#528).** 이전에는 빈 볼륨에서 응답하지
  않는 peer를 "디렉터리 없음"으로 읽었고, 새 트리가 모든 노드의 정상 항목을 삭제했습니다. 이제 데이터가 있는
  peer에는 합류하고, 모든 peer가 비어 있음이 증명될 때만 생성하며, 그 밖에는 대기합니다(정상 상태이지만
  디렉터리 없음). **새 클러스터는 마지막 노드가 시작한 뒤에야 사용할 수 있습니다.** peer를 시작할 수 없는 새
  클러스터는 `touch /var/lib/openldap/run/confirm-new-cluster`로 한 번 확인합니다
  ([안내](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/upgrading.md#serverid-1-waits-for-its-peers-before-creating-a-directory-528)).
  `helm test`는 모든 replica에서 base DN을 기다립니다.
- **설정 볼륨을 잃어도 데이터베이스를 삭제하지 않습니다(#528).** 이전에는 부트스트랩이 실패하면 직접 만들지
  않은 데이터 디렉터리까지 삭제했습니다. 이제 standalone과 serverID 1은 이런 시작을 거부하고
  ([복구](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/troubleshooting.md#a-database-without-its-configuration)), 강제 종료된 부트스트랩은 정리 후
  다시 시도합니다. 파일은 있지만 `data.mdb`가 없는 데이터베이스 디렉터리는 사용하지 않고 거부하며
  파일 이름을 알려 줍니다.
- peer를 기다리던 노드는 부트스트랩·seed 중에도 liveness가 유지되고(`LDAP_BOOTSTRAP_HEALTH_SECONDS`,
  기본 3600), 디렉터리에 대한 익명 작업과 `cn=config` 쓰기를 거부하며, 동일한 연결 제한을 적용합니다. 비ASCII root DN도
  replication에서 동작합니다.
- **새 노드나 재구축한 노드는 첫 복사가 끝날 때까지 닫혀 있습니다(#534).** 이전에는 데이터를 받는 중에도
  클라이언트와 peer에 응답해, 중지나 강제 종료 뒤를 포함하여 peer가 정상 항목을 삭제할 수 있었습니다. 이제 복사가
  완전함이 확인될 때까지 클라이언트 작업을 받지 않고 복제 공급도 하지 않으며, 열리려면 목록의 모든 peer가
  응답해야 합니다. multi-provider 클러스터를 업그레이드하기 전에 모든 노드의 DN 목록을 비교하십시오
  ([안내](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/upgrading.md#a-nodes-first-copy-of-the-data-runs-closed-534)). 오프라인으로 적재한 데이터는
  `echo done > .first-sync`로 표시해야 합니다.

### 알려진 문제

- 멀티 프로바이더 클러스터: 다른 노드에 쓰기가 들어오는 중에 노드를 재시작하면 성공한 항목이
  조용히 사라지거나([#545](https://github.com/dasomel/ldapium/issues/545)) 삭제한 항목이 되살아날 수
  있습니다([#536](https://github.com/dasomel/ldapium/issues/536)). `contextCSN`은 같고 경보도 없습니다.
  아직 수정되지 않았습니다(#545는 0.3.3에서 확인, #536의 0.3.3 해당은 추정).
  [재시작 전 확인 사항](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/troubleshooting.md#before-you-restart-a-replicated-node)을 보십시오.
- 멀티 프로바이더 클러스터, 부하 시험에서 발견했고 수정되지 않았습니다. 복제 consumer가
  `LDAP_WRITE_TIMEOUT`보다 오래 읽지 않으면(멈췄거나 CPU가 부족한 노드) 해당 노드나 provider를
  재시작할 때까지 변경을 받지 못할 수 있습니다([#546](https://github.com/dasomel/ldapium/issues/546)).
  한 노드에서 항목을 삭제하는 동시에 다른 노드에서 같은 항목을 바꾸면 노드 간 내용이 영구히 달라질 수
  있습니다([#548](https://github.com/dasomel/ldapium/issues/548)).
- replication identity가 `admin`(기본값)이나 `prepare`인 멀티 프로바이더 클러스터: 관리자 비밀번호나 복제
  비밀번호에 큰따옴표(`"`)가 있으면 복제 설정에 잘못 기록되어, 노드가 복사본을 받지 못하거나 시작하지 않습니다. `"`가 없는 비밀번호를
  사용하십시오. 0.3.3도 같습니다.

### Security

- 사용자가 자기 `authzTo`, `authzFrom`을 더 이상 쓸 수 없습니다. 이 값은 replication identity가
  `prepare`나 `dedicated`인 노드의 시작도 막았습니다. **업그레이드:** 모든 노드에서 ACL 규칙(아래 POSIX 속성과 같은 규칙)을
  교체하고 저장된 값을 확인하십시오([안내](https://github.com/dasomel/ldapium/blob/v0.4.0/image/README.md#stored-authzto--authzfrom-values)).
- `mail`, `gecos` 등 프로필 속성은 설계상 계속 본인이 쓸 수 있습니다. 애플리케이션은 이 값을 인가 판단에
  사용하면 안 됩니다.
- 로그나 accesslog에 UTF-8이 아닌 바이트가 있어도 `export-audit-log.sh`가 레코드를 잃지 않습니다
  (macOS에서는 실행이 중간에 중단됐습니다). 이런 바이트는 이제 `\udc80`-`\udcff`로 표시되므로,
  이를 읽는 쪽은 짝 없는 surrogate를 허용하거나 치환해야 합니다.
- `detect-config-drift.sh`와 `export-incident-evidence.sh`의 출력에 복제 비밀번호가 남을 수 있던 문제를
  고쳤습니다. 큰따옴표가 있으면 일부가, ASCII가 아닌 문자가 있으면 전체가 남을 수 있었습니다. 기준 파일은 새로 만들고
  예전 것은 지우십시오. 이전 버전으로 만든 증적은 공유하기 전에 확인하십시오.
- `detect-config-drift.sh`, e2e LDAPS probe, `bench-replication.sh`가 관리자 비밀번호를 명령줄에 넘기지
  않습니다. `detect-config-drift.sh`는 이제 `sh -c` 없이 `kubectl exec -i`를 사용합니다.
- chart의 백업 CronJob이 파일을 소유자 전용으로 만듭니다. 복원 파드는 같은 uid(999)나 root로 실행되어
  그대로 동작하지만, 다른 uid로 실행하는 자체 복사 작업은 읽을 수 없습니다. 볼륨에 이미 있는 파일의
  권한은 바뀌지 않습니다.
- 로컬 Keycloak 도우미가 bind DN 비밀번호를 명령줄 인자가 아니라 stdin 요청 본문으로
  `kcadm.sh`에 전달합니다.
- 로컬 Keycloak 도우미가 저장소에 공개된 고정 비밀번호 대신 `up`마다 `cn=keycloak-svc`의 비밀번호를
  무작위로 새로 만들며, 이전에 만든 계정의 고정 비밀번호도 교체합니다. `up`을 다시 실행하지 않는
  디렉터리에는 고정 비밀번호가 남으므로 항목을 삭제하십시오.
- `export-audit-log.sh`(충돌 `objectId` 조회 포함), `bench-replication.sh`,
  `scripts/dev/keycloak-local.sh`가 LDAP 비밀번호를 `-w`로 명령줄에 넘기지 않고 stdin으로 전달합니다.
  `export-audit-log.sh`는 이제 `kubectl exec -i`를 사용합니다.
- 사용자가 자기 `uidNumber`, `gidNumber`, `homeDirectory`, `loginShell`, `shadowMin`, `shadowMax`,
  `shadowWarning`, `shadowInactive`, `shadowExpire`, `shadowFlag`를 더 이상 쓸 수 없습니다. POSIX
  클라이언트는 이 값을 OS 신원과 계정 유효 기간으로 사용합니다. **업그레이드:** ACL은 부트스트랩 때만 적용되므로
  기존 클러스터는 모든 노드에서 규칙을 직접 교체해야 합니다([안내](https://github.com/dasomel/ldapium/blob/v0.4.0/image/README.md#access-control-acl)).
  LDAP을 통한 사용자 직접 `chsh`는 동작하지 않습니다.
- `scripts/backup.sh`와 `scripts/export-incident-evidence.sh`가 `--password-file`을 쓰거나
  비밀번호가 필요 없는 경우에도 `umask 077`로 출력을 만듭니다. 생성 파일은 소유자만 읽을 수 있으므로
  검증·반출·복원은 같은 사용자나 root로 실행하고, 이전 실행의 출력에는 `chmod -R go-rwx`를 한 번
  실행하십시오.
- audit export 파서(`scripts/lib/parse-auditlog.awk`, `parse-accesslog.awk`)가 base64 문자 집합을
  벗어난 값을 디코딩 전에 거부합니다. 정상 입력의 출력은 바뀌지 않습니다.
- `openldap_exporter`를 v2.9.32(이전 v2.9.18)로 올려 서버 이미지의 바이너리에 `golang.org/x/net` v0.64.0
  (이전 v0.57.0)과 `golang.org/x/crypto` v0.60.0(이전 v0.56.0)이 포함됩니다. 2026-12-17 Trivy 스캔은 이전
  x/net에서 CVE-2026-97047, CVE-2026-97044, CVE-2026-78661, CVE-2026-78669(HIGH) 등을 보고했습니다(#514).
  exporter에서 도달 가능한지는 확인되지 않았습니다. `image/Dockerfile`의 별도 `golang.org/x/crypto`
  override는 제거했습니다.

### Fixed

- slapd가 종료 중에 충돌(exit 139)할 수 있었습니다. 스레드 풀이 스레드가 모두 끝나기 전에 닫혔기
  때문입니다(#539). 데이터 유실은 발견되지 않았습니다. 노드의 첫 복사가 실패해 처음부터 다시 하거나
  노드가 내려간 채 남을 수도 있었습니다. 이미지에 두 번째 패치
  `image/patches/openldap-2.6.16-its-pool-join.patch`(업스트림 ITS#8901 변경에서 파생)를 포함합니다.
  0.3.3까지의 릴리스가 해당합니다.
- 모니터링: 새 경보 `LDAPiumReplicationPeerMissing`은 provider에 자체 쓰기가 있는데 설정된 peer가 이를 한 번도
  받지 못했을 때 울립니다(serverID 1-9). exporter에 그런 peer의 series가 없어 지연·불일치 경보로는 알 수
  없던 경우입니다(#520).
- 모니터링: 메트릭 sidecar가 `ldaps://` peer를 `tls.caFile`로 검증합니다. 이전에는 사설 CA를 쓰면 peer에
  접속하지 못해 복제 메트릭과 경보에 데이터가 없었습니다(#521).
- 모니터링: 새 경보 `LDAPiumReplicationPeerUnreachable`은 provider의 exporter가 접속이나 bind에
  `replicationPeerUnreachableFor`(기본 10m) 동안 계속 실패하면 울립니다. 네트워크 분할 중에는 exporter가
  마지막 복제 delta를 그대로 유지해 지연·불일치 경보가 울리지 않았습니다(#523).
- 복제: provider가 연결을 닫지 못하고 사라지면(예: 롤링 재시작 때 컨테이너 네트워크가 먼저 내려가는 경우)
  consumer가 약 2시간 동안 아무것도 받지 못했습니다. 이제 모든 `olcSyncrepl`에 `keepalive=10:3:5`가 있어
  약 25초 뒤 다시 연결합니다. 커널은 응답하지만 멈춰 있는 provider는 감지하지 못합니다(#526).
  `LDAP_WRITE_TIMEOUT`보다 오래 멈췄던 consumer도 마찬가지입니다(#546).

### Changed

- UI 백엔드: `github.com/coreos/go-oidc/v3` 3.22.0, `github.com/go-jose/go-jose/v4` 4.1.9,
  `github.com/labstack/echo/v4` 4.16.6, `golang.org/x/oauth2` 0.38.0(#508). 네 모듈 모두 배포 후
  7일이 지났습니다. 2026-12-09에 나온 `golang.org/x/{crypto,net,text}` 릴리스는
  `docs/dependency-policy.md`의 cooling window가 지날 때까지 보류합니다.

### Images

- 두 이미지의 Debian `trixie-slim` 베이스를 `8aa5a7b`로 다시 고정했습니다(#501, #503). Dependabot이
  감시하지 않는 SSSD e2e 클라이언트 fixture(`tests/sssd-client/Dockerfile`)도 같은 digest로 맞췄습니다.
- UI 프런트엔드 의존성 그룹 갱신: lucide-react 1.80.0, react-router-dom 7.18.7, Vite 8.3.8,
  Playwright 1.65.1, oxlint 1.95.0 등(#504).

### Tests and CI

- `scripts/verify-chart-schema.sh`가 렌더링한 모든 프로파일을 Kubernetes 1.32.0과 함께 1.37.4
  스키마로도 검증합니다(`KUBERNETES_VERSIONS`로 목록 변경 가능). kind e2e 클러스터는 이미 kind
  v0.33.0의 기본 노드 이미지인 Kubernetes 1.37.0에서 실행됩니다.
- GitHub Actions 갱신(#505).

## [0.3.3] — 2026-12-15

보안·유지보수 릴리스입니다: UI 백엔드에서 도달 가능한 표준 라이브러리 취약점 5건에 대한 아래 Go 툴체인과
`golang.org/x/net` 수정, 새 문제 해결·업그레이드 가이드가 포함됩니다. 설정 변경은 필요 없으며 0.3.2에서는
이미지/chart 버전만 올리면 됩니다. `appVersion`은 `2.6.16` 그대로입니다.

### Security

- UI backend와 exporter 이미지 빌더의 Go 툴체인을 `golang:1.27.5`(이전 1.27.4)로, `ui/backend/go.mod`를
  `go 1.26.12`로 올렸습니다: govulncheck가 `ui/backend`에서 도달 가능으로 보고한 표준 라이브러리 취약점
  5건 — GO-2026-7037·GO-2026-7039(`ReadForm`을 통한 `mime/multipart` 과다 할당과 헤더 고정),
  GO-2026-7049(HTTPS 프록시 HTTP/2 연결이 대상 authority로 풀링됨), GO-2026-7051(IDNA CPU 과다 사용),
  GO-2026-7052(`ReverseProxy` trailer CPU 과다 사용). go1.26.12 / go1.27.5(둘 다 2026-12-08 태그)에서
  수정되었고 `docs/dependency-policy.md`의 예외에 따라 냉각 기간 안에 채택했습니다. GO-2026-7052는
  `golang.org/x/net/http2` 모듈을 통해서도 도달 가능해 `golang.org/x/net`을 v0.64.0(이전 v0.60.0, 같은
  trailer·IDNA 수정 포함)으로 올렸고, 이에 따라 `x/crypto` v0.60.0, `x/sys` v0.50.0, `x/text` v0.44.0이 됩니다.

### Tests and CI

- `govulncheck` 게이트: Go 취약점 DB가 Echo 4.16.3(사용 중)을 수정 버전으로 기록해 GO-2026-6875,
  GO-2026-6872 제외 항목을 삭제했습니다. 두 항목이 stale로 판정되어 게이트가 실패하고 있었습니다.

### 문서

- `docs/troubleshooting.md`: 기동 거부, TLS, 복제, 백업·복원, UI 로그인과 SSO, HTTP API 오류, 머신 bearer
  인증, Helm, 폐쇄망 장애를 증상별로 정리하고 원인·확인 방법·해결책과 상세 문서 링크를 붙였습니다.
- `docs/upgrading.md`: 이미지·chart 업그레이드 절차, 사전 점검, 롤백, 0.1.0부터 0.3.2까지의 릴리스별
  업그레이드 노트를 추가했습니다.
- `docs/architecture.md`: UI 백엔드 API, 머신 bearer 접근과 범위가 제한된 쓰기 경로, 복제 계정과 불일치
  점검, chart의 복제 구성, 감사 export와 metrics 절을 Mermaid 다이어그램과 함께 추가했습니다.

## [0.3.2] — 2026-11-13

보안·유지보수 릴리스입니다: 아래 Go 툴체인 수정, OpenLDAP 2.6.16, 베이스 이미지와 의존성 갱신이
포함됩니다. 설정 변경은 필요 없으며 0.3.1에서는 이미지/chart 버전만 올리면 됩니다.
`appVersion`은 `2.6.16`이 됩니다.

### Changed

- Dependabot: Go, npm, GitHub Actions, Docker 일반 버전 갱신에 7일 냉각 기간을 설정했습니다.
  보안 업데이트는 계속 즉시 생성됩니다. 수동 갱신과 Docker digest 적용 범위의 한계는
  `docs/dependency-policy.md`에 명시했습니다.
- 서버 이미지: OpenLDAP 2.6.16 (이전 2.6.15; #469). 업스트림 수정에는 slapo-accesslog 요청별 info
  상태(ITS#10597), ppolicy·memberof entry 누수 수정, GnuTLS 클라이언트 인증서 검증(ITS#10616),
  번들 LMDB 0.9.37이 포함됩니다. 2.6.16의 `syncrepl.c`가 바뀌지 않았으므로 syncrepl `retry_diff`
  패치(#432, #434)는 계속 적용하며 파일명은 `openldap-2.6.16-its-retry-diff.patch`로 바꿨습니다.
  업스트림에는 ITS#10664로 보고했습니다(2026-11-10, 새 주간 `upstream-its-watch` 워크플로가 #471에서 추적).
  Password Modify 시 accesslog 중단(#398)도 그대로이므로 `extended`/`all`은 계속 거부합니다.

### Security

- UI backend와 exporter 이미지 빌더의 Go 툴체인을 `golang:1.27.4`(이전 1.27.3)로, `ui/backend/go.mod`를
  `go 1.26.11`로 올렸습니다: GO-2026-6859 / CVE-2026-97054(`net/http` MaxBytesReader 헤더 경쟁으로
  HTTP/1 서버가 죽을 수 있음). govulncheck가 도달 가능으로 보고해 `docs/dependency-policy.md`의
  예외에 따라 냉각 기간 안에 채택했습니다.
- UI backend: `github.com/labstack/echo/v4` 4.16.3(CVE-2026-118651·CVE-2026-118653 업스트림 수정
  포함, labstack/echo#3197; 두 경로 모두 여기서는 미사용, #460), `github.com/go-jose/go-jose/v4`
  4.1.8 (#446, #480). Go 취약점 DB에 수정 버전이 기록될 때까지 govulncheck 제외 항목은 유지합니다.

### Images

- 두 이미지의 Debian `trixie-slim` 베이스를 `a72b443`으로 다시 고정했습니다 (#473, #474).
- UI frontend 의존성 묶음을 갱신했습니다: React 19.3.1, Vite 8.3.5, Radix UI 패키지,
  lucide-react 1.68.0 등 (#465).

### Tests and CI

- `upstream-its-watch`: OpenLDAP ITS#10664, 업스트림 `syncrepl.c`, 새 2.6 릴리스를 매주 확인하고
  바뀐 것이 있으면 #471에 댓글을 남기며 새 ITS 댓글도 옮겨 적습니다 (#472, #477).
- worker의 pid 파일을 쓰기 전에 읽어 간헐적으로 실패하던 백업 단위 테스트를 고쳤습니다 (#466).
- GitHub Actions 갱신 (#481).

## [0.3.1] — 2026-11-09

보안·유지보수 릴리스입니다: 아래 Go 툴체인과 Echo 수정, Debian 베이스 이미지 갱신, 그리고
opt-in UI 기능(컨텍스트 경로) 하나가 포함됩니다. 설정 변경은 필요 없으며 0.3.0에서는
이미지/chart 버전만 올리면 됩니다.

### Added

- UI: `UI_BASE_PATH`(차트 `ui.basePath`)로 컨텍스트 경로(예: `https://host/ldapium/`)에서 ingress
  rewrite 없이 서비스할 수 있습니다. 쿠키, SSO 리디렉션 URI, OpenAPI `servers`, 차트 probe가 접두
  경로를 따르며, SSO 클라이언트의 redirect URI에도 접두 경로를 포함해야 합니다. 설정하지 않으면
  기존 루트 동작과 같습니다 (#462, #463).

### Security

- UI backend와 exporter 이미지 빌더의 Go 툴체인을 `golang:1.27.3`으로, `ui/backend/go.mod`를
  `go 1.26.10`으로 올렸습니다: GO-2026-6809(`crypto/x509`의 손상된 중간 인증서 불신; #457).
- UI backend: `github.com/labstack/echo/v4` 4.16.1 (CVE-2026-118264, critical; #457). ldapium은 Echo Proxy 미들웨어를
  쓰지 않으므로 0.3.0에서도 도달 불가였습니다.

### Images

- 두 이미지의 Debian `trixie-slim` 베이스를 `f6b08b0`으로 다시 고정했습니다 (#452, #454).

### Tests and CI

- `govulncheck` 게이트(`scripts/govulncheck.sh`): 업스트림 수정이 없고 해당 코드 경로를 쓰지 않는
  권고만 `ui/backend/govulncheck-exclude.txt`에 ID로 제외합니다(GO-2026-6875 / CVE-2026-118651,
  GO-2026-6872 / CVE-2026-118653 — Echo Proxy·RateLimiter 미들웨어, 둘 다 미사용; #460, #461).
  더 이상 보고되지 않는 항목은 게이트를 실패시킵니다.
- 불안정했던 live 검사 수정: machine-write E-22 timeout과 T025 drill이 proxy를 놓기 전에 붙잡은
  쓰기가 버려졌는지 기다립니다(#442, #451). 복제 identity E12 chaos 검사는 사용자 수 수렴을
  polling합니다(#458).
- GitHub Actions 갱신(#448).

## [0.3.0] — 2026-10-18

다중 provider 복제의 데이터 유실 경쟁을 고치고, 이를 감지하는 opt-in 감지기를 추가합니다.
설정 변경은 필요 없으며 0.2.1에서는 이미지/chart 버전만 올리면 됩니다. 서버 이미지의
OpenLDAP는 이제 업스트림 2.6.15에 패치 하나를 더한 것이므로 수정된 바이너리입니다(NOTICE,
`docs/legal-ko.md`). `appVersion`은 `2.6.15`로 유지됩니다.

### 수정

- 두 provider가 같은 항목을 수 밀리초 안에 쓰면 먼저 쓴 CSN 쪽 노드에서 속성이 지워지거나 `entryCSN`/`modifyTimestamp`가 없는 상태가 남고 스스로 복구되지 않던 문제를 고쳤습니다(#432, #434). 이미지가 OpenLDAP 2.6.15 syncrepl `retry_diff` 패치를 포함합니다(`image/patches/`, 이미지 안 `/usr/share/doc/openldap/patches/`, label `io.ldapium.openldap.patches`, #440). 측정: Password Modify 경쟁 패치 전 46/3000, 패치 후 0/3000 발산, 일반 replace 패치 전 9/8400, 패치 후 0/12600. `replication-chaos`와 업그레이드 E2E를 포함한 전체 CI가 패치 이미지에서 통과했습니다.

### 추가

- **provider 간 발산 감지기(#437).** `replication.check.divergence.enabled`(기본 `false`)를 켜면 복제 점검 CronJob이 최근 바뀐 항목을 provider끼리 비교합니다(범위 `windowMinutes` 기본 45분, `graceSeconds` 기본 5초 뒤 재조회, 최대 `maxCandidates` 기본 500개, 페이지 조회). 실제 발산이면 job이 실패해 `LDAPiumReplicationCheckFailed`가 울립니다. 패치 없이 빌드한 이미지의 안전망으로도 쓸 수 있습니다. 런북: `docs/ha-profile.md`.
- `scripts/test/test-replication-write-race-live.py`: 두 provider 경쟁 하네스(일반 replace, Password Modify). 수동 실행용이며 CI에서는 돌지 않습니다.

### 테스트

- `machine write measurements`의 두 provider 비분할 M5 경쟁은 #432가 열려 있는 동안 측정값으로만 기록했고(#435), 이미지에 수정이 들어가면서 다시 검사(`diverged == 0`)가 되었습니다(#440).

### 문서

- Markdown 문서를 0.2.1 기준으로 갱신하고 README에 기능·CI 절을 추가했습니다(#433). 복제 쓰기 경쟁 변경 패키지(D434 결정과 패치 실증, `docs/changes/replication-write-race/`, #436, #439)를 추가했고, AGENTS.md와 `docs/ha-profile.md`가 경쟁과 수정을 설명합니다.

## [0.2.1] — 2026-10-16

유지보수 릴리스입니다. 의존성/베이스 이미지 갱신, 문서 정정 1건, machine 비밀번호 설정(`setPassword`)에 대한 실환경 검증 보강이 전부입니다. 동작이나 설정은 바뀌지 않으며 0.2.0에서의 업그레이드는 이미지/chart 버전 변경만 필요합니다.

### 이미지

- 이미지 빌드의 Go 툴체인을 `golang:1.27.2`로 갱신하고 UI backend 빌더 digest를 다시 고정했습니다.
- UI backend Go 모듈(`go-ldap/ldap/v3` 3.4.15, `prometheus/client_golang` 1.25.0)과 UI frontend 의존성(Radix UI, `vite`, `@playwright/test` 등)을 갱신했습니다.

### 문서

- **machine `setPassword` 재요청 응답 정정 (#417).** 0.2.0 노트와 `docs/api.md`는 이미 비밀번호가 설정된 계정에 대해 409라고 적었지만, 설정이 끝나면 pending 마커가 지워지므로 두 번째 요청은 마커 검사에서 403으로 거절됩니다. 409 `conflict`는 비밀번호는 있는데 정리 실패로 마커가 남은 항목에서만 나옵니다. 동작은 그대로이며 실제 Keycloak 토큰과 UI 이미지로 측정했습니다.
- machine write v2 후속 항목을 마무리했습니다(#417). 인수 기준 AC-005/AC-010 문구를 측정된 동작에 맞췄고, 결정 D417-1(`write-lock.ldif`에 privileged 그룹 `filter=` 보호막 없음)과 D417-2(중첩 privileged 그룹 잠금 위험은 수용, 하위 그룹을 `MACHINE_WRITE_PRIVILEGED_GROUPS`에 명시)를 기록했습니다.

### 릴리스 파이프라인과 CI

- `machine write (real Keycloak)` 릴리스 게이트가 실제 Keycloak 토큰, 환경 변수만으로 구성한 운영 UI 이미지, 실제 slapd로 `setPassword`까지 end-to-end 실행하고 평문/해시 비밀 스캔을 수행합니다(#427).
- release-critical이 아닌 새 job `machine write measurements (E-22, two-provider R-3)`가 매 변경마다 확인-쓰기 구간과 2-provider replication 측정을 반복합니다(#428, #430).
- GitHub Actions 버전을 갱신했습니다(#423).
- 의존성 갱신(#420–#424)은 `docs/dependency-policy.md`의 7일 cooling window가 지나기 전에 0.2.0 릴리스 작업과 함께 병합되었습니다.

## [0.2.0] — 2026-10-14

0.x 단계의 minor 릴리스이며 호환성에 영향을 주는 변경이 있습니다. 전체 항목과 근거는 영문 [CHANGELOG.md](CHANGELOG.md)를 참고하십시오.

### 호환성에 영향을 주는 변경

- **machine `deleteUser`/modrdn 축소 (Q16).** v2c LDAP 규칙을 적용하면 machine `deleteUser`와 modrdn은 `W_data`가 만든 항목에만 도달하고 나머지는 거절됩니다.
- **ppolicy 상태 속성이 본인에게 읽기 전용 (#399, #400).** 사용자는 자기 항목의 `pwdPolicySubentry`, `pwdReset`, `pwdStartTime`, `pwdEndTime`, `pwdAccountLockedTime`을 쓸 수 없습니다. ACL은 bootstrap 시점에만 기록되므로 기존 볼륨은 직접 업그레이드해야 합니다(`image/README.md`의 in-place upgrade).
- **`LDAP_ACCESSLOG_OPS`에 `extended`/`all`이 있으면 이미지가 기동을 거부합니다 (#398).** OpenLDAP 2.6.15 accesslog overlay가 첫 Password Modify에서 slapd를 중단시키기 때문이며 `writes reads bind`를 사용하십시오.
- **`UI_TRUSTED_PROXIES`에 CIDR 목록을 지정하면 목록의 대역만 `X-Forwarded-For`를 신뢰합니다.** 암묵적인 사설망 신뢰에 의존했다면 프록시 CIDR을 모두 명시하십시오(`private`, `none`은 그대로).
- **일부 non-browser 클라이언트에 영향:** `Origin` 헤더가 있는 상태 변경 `/api` 요청은 서버 자신의 origin이 아니면 403 `origin_mismatch`로 거절됩니다. `Origin`이 없는 요청(curl, 스크립트)과 `GET`/`HEAD`/`OPTIONS`는 영향이 없습니다.
- **Users/Groups 목록은 cursor API로 페이지를 넘기고 검색이 서버 측으로 바뀌었습니다 (#253).** 사용자는 `uid`/`cn`/`mail`/`displayName`, 그룹은 `cn`/`description`만 검색하며 전체 개수는 표시하지 않습니다.
- 현재 비밀번호가 틀린 self-service 비밀번호 변경은 `500`이 아니라 `400 current_password_rejected`를 반환합니다(#264). 4xx 메시지에서는 LDAP 진단 문자열을 제거했고 모든 `/api` 오류는 하나의 JSON envelope를 사용합니다.

### API

- **machine `setPassword` (v2c, #379).** `MACHINE_WRITE_ENABLED`와 `MACHINE_WRITE_CRED_ENABLED`가 켜져 있고 client ceiling에 `directory.users.password.write`가 있으면, machine client가 `createUser`에 `credentialPending: true`로 직접 만든 계정의 **초기** 비밀번호를 설정할 수 있습니다. 별도의 `W_cred` identity와 run-time premise 검사를 거치며, unlock은 사람 전용으로 유지됩니다. `W_cred`에는 lockout이 없는 password policy가 필요합니다(Q17).
- machine 그룹/잠금 쓰기(v2b), machine 사용자 쓰기와 LDAP machine-token revocation(#285, #286)은 모두 **기본 꺼짐**인 opt-in입니다.
- Keycloak service account용 machine bearer 인증(#214, 기본 꺼짐)과 `Idempotency-Key`, 조건부 쓰기(`If-Match`), backup job ID(#217), opt-in `/metrics`와 CORS 읽기(#218)가 추가되었습니다. 로그인 limiter의 상태 크기에도 상한을 두었습니다(#270).

### 이미지

- 설정 볼륨은 남았는데 데이터 볼륨이 사라진 경우 모든 모드에서 기동을 거부하고 복구 방법(데이터와 설정 claim을 모두 삭제하면 peer에서 다시 채움)을 안내합니다(#387).
- `LDAP_REPLICATION_IDENTITY`(`admin` 기본 / `prepare` / `dedicated`)로 replication 전용 identity로의 단계적 전환을 지원합니다(#229). 기본값은 동작이 바뀌지 않습니다.
- opt-in `LDAP_PAGED_TOTAL_LIMIT`으로 paged 검색의 총 결과 수 상한을 올릴 수 있습니다(#215).

### Helm chart / CI

- `ui.metrics.enabled`, `ui.machineAuth.write.*` 등 새 값이 추가되었고 모두 기본값은 꺼짐 또는 비어 있음입니다. chart는 write scope를 `allowedClients`에 부여하지 않습니다.
- 무거운 E2E job은 3개의 concurrency lane을 공유합니다.

## [0.1.1] — 2026-09-24

유지보수 릴리스입니다. 의존성/베이스 이미지 갱신과 0.1.0의 공급망 증거 생성을 막던 릴리스 파이프라인 수정이 전부이며, 동작이나 설정은 바뀌지 않습니다. 0.1.0에서의 업그레이드는 이미지/chart 버전 변경만 필요합니다.

- 베이스 이미지(`debian:trixie-slim`, `golang:1.27.1-bookworm`) digest와 UI frontend 의존성을 갱신했습니다.
- 라이선스 게이트가 Go/Node 의존성을 먼저 설치하도록 고쳐, 빈 목록을 생성하고 실패하던 문제를 해결했습니다(#191).
- GitHub Actions를 갱신했습니다(`docker/build-push-action` 7.4.0 포함).
- `main`/schedule/dispatch 실행의 concurrency group을 ref 대신 commit SHA 기준으로 바꿔, 늦게 시작한 이전 커밋의 실행이 HEAD의 E2E를 취소하지 못하게 했습니다. 문서만 바꾼 push는 필수가 아닌 E2E를 시작하지 않으며, 태그될 수 있는 커밋에 결과가 필요한 `ci.yml`, `e2e.yml`, `backup-restore.yml`, `upgrade-e2e.yml`은 매 push마다 실행됩니다.
- 의존성 갱신은 7일 cooling window(`docs/dependency-policy.md`)가 지나기 전에 maintainer 요청으로 병합되었습니다(#192–#195).

## [0.1.0] — 2026-08-18

첫 번째 프로토타입 릴리스입니다.

### 서버 이미지

- OpenLDAP 2.6.14 업스트림 소스를 직접 빌드
- `linux/amd64`, `linux/arm64` 지원
- 기본 샘플 데이터와 기본 관리자 비밀번호 없음
- `memberof`, `refint`, `ppolicy`, `unique`, `syncprov` 등의 overlay 지원
- N-way multi-provider replication 지원
- 대규모 디렉터리를 고려한 paging, size/time limit 및 file descriptor 설정

### 관리 UI

- Go backend + React frontend
- DIT 조회, 사용자/그룹 CRUD, 비밀번호 설정/변경, 계정 잠금 해제
- 로그인한 사용자의 LDAP identity 기반 동작
- 선택적인 Keycloak OIDC SSO + PKCE
- 한국어/영어 UI
- LDAP에서 백업 상태를 직접 조회하는 기능

### Helm chart

- StatefulSet + PVC + Headless Service
- `replicaCount > 1`에서 replication 자동 구성
- 선택적인 UI Deployment
- 디렉터리 백업 CronJob
- 설치 후 `helm test`를 통한 실제 LDAP 동작 검증

### 기타

- Docker Compose 기반 독립 실행
- Kubernetes/Compose 환경에서 credential 조회 스크립트
- 공급망 보안을 위한 provenance/SBOM 구조

### 알려진 제한 사항

- TLS end-to-end 검증이 아직 완료되지 않았습니다.
- 0.1.0은 첫 릴리스이므로 기존 버전에서의 upgrade path를 약속하지 않습니다.
- e2e workflow는 새로 구성되었으므로 독립 환경에서 지속적인 검증이 필요합니다.

[0.4.1]: https://github.com/dasomel/ldapium/releases/tag/v0.4.1
[0.4.0]: https://github.com/dasomel/ldapium/releases/tag/v0.4.0
[0.3.3]: https://github.com/dasomel/ldapium/releases/tag/v0.3.3
[0.3.2]: https://github.com/dasomel/ldapium/releases/tag/v0.3.2
[0.3.1]: https://github.com/dasomel/ldapium/releases/tag/v0.3.1
[0.3.0]: https://github.com/dasomel/ldapium/releases/tag/v0.3.0
[0.2.1]: https://github.com/dasomel/ldapium/releases/tag/v0.2.1
[0.2.0]: https://github.com/dasomel/ldapium/releases/tag/v0.2.0
[0.1.1]: https://github.com/dasomel/ldapium/releases/tag/v0.1.1
[0.1.0]: https://github.com/dasomel/ldapium/releases/tag/v0.1.0
