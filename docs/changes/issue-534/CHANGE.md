# Change: a node's first copy of the data runs closed

- Change class: `D` (replication semantics / data safety)
- Related issue: [#534](https://github.com/dasomel/ldapium/issues/534) (P0); stacked on #533 (#528)
- Status: `Implemented; security and data-safety reviews passed`

## Problem

A rebuilt or added node serves clients and provides replication while it is still receiving
its first copy. Its partial copy can then be taken for the newer state, and the peers delete
good entries. An interruption during the copy has the same effect.

## Decisions

- **D534-1 state file.** `<data>/.first-sync` holds `pending` (written and synced before
  `.bootstrapped` when this start does not create the directory), `done` (a finished copy,
  a directory this node created, or existing standalone data when it first gets a syncprov
  overlay) or `unknown` (an existing database without a state file, taken over by a new
  configuration volume). Only `done` means complete. A file that is empty, unreadable or
  holds anything else refuses to start before anything changes; it is only ever written by
  an atomic rename. Data without a `pending` mark is never
  discarded without the check of D534-6.
- **D534-2 closed copy.** While not complete, a temporary slapd answers on the normal ports:
  no syncprov, no ppolicy, no multi-provider, exactly one `olcSyncrepl`, main database
  `to * by * none`, read-only `cn=config`, no accesslog, the normal connection limits. The
  operator's `olcDisallows` and `olcRequires` are left out of it, so that nodes copying at
  the same time can ask each other for their state; a global ACL then gives an anonymous
  client that tag and nothing else. Anonymous search and
  compare get 53 (`olcRequires: authc` on the main database), writes are refused, sync
  requests of peers are refused, the health probe passes.
- **D534-3 provider.** The peer that stores a contextCSN, is not itself unfinished and has
  the highest CSN of this node's serverID. The provider is probed; a lost provider means
  starting again from empty.
- **D534-8 contextCSN alone is not proof.** A provider can be short with an equal
  contextCSN. Before opening, the node lists the DN and entryCSN of every peer that holds a
  copy. An entry that is missing or older here, although this node already claims it (its
  contextCSN covers the peer's entryCSN, or neither node's contextCSN names that serverID),
  keeps the node closed with a message; nothing is chosen automatically. It opens only if each
  of those peers was compared in one completed look with nothing missing (D534-15). Not proven, so closed and tried again 30 s later:
  no peer to compare with, a listing or local read that fails or lacks the suffix entry or
  an entryCSN, no local contextCSN, too little free space in /tmp, or a peer that changes
  during the comparison. The same one-shot confirmation overrides it. Both listings stream
  to disk and are compared sorted, so memory does not grow with the directory. Cost: one
  full listing per peer at the end of a copy, and temporary space of up to a quarter of the
  database size. Not detectable: all peers short alike, or a different value under an equal
  entryCSN.
- **D534-7 no decision rests on the log.** slapd's log carries text that unauthenticated
  clients send. A lost copy is detected from the probe and from the database file, which
  only the consumer grows (no growth and no contextCSN for 60 s, doubled after each such
  restart). The consumer of a first copy does not reconnect (`retry="86400 +"`), so a
  half copy is never resumed. Cost: a provider that restarts quickly is noticed only
  after the stall time.
- **D534-4 completion.** contextCSN stored, own-serverID CSN at least every peer's, and all
  peers answered; otherwise the node stays closed and logs `WAITING`. A peer that serves the
  suffix without a contextCSN and does not say it is copying has not answered. One-shot
  override: `confirm-first-sync` in the run directory. It counts only for the reason already
  logged (the kinds and peers concerned, not the counts in the text): a file made before
  that line is discarded, and a new reason is logged at once. A peer that changes state
  during three comparisons in a row is itself a reason, logged and open to confirmation; a
  completed comparison that found a gap wins over it.
- **D534-10 open only on a positive proof.** One place in the first synchronisation marks a
  copy proven, after all of this held in the same look: it covers every peer's newest change
  of this server, every configured peer answered (counted by list position) before and after
  the comparisons, none changed, at least one holds a copy, each of those was compared with
  nothing missing. Anything else keeps the node closed; a look that collected no reason is
  logged as `internal: the look did not finish`. The reasons and the confirmation key name
  peers by list position, so a peer whose state is missing is named like any other.
- **D534-16 closed means not Ready, where that cannot deadlock.** The entrypoint keeps
  `first-sync-copying` while the node is closed and every peer answers, set in one place
  (the end of each round of peer queries, which precedes every closed slapd); the chart's
  readiness probe reads it. Before this, a pod was Ready while closed (kind: `helm --wait`
  returned and a `cn=config` write got 53). The marker appears only after a round in which
  every peer answered and goes when a peer has been silent in 3 rounds over 10 s, or 2 over
  25 s: one probe success keeps a pod Ready for 30 s, so a single slow or restarting peer must
  not remove it (seen once on kind). Bound: about 15 s for refused connections, 26 s for
  hanging ones, 45 s when every query runs into its time limit; a peer that vanishes during a
  comparison listing delays the next round by up to the 600 s query limit. A clock that
  stepped back does not extend it. With a peer away the pod becomes Ready:
  with OrderedReady the missing pod may be created, or a peer changed by a rolling update,
  only after this one is Ready. Cost: a new cluster of three or more (pod 1) and a scale-up
  from standalone (pods 1 and 2, about 20 s on kind) have Ready pods that refuse clients; a
  pod stuck with every peer answering holds a rolling update until it is deleted. A rule by
  ordinal (Ready only while a higher peer is silent) was rejected: a rolling update stops at
  any pod that is not Ready, also when it is what would repair the lower peer.
  Not possible in a small way: 53 instead of 49 for a user's bind (`olcRestrict` and
  `olcSecurity` also refuse the admin bind that peers use).

- **D534-5 finish.** Stop, fsync, write `done`, exec the normal slapd.
- **D534-6 volumes half filled by an older image** (no state file, overlay present, no
  contextCSN): refilled only if a complete peer covers every local entryCSN; the old
  database is kept as `mdb.unfinished`. Not covered: the node refuses to start. No complete
  peer reachable: it waits closed and changes nothing.

- **D534-11 compared as the admin where allowed.** A comparison proves only what its
  account reads. When the replication account is not the admin rootDN with the same
  password, the listings of the final comparison bind as `LDAP_ADMIN_DN` with
  `LDAP_ADMIN_PASSWORD`, only to `ldaps://` peers (verified, `LDAPTLS_REQCERT=demand`); the
  password is passed to `ldapsearch` with `-y` from a 0600 file that exists only while such
  a comparison runs (written before it, removed after it on every path; a file left by a
  SIGKILL goes with `/tmp/ldapium-tmp` at the next start, before anything else). A node that
  copies, waits or pauses has none. If the file cannot be written, the look counts as not
  done. The replication account's password is in such a file for the whole first
  synchronisation, waiting included, because every query of a peer needs it; with the
  shared (admin) identity that is the admin password. It is never sent over `ldap://` here (where syncrepl
  already sends that very secret, the account is the admin already). A peer that rejects it
  (49) is compared with the replication account, with a warning. Queries for state and
  `contextCSN`, and the copy itself, stay with the replication account.
- **D534-12 short reads, current copies.** While a copy runs, its `contextCSN` is read by a
  base search over `ldapi://` (SASL EXTERNAL, granted read on that attribute of the suffix
  and nothing else), so no long read transaction pins freed pages. A stall is judged on the
  write time and size of `data.mdb`; a full map or volume stays closed with the limit named.
  Once complete, the consumer is restarted with a normal retry (its cookie makes a resume
  safe), and nothing is compared until the copy covers every peer's `contextCSN`.

- **D534-13 one builder for every reason.** `fs_verdict` alone builds the logged reason and
  the confirmation key, and adds every abnormal peer by list position (silent, changed,
  newer, staying ahead, rejecting the admin password) to whatever the caller found, so a
  confirmation cannot cover a peer that was never shown. "Staying ahead" is added only after
  the copy failed to catch up, since writes in flight would otherwise change the key. A
  `contextCSN` that cannot be read three times in a row is a reason too. A DN of a differing
  entry is logged after an admin comparison only if the replication account is known to
  read all of them; a check that fails counts as unknown.

- **D534-14 a copy that does not advance is thrown away.** A parent renamed away and back
  while the copy lists it leaves a placeholder entry, and the consumer then fails on the
  same change at every reconnection. Whatever the reason, three reconnections (each waiting
  twice as long) with no progress of the copy's `contextCSN` towards the peer it lacks, or
  three looks in a row that find entries missing or older although the copy is current,
  discard the copy, and it starts again from empty, only while every peer answers: twice at
  once, then after pauses of 5 minutes doubling up to an hour, counted from the completion of
  the last fresh copy. No confirmation is accepted before a reason with a key was logged. A copy that advances is never discarded; after eight reconnections without catching
  up its reason can be confirmed too. A glue entry, which holds the place of an entry a client cannot see, counts as
  missing in the comparison. After that, or with a peer away, the common reason is logged and can be
  confirmed. Cost: a catch-up that stores nothing for several minutes is restarted. When a
  copy cannot grow, the reason now also names a peer that is gone.

- **D534-15 one clean look proves, two looks only accuse.** A peer counts as compared only
  if one completed look found nothing missing, no older entry and no glue entry in the copy.
  Two looks are combined only to decide that something is wrong (a gap that stays). Looks that
  each find different entries (renames that do not stop) are a reason of their own, "the
  peers change faster than the copy can be compared". Cost: under continuous renames of large
  subtrees a node stays closed until they pause; adds and deletes do not delay it, because
  entries newer than the copy's `contextCSN` are not gaps.

## Every path to a serving node

1. A start that creates the directory (standalone, or serverID 1 with every peer proven
   empty or confirmed) writes `done`.
2. A first synchronisation with the proof of D534-10.
3. A first synchronisation whose logged reason an operator confirmed (`confirm-first-sync`).
4. A start with `done` and a database that holds entries.
5. A replicated start without a state file, with entries and no syncprov overlay (standalone
   data): written as `done`.
6. A replicated start with entries, no state file or `unknown` (never a file with anything
   else in it, which refuses to start), and a stored contextCSN:
   written as `done`. This includes upgraded volumes, also a half-filled one that stores a
   contextCSN, which cannot be recognised.
7. No other peer, or replication disabled: serves unless the state is `pending` and the
   database holds entries (`unknown` included).
8. `done` written by `restore.sh` or by the operator.

## Known limits

- **Passwords stay in PID 1's environment while the node is closed.** The entrypoint shell is
  PID 1 until the final `slapd` is started, so `/proc/1/environ` holds the passwords passed
  as variables (the chart passes them so). Measured: readable by the same uid; refused to
  another uid and to root in the container with default capabilities; the temporary `slapd`
  has none; the opened node has none. `main` has the same state during start-up and, without
  time limit, while serverID 1 waits (#528). New here: every new or rebuilt node holds it
  for the duration of its copy (at 256 MiB: 100,000 entries 29 and 55 s, 500,000 244 and
  323 s) and while `WAITING`. `*_FILE` variables avoid it.
  Not built: the entrypoint could re-execute itself once with the secrets moved to 0600
  files under `/tmp` and the `*_FILE` variables set. Cost: secrets on the temporary volume
  until the final start, care that the start-up cleanup of `/tmp` and the file-variable
  checks keep working, and about 30 lines in the start-up path of every node.

- **Renames can keep a node closed.** Measured with 100,000 entries, renaming parents with
  children on both peers: one rename every 5 s kept a new node closed for more than 150 s
  in 2 of 3 runs, one a minute opened it after 40 and 87 s, none after 33 to 54 s.
- **Entries deleted elsewhere that a peer still holds** (#536) keep the node closed until
  they are deleted on that peer.

## Acceptance

`scripts/test/test-first-sync.sh` (fails on the #533 image), a random-interruption soak,
kind runs, and the existing replication suites.

## Evidence (2026-12-24/25, local Docker and kind on one machine; not a production cluster)

Image code at `95ece5c`.

- `test-first-sync.sh`: all 36 cells pass, rechecked after 30 s and 90 s. Each defect found
  in review has a cell that failed on the image without its fix.
- #533 image (`01ea5c4`): failed the new cells; with two or four empty nodes returning with
  the data node, a node was left short.
- Random interruption soak: 40 rounds of 12,004 entries, 0 failed; 41 of 80 interruptions
  hit the first copy.
- Empty-node rounds: 10 of 10 with two empty nodes, 10 of 10 with four.
- Existing suites (bootstrap-peers, seed, paged total, wiped node, session log, replication
  identity, restore boundaries) pass. Tests that read or wrote a node as soon as it showed
  data now wait until it serves; no assertion changed. `test-backup-restore-local.py` needs
  a live UI and was not run.
- Backup and restore as `backup-restore.yml` does them, Docker and 3-node kind: pass.
- kind 1.37, chart, 3 replicas: install, scale 1 to 3, rolling upgrade from `main`
  (`92dc4ac`), all pods deleted together, a pod deleted mid-copy, a peer deleted while a
  pod was not Ready, full outage with pod 0's volumes lost.
- On `5923ad4`, one run each at 256 MiB, no OOM kill: nodes serving 29 and 55 s after start
  with 100,000 entries, 141 and 185 s with 300,000, 244 and 323 s with 500,000.
- Not verified: a multi-node Kubernetes cluster; a real power loss (simulated by a damaged
  database); the case where every peer is short alike.

## Cell conditions and mutants

Each cell asserts that the condition it is about occurred. Each timing or fault cell was run
once with that fault disabled and has to fail.

| `test-first-sync.sh` cell | Condition asserted by | Fault disabled by | Then |
|---|---|---|---|
| kill1, kill2, stop1, stop2 | state `pending` mid-copy, second copy logged | kill/stop does nothing | fails |
| clientops | copy caught part-way, state `pending` | copy left to finish | fails |
| noise | client text in the log before the copy arrived | no requests sent | fails |
| bounce, lost, frozen | "starting again from empty" logged | provider not killed / not left frozen | fails |
| shortpeer, older, unnamed, skew, nocsn | the peer's altered content checked before the start | peer not altered | fails |
| unlisted | listing failed or refused | listing not limited | fails |
| unseen | early confirmation discarded | confirmation not created early | fails |
| flapping, flapgap | "changed state" logged | peer not flapped | fails |
| restricted | state `pending`, container restarted | not killed | fails |
| two, twodedicated | both copy time spans overlap | second node started after the first copied | fails |
| maplimit | configured map size read back, limit logged | limits not set | fails |
| renamed | provider restarted, node still `pending` | node 3 never stopped | fails |
| renamecopy | error 68 on the rename, copy discarded | no rename | fails |
| endlessrename | rename applied in the copy | no rename | fails |
| busy | more than 30 entries added during the copy | writer adds nothing | fails |
| peerglue | peers and copy hold the glue entry | peers not altered | fails |
| hidden | "cannot read N entries"; a deliberate cleartext bind is detected | ACL not changed | fails |
| rejectedadmin | the peer refuses the admin bind (49) | password not changed | fails |
| behindpeer, behinddown | "although it reconnected" logged | peer keeps providing | fails |
| crowded | connections used up and "keeping it" logged | no connections opened | fails |
| shrink | two-peer configuration logged | peer list kept at three | fails |
| empty2, empty4 | every emptied node made a first copy | nodes not emptied | fails |
| lag, override | the lagging node does not hold the entry | node 2 not stopped | fails |
| atdone, restarts, standalone | second copy, container start time, no contextCSN | no write, kill or restart | fails |
| legacy, legacykill, legacyrefuse, legacywait | half-filled volume measured | copy left to finish | fails |
| dedicated, tls, grow | second copy logged | not killed | fails |
| badstate | refusal per bad state file | bad file not written | fails |
| gate (one mode per failure) | the harness logs each injection | each failure removed | each fault mode fails |
| earlystop | "slapd start delayed" logged | slapd not delayed | fails |

| `test-bootstrap-peers.sh` cell | Fault disabled by | Then |
|---|---|---|
| outage, tls | peers not stopped | fails |
| late6, late60, latelong, partial | the late or missing peer started at once | fails |
| wrongpw, confirmbackoff | the right password | fails |
| kill9, tmpfiles, interrupted, override | not killed | fails |
| writes | no writes during the join | fails |
| liveness | nothing to seed | fails |
| hardening | no confirmation files made | fails |
| staletoken | no leftover tokens written | fails |

wronghost, sepid, new, ordered, existing, unicode, ownpos, backoff and foreign inject no
fault or timing; they assert their outcome only.

Three cells passed with the fault off in the first round. `restricted` did not notice a
missing kill: it now asserts the restart. `two` and `twodedicated` passed because the mutant
itself did not separate the two copies: the mutant was fixed, the cells were unchanged. The
`redact` and `truncated` gate modes did not isolate their fault (the stub's listings failed
anyway): the stub now answers them in full unless the mode breaks them. Most cells were run
mutated on `33d0c05`; peerglue, endlessrename, busy, restricted, two, twodedicated and the
gate on the current code.

## A temporary slapd stopped before its exec (#552)

A node could stay closed for ever after a complete copy, without a log line, until the
container was restarted. The last step starts a slapd over an empty directory, flushes the
copy (`sync`), records `done` and stops that slapd. Until it execs, the child of `slapd &`
is a copy of the entrypoint's shell (dash), which holds the parent's `TERM` trap until it
resets it. A `TERM` caught in that time is forgotten by the exec: slapd ran on, `wait`
never returned. Measured in the image with slapd stopped 0 to 2 ms after its start: 15 of
8000 starts hung with the trap set, 0 of 8000 without it.

- `term_child` sends `TERM` to a temporary slapd only once the child has exec'd (its
  process name is no longer the shell's). It is used for every slapd the entrypoint stops.
  The bootstrap-time bound (a subshell, which never execs) is sent `TERM` until it is gone.
- The stops of the waiting slapd (`waiting_stop`, #528) and of the first copy's slapd
  (`fs_stop`, #534) are released in 0.4.0, without this fix. The older stop of the seeding slapd can lose a `TERM`
  the same way, also in 0.3.3: a container stopped within milliseconds of that slapd's start
  runs the rollback before the first successful health probe. With the window widened to 4 s,
  0.3.3 was killed (137) and its next start refused the unmarked directory; the image with
  this fix stopped (143), rolled back and started again (review of #553, recorded in #555).
- No request to a peer was involved: each one already runs under `timeout -k 2` (5, 8 or,
  for a listing, 600 s), which also bounds a peer that accepts and then stays silent. The
  client options alone (`nettimeout`, `-l`) do not.
- `earlystop` widens the window with a stand-in that catches `TERM` before it execs
  slapd; it fails without `term_child`, with the node closed and no further log line.
- The two hung starts on record are attributed to this by their logs (slapd "starting",
  then neither a shutdown request nor "first synchronisation complete"); their process
  tables were not kept.

## Rollback

Revert the image; an older image ignores `.first-sync`. Do not roll back a node whose state
is not `done`: its copy is incomplete (wipe both volumes of that node first).
