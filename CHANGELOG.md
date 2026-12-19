<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

Every deprecation of a plugin interface version (article 8) is announced here in
the release that begins its window, and the window runs for at least two minor
releases or six months from that release, whichever is longer. A deprecation
that this file does not announce under its own release fails the packaging test.

## Unreleased

- `CODE_OF_CONDUCT.md` adopts the Contributor Covenant 2.1 by reference
  (held by `tests/test_code_of_conduct_adopts_by_reference.py`), with
  reports to contact@fredaime.com. The project's contact address is
  contact@fredaime.com everywhere: the `authors` of every distribution, the
  publication checklist, and the site, whose enterprise-support line is
  removed. Releases up to 0.4.0 keep the address they were published with.

- The repository's README is reorganised. The quickstart comes first, with
  `uv tool install sayfirst` as the install. A new section states the security
  audit of 0.3.3, what 0.4.0 fixed and its three most serious open limits, and the limits are
  gathered in one section. It no longer opens with the same summary as the
  distribution's README.
- The recording under `docs/demo` is made again against 0.4.0, installed as
  `sayfirst==0.4.0`, and the site's caption names that release.
- The READMEs and the site are revised to describe 0.4.0 as published: each
  distribution's README opens with what it is, who installs it and who does
  not, and an install line pinned to 0.4.0; the root README's audit badge
  states counts only; the site installs the product with `uv tool install
  sayfirst`; and entry 6 of `docs/exceptions.md` records the date and number of
  its request for comments. Documentation only.

## 0.4.0

Contract generation 2, with the fixes and the documentation that ship beside
it. Upgrade the daemon first: it serves generations 2 and
1, while a client of this release speaks generation 2 only and is answered
`generation_unsupported` by a daemon of 0.3.3.

- **Published without a request for comments.** On 2026-12-16 the lead
  decided to publish this release, which opens contract generation 2, without
  the request for comments that article 16 requires for a change to a public
  contract: none was opened beforehand, because the security fixes were already
  public on `main` and the published 0.3.3 remained affected. This is entry 6
  of [`docs/exceptions.md`](docs/exceptions.md), for this release only; it is
  not a precedent and does not amend the constitution. A request for comments,
  `RFC: contract generation 2`, is to be opened at publication and held open
  fourteen days; a change it leads to goes into a later generation.
- **Generation 2 is current, and generation 1 is deprecated in this release**
  (since 2026-12-16, the publication date of 0.4.0: `deprecated_since` in
  `generation.json`, so that the six months do not start before the release).
  The daemon keeps serving generation 1 until a release
  that is at least 0.6.0 and is built at least six months after that date, so
  not before 2027-06-16; an
  installed daemon never withdraws it by itself. The tree generation 1 was
  published as in 0.3.3 is kept byte for byte under
  `_contracts/generations/1/` of `sayfirst-contract`, with its own
  `digests.json`, whose digest the distribution pins and the build checks.
  The check (`build_contract.py --check`, and the tests) names, without
  raising, a pinned file that is a link even to identical bytes, a link or a
  directory nothing pinned lives in (a `__pycache__` included), a missing or
  unreadable `digests.json`, a file it may not read, and any tree beside the
  frozen ones under `generations/`.
  `domain_schema`, `load_scenarios` and the kit's validators take the
  generation to read.
- **Generation 2 bounds text a caller chooses**, on the two request schemas
  and on the delegation schema they share: `correlation` is visible ASCII (`^[!-~]*$`); `reason` refuses every
  control character (C0 with tab, carriage return and line feed, DEL and C1),
  U+2028 and U+2029, U+061C, U+200E and U+200F, U+202A to U+202E, U+2066 to
  U+206F (the isolates and the deprecated format characters after them) and
  lone surrogates — U+200C and U+200D stay accepted; a declared delegation's
  `kind`, `via`, `name` and `status` refuse the same characters, and its
  `status` is at most 64 bytes. A refusal is `request_malformed`, names the
  member and does not repeat the value, and nothing is written. The patterns
  are published as `\u` escapes; no published artefact carries such a
  character raw. No reader of a record is tightened: a decision, an entry, a
  page or a bundle written with these characters stays readable in both
  generations and verifies offline as before. One answer is: the delegation
  schema is also the `delegation` member of `whoami-result`, so a reader of
  generation 2 refuses there what a request may not carry. This daemon
  answers `delegation: null` on every `whoami`, so no answer it gives is
  refused by it.
- **Golden scenarios of generation 2 script these refusals**:
  `correlation_refused`, `delegation_refused` (an ask whose declared
  delegation carries a refused character) and `reason_refused` (an act whose
  `reason` carries one is `request_malformed`, and the wait stays
  `pending`). A scenario's `ask` may declare a `delegation`, and its `then`
  block may carry the act's `reason` and assert what the act is answered
  (`resolution`). `DecisionAsk` carries an optional `delegation`. In process,
  the decision service holds the whole ask document to the schema, and the
  resolution route holds its body to the schema of the generation it
  declares, as the socket surface already did in front of both.
- **Every pattern generation 2 publishes compiles as ECMA-262 under the `u`
  and `v` flags.** The two that left a `-` unescaped in a character class
  (`^[A-Za-z0-9][A-Za-z0-9._\-]{0,127}$` and `^[a-z][a-z0-9_\-]*$`) spell it
  `\-`; what they accept is unchanged, code point by code point. Generation
  1 keeps its spelling.
- **A request of generation 1 is accepted as it was, these characters
  included, and recorded as generation 1.** So the daemon does not refuse
  them from a client that declares generation 1, and it will not until
  generation 1 is withdrawn; records written by 0.3.3 or under generation 1
  keep them. Generation 2 protects clients that use it, not readers of what
  others wrote: a program that displays these strings escapes them itself.
- **A single line feed at the very end** of one of these strings is refused
  too: the patterns are anchored as ECMA-262 reads them, and the daemon, the
  kit and the fake all read `$` that way.
- **Every answer is in the generation its request declared**: decisions and
  their grant signals, the decision and approval reads, the resolution, the
  policy status, the evidence page and export (`contract_version`) and the
  problems refusing any of them. A decision read is answered in the
  generation of the read, not of the ask it records. `/status` and `/whoami`
  declare no generation and answer in generation 2, so `sayfirstd status`
  and `whoami` of 0.3.3 cannot read a daemon of this release. A generation
  neither 2 nor 1 is `generation_unsupported` (409), as before.
- **A refusal given before the request's generation is known is in the
  oldest generation served**, generation 1 for as long as it is served. For a
  peer that is not admitted that is every refusal (`peer_not_admitted`,
  `peer_uid_unmapped`, `peer_credential_unavailable`, and
  `principal_groups_unavailable` where it is given before reading): its body
  is never read. For an admitted request the daemon first reads the
  generation where it already can — the query of the request line, or a body
  it has read within its bound — and a refusal given before the route itself
  reads it is in that generation when it is served: an unknown operation, an
  operation this deployment does not serve (a daemon composed without a
  policy authority refuses the decision, approval and evidence reads and the
  resolution as `operation_unknown`), a framing it does not read on a read
  that declares its generation in its query. The
  generation is unknown, and the refusal in the oldest generation, only where
  nothing that declares it was read: a body past the 65 536 bytes the daemon
  reads or framed in a way it does not read, a request line it could not
  parse, and a request that declares no generation it speaks. A client of
  0.3.3 is told what a daemon of 0.3.3 told it, by the same code and the same
  message. The clients of this release accept the four admission refusals
  under any generation they know and report them by their own reason
  (`ADMISSION_REFUSALS`); any other answer that echoes another generation than
  the one asked in is still `generation_unsupported`, a « could not ask »,
  whose message now names the code the answer carried. So a refusal of class
  « refused » that a daemon could only give in the oldest generation — a body
  past the bound, above all — reaches a client of this release as « could not
  ask » where a client of 0.3.3 reads « refused ».
- **A generation is an integer, and a client never agrees to one it was
  not answered in.** Both clients of the contract read an answer whose
  `contract_generation` is absent, a string, a float or a boolean as
  `generation_unsupported`, a « could not ask », whatever the answer says —
  an `allow` included — and the readers of a decision, an approval, a grant
  signal, a policy status and a `whoami` no longer turn `"2"`, `2.0` or
  `true` into a generation. The binding client, which a boundary holds, now
  reads a `generation_unsupported` given in another generation than the one
  asked in as the reads' transport does: its own `generation_unsupported`, a
  « could not ask », naming the code the answer carried, rather than the far
  end's refusal. So a program run under a boundary against a daemon of 0.3.3
  is told `CouldNotAsk`, not `AskRefused`. The boundary's `CouldNotAsk`
  carries the code as `problem_code`, and every outcome it raises repeats
  the far end's words escaped and bounded, as both clients now do with a
  far end's own `generation_unsupported`.
- **A body this daemon cannot read is refused by name, never `internal`.**
  A body nested past what the parser descends, or holding an integer longer
  than the 4 300 digits the parser converts, is not read: it is answered as
  every other unreadable body (`generation_missing` on the two operations
  that carry a body, with a message saying the body was not read; an unknown
  operation stays `operation_unknown`). An integer the parser does read is
  an integer to the schema checker whatever its size, so a
  `contract_generation` of four hundred digits is `generation_unsupported`.
  The fake parses bodies the same way. A `contract_generation` spelled as a
  string in a body is `generation_unreadable` in the oldest generation
  served: only the query of a request line is read as text. That query is
  read by one reader, the read routes' own (`int`, as before), for the route
  and for a refusal given before it, so both answer in the same generation;
  one too long to be an integer is `generation_unreadable` on a read and
  `operation_unknown` on an unknown operation, as before, and a connection
  that already carried an answer is still answered after a defect.
- **A client reads what it can and no more.** Both clients read a refusal
  given before their request was written whole (a body past the bound,
  refused without being read) instead of reporting the cut write as
  `unreachable`; a success left behind such a write is not read, and stays
  `unreachable`. An answer holding an integer longer than the 4 300 digits
  Python converts is `answer_unreadable` on every path, the boundary's held
  ask included, and a generation of thousands of digits is named in a
  bounded message. A `SUDO_UID` that is not at most ten ASCII digits is no
  uid, instead of a traceback.
- A connection the daemon answers before reading its body is now half-closed
  and drained for at most 1 MB or 1 s before it is closed, so a client still
  writing its request receives the answer.
- **A chunked request keeps a caller's close.** A request whose chunked body
  the daemon skipped to its end, sent with `Connection: close` or over
  HTTP/1.0 without keep-alive, is answered with `Connection: close` and the
  connection ends; before, it stayed open.
- **The fake reads a request's body before it answers, as the daemon does.**
  It reads it within the daemon's 65 536-byte bound, for every method. A body
  past that bound, or framed by `Transfer-Encoding`, is refused
  `request_malformed`. A connection answered before its body was read ends in
  stages (at most 1 MB or 1 s), so a client still writing reads the answer
  instead of a broken pipe. A refusal given before the route is in the
  generation the daemon answers it in: the query's, else the one a body read
  within the bound declares, else the oldest one served. The fake still has
  no read timeout, so a peer that declares a body and never sends it holds a
  thread, now on every method.
- **New public module `sayfirst_contract.bounded_toml`.** It reads TOML under
  limits that do not depend on the interpreter: `loads`, `load`,
  `check_keys`, `MAX_KEY_PARTS` (1000), `DOCUMENT_BUDGET` (24 MB) and
  `upgrade_floor`. Its two refusals, `KeyPartsExceeded` and
  `DocumentCostExceeded`, are `tomllib.TOMLDecodeError`s.
- **SayFirst limits what reading a TOML file may cost, on every
  interpreter.** The policy, the daemon configuration,
  `sayfirstd plugins list --config` and the policy bytes in an evidence
  export go through `sayfirst_contract.bounded_toml`. It refuses a dotted key
  of more than 1000 parts, and a file whose headers, keys, inline tables and
  arrays add up to more than a 24 MB estimate of what the reader keeps. A
  policy past either limit is `malformed`, a configuration is
  `configuration_unreadable` (exit 78), and the evidence verifier reports
  `policy_unparseable`. Before this release the per-key limit came from the
  interpreter (gh-149231, from 3.12.14, 3.13.14 and 3.14.6): an older
  interpreter could run out of memory on a few hundred kB, and any could
  reach about 2.3 GB reading a 1 MB file. One read of the dearest 1 MB file
  found now takes about 260 MB. The daemon re-reads a policy that fails to
  load on every decision, without a lock, so simultaneous decisions each pay
  that cost (8 at once reached 1.1 GB); serialising that reload is planned
  for a later release, and the policy file is administrator-controlled. The
  budget can refuse unusual valid TOML, for example about 20 000 tables or
  array rows each on its own line; it refuses no valid policy.
- **The daemon names an outdated Python on its start log.** On an
  interpreter older than 3.12.14, 3.13.14 or 3.14.6 it writes one `python:`
  line naming the running release and the one to upgrade to, and still
  starts. Upgrading Python is recommended.
- **A file the TOML reader raises on is refused by name, not with a
  traceback.** A daemon configuration that is not UTF-8, holds an integer
  past 4 300 digits or nests too deeply is `configuration_unreadable`
  (exit 78); the same in an evidence export's policy bytes is
  `policy_unparseable`; nesting too deep for `sayfirstd plugins list` exits
  64.
- The fake refuses as the daemon does a delegation `status` that is empty
  or not text, `correlation`, `delegation` and `reason` sent as `null`, and
  a read whose query names `contract_generation` twice, and reads a
  generation written `2.0` or `1e0` as the integer it is; a test compares
  the two answer by answer.
- The scenario set of generation 2 adds `correlation_refused`,
  `delegation_refused` and `reason_refused`. The daemon
  and the fake replay the set of each generation they serve, the client
  speaking that set's generation; `SocketClient` takes the generation to
  speak.
- A lone surrogate in a declared delegation's strings is refused as
  `delegation_invalid` instead of failing the request as `internal`, in both
  generations. A member name a refusal repeats (`member_unknown`) is repeated
  escaped when it is not visible ASCII.
- **`approval-result` of generation 2 names what a wait is about**:
  `principal`, `arguments_digest` and `rule_id` join it, none of them
  required. The document a read and a resolution answer in generation 2 names
  who asked (in the decision record's `principal` shape: kind, uid, name), the
  digest of the arguments asked about (`null` where the ask pinned none) and the
  rule that suspended the ask, each with the type the decision record publishes
  for it. The daemon takes all three from the suspended decision it recorded,
  never from the resolution request, which still defines no member that could
  name them. An answer in generation 1 carries none of them: generation 1
  stays as 0.3.3 published it. The contract's reader exposes the three members
  and says which generation publishes them (`approval_subject_published`), the
  binding and the digests of generation 2 are regenerated, and the conformance
  fake names them in generation 2 and matches a re-ask on its arguments digest
  in both generations, as the daemon does. This tells two waits apart; a digest
  does not tell a person which arguments it stands for, and no operation of
  this release lists the waits pending.
- A request member's published `pattern` is read as JSON Schema reads it, as
  an ECMA-262 expression whose `$` ends the input, and the checker refuses to
  start on a published pattern it cannot read that way. That holds in both
  generations: an arguments digest, or any value of a member that generation 1
  already patterns, followed by a final line feed is now refused as
  `request_malformed`. A decision's effect entry is built before its answer is
  written: an entry the chain would refuse refuses the ask with
  `decision_store_unavailable` and commits nothing. An entry handed to the
  pipeline is written whatever becomes of the answer. One whose hand-over
  fails is declared on the chain as an `unflushed` gap naming the decision,
  which the audit lists and the status reports as not delivering until it is
  written; one the queue has no room for is counted, without its identity, in
  the `dropped` gap the queue already writes. A stop takes no decision once it
  has begun and waits, up to five seconds, for the decisions in flight to
  reach the pipeline before it closes it; it marks the epoch `clean_stop` only
  when nothing was lost, so the next start otherwise names those decisions as
  it does after a crash. A scope's recovery epoch is opened, durably, before
  its first decision is committed rather than at its first evidence event, so
  the first decision of a scope is named after a crash like any other; an
  epoch that cannot be opened refuses the ask with
  `decision_store_unavailable`, nothing committed. The test kit's reference
  validator reads `pattern` the same way.
- A line of an evidence chain that cannot be read as an entry — not JSON, not
  UTF-8, not an entry, an entry of another scope, a sequence past 2^53 − 1, a
  delegated principal or an instant the daemon cannot take as its own — or an
  entry that is not where it says it is, is now a break the daemon declares, as
  a line whose hash does not recompute already was; so are bytes after the
  last newline longer than any entry, which are kept and ended with a newline.
  Where the chain stands moves only with an entry it can place, so a line whose
  sequence was altered hides none of the entries after it; an entry that jumps
  ahead is placed only below 2^52, so every entry the daemon writes after a
  placed one is placed by its own reader in turn, for any file of fewer than
  2^52 lines, and a write past 2^53 − 1 is refused. The store records after the
  line, at the next sequence, naming a line it cannot place by the SHA-256 of
  its bytes, and places an append from what it last read or wrote while the
  file is unchanged; every evidence read or export over the line answers
  `broken_at` at its position, beside the entries on both sides of it; and a
  start over such a chain serves, names the file and the line on standard
  error, closes the epochs a dead process left open and names their decisions
  without a readable effect in `unflushed` gaps, and reports that scope's
  reconciliation `not_run`. An `unflushed` gap is split so that each fits the
  bound of an entry. The policy archive answers `absent` for a version that is
  not a digest. A line of the decision store or of the recovery journal nested
  deeper than the JSON parser descends is read as the malformed line it is,
  like any other.
- A grant is ended when the daemon can no longer load its policy — the file
  deleted, unreadable, not a regular file, not TOML, a document the TOML
  reader raises on, refused by the loader, or any exception from the store —
  within the reload interval, on the connection that holds it and under the
  published reason `policy_version_changed`, rather than being honoured until
  its lifetime ran out. Decisions asked meanwhile are answered
  `policy_unavailable`, where a document the reader raised on used to answer
  `internal`. The policy is opened without blocking, so a FIFO in its place no
  longer stalls the daemon. A sweep that fails on a held connection ends that
  grant and closes the connection. The starter policy of the quickstart and
  the control plane's README say so.
- The README, the control plane's README, `SECURITY.md`, the deployment guide,
  `docs/COMPARISON.md`, `docs/EU-AI-ACT.md` and the landing page say what
  per-user mode, `instrument verify` and an offline check do not establish: in
  every deployment this release provides, a governed program can approve its
  own suspension, and in per-user mode it can also edit its policy; a
  `governed` verdict of `instrument verify` holds for a cooperative program
  only; `confirmed` means a bundle is consistent with itself, not authentic or
  complete; the removal of a chain's last entries is not detected; and a
  declared delegation is validated and then discarded, not recorded. The
  landing page's card « A person in the loop by construction » becomes « An
  approval, one act at a time ».
- The workflows pin every action by a 40-digit commit, with the release it
  stands for beside it, and the `python:3.12-slim` image of the root container
  job by digest. Dependabot proposes updates of the actions and of the locked
  Python dependencies every week. A test reads the workflows with PyYAML
  (`pyyaml==6.0.3`, a test dependency only, not a dependency of any
  distribution) and refuses an action or an image that is not pinned that way,
  a Docker action, and a spelling it cannot read unambiguously.
- The project has a landing page, `docs/site/index.html`, which
  `.github/workflows/pages.yml` publishes to GitHub Pages: one static file with
  no script, nothing loaded from another site and no cookie, light or dark from
  the reader's setting. It says only what the READMEs and the quickstart say,
  says what sayfirst is not, and shows the quickstart recording beside it.
- The index pages of the eight distributions carry the classifiers that
  describe them — the audience, Linux and macOS, the topic — drawn from a
  vocabulary the metadata guard names and holds. `sayfirst-control-plane` says
  what the product is in its first line, carries keywords, and links to the
  issues, to the command line's repository and to its page on the index; the
  pointer guard holds each of those links to the one address decided for it.
  The repository's README and the distribution's open with the same summary.
- `docs/demo/` holds a recording of a selection of the command line's
  quickstart, run against 0.3.3 as published — a GIF and a WebM — with the tape
  that types it, the image it is typed in, and `docs/demo/render.sh`. The
  script renders it in an empty account from the package index and keeps it
  only when the transcript shows, in order, an allow, a denial, a suspension
  and its approval, the export with coverage unknown, and could not ask, and
  the GIF is under 2 MB. The README beside it lists what the recording leaves
  out and where it departs from the quickstart.
- Two documents say where sayfirst stands. `docs/COMPARISON.md` sets five
  other projects, under the four names it was asked about, beside it, one
  sourced cell per fact and "not documented" where their pages are silent, and
  lists where sayfirst is weaker. `docs/EU-AI-ACT.md` says which parts of AI
  Act Articles 12 and 14 the mechanism supports, how far and what stays with
  the deployer, under the dates Regulation (EU) 2026/1744 set, and keeps the
  constitution's article numbers apart from the Act's.

## 0.3.3

- A new distribution, `sayfirst-daemon`, holds the name of the daemon's
  command on the index. It installs no code and declares no command: it depends
  on `sayfirst-control-plane` at the same version, so `pip install
  sayfirst-daemon` installs the daemon. Until this release the index knew no
  project of that name, and anybody could have published one.
- The other seven distributions change in their version and their pins only.

## 0.3.2

Security fixes from a review of 0.3.1. Upgrade the daemon: every boundary,
the command-line client and the demonstration inherit these through it.

- An allow produced by a person's approval no longer carries a grant. A
  boundary holding grants (the default, and what the command-line client's
  instrumented run builds) answered every identical act after that allow from
  its grant, without asking, so one approval could run the act many times in
  one process. It now runs once, and the same act asked again waits under a
  new approval.
- A request body is read up to 65536 bytes; a longer declared length is
  refused `request_malformed` before any of it is read, and a chunked body
  is skipped up to the same bound.
- The socket directory check judges every directory the configured path
  crosses and refuses a link on it that neither root nor the daemon owns;
  the daemon binds, sets and removes the socket under the directory it
  judged. A deployment whose path crosses a link someone else can replace
  no longer starts.
- `sayfirst-daemon down` refuses to run as root, and `up` and `down` refuse a
  quickstart directory that is a link, is not this account's or can be written
  by other accounts, and a lock that is a link; each exits 78, written
  `quickstart: …`, and `down` then signals nothing. A record that is a link or
  belongs to another account is not read as a record.

## 0.3.1

- The published replay harness asks for the answer without the event stream where a
  scenario scripts `signal_channel: false`, so a conforming daemon proves
  `no_grant_without_signal_channel` through both replay commands.
- `sayfirst-conformance replay` and `sayfirstd conformance replay` take
  `--change-policy-command` (and `--change-policy-timeout`): a complete command-line run
  can now be proven. A socket for the policy-change scenario without the command is an
  invalid invocation. The command is given empty standard input, so one that reads it never
  waits on the terminal, and output it prints that is not UTF-8 still fails with its status.
- A daemon that cannot remove its socket on a clean stop says so
  (`socket_left_behind`); in system mode the next start clears it, as before.
- `sayfirst-testing` declares `pytest`, which two of its modules import, and declares
  `referencing` in its `schemas` extra.
- The README's rejection sentence and third command, the replay arrangement and the
  deployment guide's clean stop are corrected.

## 0.3.0

- **`sayfirst-daemon up --quickstart` and `sayfirst-daemon down`.** `up --quickstart` writes a
  commented starter policy and a per-user configuration under `~/.sayfirst/quickstart/` when they
  are not there — by an exclusive create, so a file that exists is never written over — starts
  this same daemon detached, and says « ready » only once that daemon has answered a status
  request; a daemon that refuses to start is reported with its own refusal and its own status.
  `down` stops the daemon `up` started and no other: it signals a process only when the start
  instant the system reports for the recorded id, on the boot it was recorded on, is the one `up`
  recorded (next entry). `serve` is unchanged and is still what the command does when it is given
  no verb: the two verbs live in a package of their own, `sayfirst_quickstart`, which the console
  script now names and which hands `serve` to the server's own command line untouched — the
  server imports nothing from it, and nothing it writes enters the server's information contract.
  The quickstart claims no grade: the one it prints is the daemon's answer to `status`.
- **The quickstart's proof of identity has three answers, on Linux and on macOS.** Whether the id
  `up` recorded still names the daemon it started is read from that process's start instant,
  scoped to the boot it was read on: `/proc` and the kernel's boot id on Linux, the process table
  and the boot session's UUID through `sysctl` on macOS. The answer is ours, gone or unknown.
  `down` signals only ours; it removes the record of a process that is gone, and keeps the record
  of a living process it cannot prove, signalling nothing and exiting `1`. `up` starts nothing
  over such a process either, and keeps its record: a second daemon would write over the only
  record of the first. A daemon already running is reported with the socket, policy and evidence
  it was started on, and a `note:` line for each of them `daemon.toml` now names differently.
- **The boundary stamps a per-run correlation when it is given one.** `Boundary` takes an optional `correlation` and puts it on every ask, which the plane already records on the effect (`correlation_source: boundary_supplied`). The verifier (in the client distribution) sets it, so a governed run's records — which span one connection per grant — are told to be one run's by that token rather than by a shared connection. Additive; a boundary given none behaves exactly as before, and the correlation is not part of a grant's key. The contract generation is unchanged at one.
- **The default local address is the contract's rule.** `default_socket_path` moved from the
  server into `sayfirst_contract.binding.http_unix_socket.addresses`, and the server re-exports
  that same function, so a client can read the rule instead of being handed an address. Additive
  in Python and unchanged on the wire; the contract generation is unchanged at one.
- **`sayfirstd status` and `sayfirstd whoami` take `--socket` as an option.** A per-user profile
  given none is looked for at the per-user default address — `profile_address`, published beside
  the profile it completes — and a failure there names the address nobody typed. A system profile
  is never given one (`64`). **What changes for a caller:** an invocation with no `--socket` used
  to end as a usage error (`2`); it now asks, and answers « could not ask » (`4`) when nobody is
  there.
- **The client a boundary holds its grants through verifies a peer as the transport client
  does.** It read the far end's identity for itself and knew Linux alone, so on macOS every
  governed effect ended in `UnsupportedPlatform`, an exception that is none of the boundary's four
  outcomes. It now reads identity through the contract's shared adapters (`transport.peer`), and
  the two clients report the same problem codes. **What changes for a caller:** a governed program
  runs on macOS; a credential the kernel does not give is `peer_credential_unavailable`; on the
  path a boundary asks through (`SocketClient.hold_decision`), a platform no adapter covers is the
  could-not-ask `peer_identity_unsupported` rather than an exception, while a conformance replay
  still reports such a platform as not applicable; and a grant that does not read is
  `answer_unreadable`, its connection closed, instead of the parser's own `KeyError` or
  `ValueError`.
- **`Boundary(hold_grants=False)`, and the questions a boundary cannot ask are outcomes.** A
  boundary built with `hold_grants=False` asks the control plane for every act and holds no
  grant: a verifier's proof is one recorded decision for each effect it saw, and a grant hit
  records nothing. The default is unchanged. **What changes for a caller:** arguments the digest
  cannot describe — a path that is not UTF-8, a NaN, an object JSON cannot carry — are
  `CouldNotAsk` with `retryable=False`, and the body does not run, where they escaped as a bare
  encoding, value or type error; `CouldNotAsk.retryable` can be `None`, the contract's « cannot
  say » for a request that may have been received and acted on, which used to be rounded to
  `False`; and an allow whose grant the boundary cannot hold — its signal reader did not start —
  runs the act on the answer given and closes the connection, so the next identical act asks
  again, where the failure escaped with the connection left open.
- **A connection can be bounded, a socket that cannot be made is an answer, and a named address
  is absolute.** `connect` (`sayfirst_contract.transport.socket_client`) takes an optional
  `timeout`, in seconds, that bounds every step of a connection — the connect, the peer
  credential, each read and write — and a step past it is `unreachable`; the default is still no
  bound. **What changes for a caller:** a socket that cannot be made (a process out of
  descriptors, say) is `unreachable` rather than the operating system's own error; and
  `profile_address` makes a named address absolute once, against the directory the command ran
  in, where a relative name was resolved again on every connection — so a governed program that
  changed directory could be answered, peer check passed, by another daemon of the same account
  serving that name there.
- **On macOS a daemon given a policy file starts.** Article 8's access walk read each component's
  extended list as one it could not evaluate whenever macOS answered « no list » (no list and
  `ENOENT`), so every policy there was `unknown` and the start refused (`policy_unavailable_at_start`,
  `acl_unreadable`); it also read a symlink's list through the link, which is how `/tmp` failed.
  No list, and a list of denials only — a home folder's default — now grant nothing beyond the
  mode, a link's list is not read (its target is walked in its own chain), and an entry that allows
  something is still not evaluated and still refuses. **What changes for a caller:** a per-user
  daemon, the quickstart's included, starts on macOS with its policy under the home folder.
- **`sayfirstd conformance replay` says the run's own verdict.** The last line is the report's
  verdict — `proven`, `failed` or `unknown` — with exit status `0`, `1` or `3`, as
  `sayfirst-conformance` gives; an invalid invocation replayed nothing, says `unknown`, and exits
  `2`. **What changes for a caller:** a run in which nothing failed but not every server-bound
  scenario was replayed — an expected absence, say — printed `run failed` and exited `1`; it
  prints `run unknown` and exits `3`. An invalid invocation printed `run failed`.
- **`sayfirstd plugins list` reads a configuration without plugins, and refuses a file it cannot
  read.** A daemon configuration with no `plugins` table — the quickstart's `daemon.toml` is one
  — selects nothing, and is listed so. **What changes for a caller:** such a configuration ended
  the command in a traceback. A file named with `--config` or `--composition` that does not read
  — absent, not TOML, not the shape it must have — ended in a traceback and status `1`; it is
  one line on standard error naming the file and the reason, with status `64`.

- The publication checklist carries every act the constitution names, in the order
  they are performed, and a guard fails when one of them stops being a line of it.

## 0.2.0

- The four scoped reads answer from a running daemon, and a third party
  verifies an export with the contract distribution alone.
- The boundary holds a real grant over a real socket: the grant is bound to
  the channel that carried it, and only the event stream a decision may be
  answered on ends its connection.
- Approvals reach the surface: a suspended ask is read, ended by an
  approver, and the next ask runs the body once. An approved approval nobody
  has spent is the one record the store keeps for the life of the process.
- The instrumentation chain runs end to end against a daemon: a governed
  program's effects are asked about first, and the chain the daemon kept is
  read back through the transport.
- Every distribution of this repository moves to this version together. The
  contract generation is unchanged at one: a version is not a generation,
  and no client negotiates one.

- The mechanism that publishes these distributions exists, and an operator's
  tag is the only act that starts it — article 0 still decides when that act
  may be taken. The release workflow does nothing on ordinary traffic — no
  branch, no pull request, no schedule — and a tag whose name gives the
  version every distribution here carries builds all seven, checks the
  artefacts with a pinned checker, and uploads them through trusted
  publishing into the deployment environment named for that purpose. The
  person who publishes is asked to put a reviewer on that environment;
  whether it demands one is a setting of the repository that no file here can
  read. No token is stored anywhere: the index verifies the workflow's own
  identity. A tag naming any other version is refused before the build and
  publishes nothing. The same workflow can be started by hand, and then it
  builds and checks and publishes nothing at all — the input that asks to
  publish is refused by name, first, before anything is checked out, because
  an input wired to nothing is a trap for the next operator. The three tools
  that cut the release — the environment tool, the artefact checker and the
  step that uploads — are pinned to one version each; the checkout and
  artefact actions stay on their major tags, and so does the action that
  installs the environment tool: it is pinned to a major tag itself, while the
  tool it installs is pinned to one version.
- `scripts/release_version.py` is the one reader of the version this tree
  would release. It walks the project files rather than holding a copy of the
  number, refuses a repository whose distributions disagree — naming them —
  and answers whether an expected version is the one they carry, which is what
  the tag is checked against. The changelog guard reads through it, so a
  release section missing for the version being cut is red before a tag exists.
- `docs/NEUTRALITY.md` publishes the count article 18 asks for at each
  release: one row per release, newest first, with the rule it was counted by
  and who counted it. The row for this release says « not reported ». The
  number is measured on the other side of the boundary, this repository holds
  nothing that could check it and says so, the request went out and had not
  been answered when this release was cut — and an absent count is published
  as « not reported », never as a zero, because zero is a measurement and the
  two mean opposite things to a reader asking whether this core is drifting.
- `docs/publication-checklist.md` is one page for the person who publishes:
  the acts no workflow can take — confirming the public repository name, the
  display name the index shows, the reviewer on the deployment environment,
  the request for the count above — and a record of what a dry run of the
  release mechanics proved and what no dry run can.
- Every dependency of this repository must ship the TEXT of its licence, and
  not only an identifier claiming one (article 15). A classifier or a licence
  expression with no licence file behind it is somebody else's code
  redistributed with nothing attached to it, and it is now refused by the same
  guard that holds the closed list of licences; the one way in is an entry in
  the exception register naming the licence text actually found. This changes
  what a contributor's gate refuses.

- The constitution's Guard column is honest for every article: each clause of
  each Guard paragraph now names a mechanism this tree runs, admits one of the
  three deferrals and says what it defers, or cites the article that owes the
  rule. `tests/test_guard_column_is_traceable.py` reads the column back out of
  the tree clause by clause, and the sixteen rows it carried as expected-red
  under that rule are deleted: `RULE_FIVE_IS_RED_TODAY` is empty, and the
  dictionary and its parametrisation stay in place so that the next row found
  red is recorded where a repair cannot land while still claiming to be
  pending. Nothing normative moves — only Guard paragraphs — and the
  deferrals that remain are the ones this tree really has: no adapter keeping a
  governed record in a database, so no transaction to set a scope inside
  (article 5), the semantic firewall and the required statuses of a repository
  this one cannot read (articles 4 and 16), exclusivity and interval-driven
  re-evaluation of the integrity grade (article 7), the two ports the
  conformance kit does not reach and the subcommand a plugin contributes
  (article 8), the packs and their notes, which live in the client repository
  (article 9), the sweep of a connection that holds no grant and asks nothing
  (article 10), the provenance review and the body of a pull request
  (article 14), the corporate agreements (article 15) and a process this
  repository does not start (article 17).
- Three of the reasons the column carried from the reading of 2026-09-06 were
  overtaken by the tree and are recorded as overtaken rather than repeated.
  Article 17's two telemetry tests exist and run, so the row names them, the
  workflow that runs them and the guard that holds that leg reaching them, and
  keeps « cannot verify » only for a process this repository does not start.
  Article 15's third check has a producer:
  `scripts/check_developer_certificate_of_origin.py` and
  `tests/test_developer_certificate_of_origin.py` were already named in the
  row, and the dependency checker and the SPDX and NOTICE checks now are too.
  Article 12's port serves both approval operations over the socket, and the
  row names the end-to-end case that puts a person's act to a real daemon, the
  conformance kit the multi-signature provider is judged by, and the member
  that carries the person who acted.
- Article 9's Guard stops understating what exists. The instrumentation engine,
  the instrumentation verifier and three convenience packs are published in the
  project's command-line client repository, not absent; what this repository
  builds none of is still said, and what this branch runs against a real daemon
  is now named — the engine under the shipped subprocess pack, and the verifier
  against every pack that client ships. `instrument apply`, the committed code
  modification, refuses with a stated reason and gets a clause of its own.
  Article 3's Guard stops saying that no structure is yet declared an
  observation: the daemon's own event log is the information contract's first
  observation, declared under the role `trace`, and the row cites the guard
  that holds that declaration.

- `configuration_writable_by_principal` joins the published problem codes,
  additively within contract generation one, under article 8 and in the class
  `refused`: a daemon in system mode now refuses a decision request from a
  principal with effective write access to the configuration file it was
  started from, or to a directory that file could be replaced through, and says
  so under a code of its own. It is a `403` on the decision operation and is
  never retryable — the question was received and rejected, and asking again
  changes nothing until the file's permissions do. It is the sibling of
  `policy_writable_by_principal` and deliberately not the same code: an
  operator told only that a principal "could write the policy" would not learn
  that what it could write was the file that chooses which file the policy is,
  where the evidence is kept, which group is admitted and which plugins are
  composed. A client of an earlier generation reads an unknown code, which is
  never read as a refusal, so nothing is widened by not knowing it.
- The same file gains the other protection article 8 asks for, at start:
  `Settings` now carries the name the configuration was read from, and a
  system-mode daemon refuses to start on one that anyone but root or its
  administrator group could write or replace, with the server-side reason
  `configuration_unprotected` — the file, the component that decided it, the
  rule that decided it and the account that looked. The check is the whole-name
  effective-access walk the policy authority already receives, applied through
  a new adapter that holds no reading of its own, and it is made before
  anything else a start could refuse over. The consequence worth an operator's
  attention is the one the article draws: a program run as root, or run as the
  administrator group, obtains no decision in system mode — root can write every
  file there is, and a configuration group-writable by the administrator group
  starts, since that group is exactly who the article allows to write it — so a
  governed program must run as some other principal. What the per-request check
  reads is the group the program runs as, the one its peer credential carries; a
  principal admitted through a named supplementary membership is not refused by
  it, as it is not by the policy authority's own per-connection check. Mode
  `0640` is the layout that admits a group to the socket without making a
  program run as that group a configuration writer. Nothing changes in
  per-user mode, where the configuration and the daemon belong to one
  account, and nothing is claimed at all when the daemon
  was started with no `--config` to read. The limitation this closes was entry
  4 of `docs/exceptions.md`, which is now closed rather than renewed, with the
  date and the mechanism; `SECURITY.md`, `docs/deployment.md` and article 8's
  own Guard say what the daemon refuses in place of what an operator had
  instead.

- This repository's end-to-end suite runs the client distribution's
  instrumentation verifier against every pack that distribution ships, and
  fails unless the verifier's own report names each one as inspected
  (article 9); the public workflow checks out no client beside this tree
  today, so in that gate these cases are reported skips until a leg holds
  the client. The assertion belongs
  here rather than beside the packs because what it reads is a chain a real
  daemon wrote:
  `packages/control-plane/tests/e2e/test_the_verifier_inspects_every_shipped_pack.py`
  designates every shipped pack, walks one point of each from a program's own
  code, and takes the shipped set from that client's package data and the
  inspected set from the report — never from the command line, which is the
  set a run could copy from its own invocation without having watched
  anything. The verdict is watched firing beside it: the same program, run
  with nothing in front of its effects, comes back `ungoverned`, and a shipped
  pack the program leaves alone comes back `not-exercised`, which is never a
  pass. Two limits are stated because the claim is no stronger than they
  allow. A tree with no client checkout beside it cannot verify a pack it does
  not hold, so those cases are reported skips and never passes — and the
  public workflow is such a tree today. And a pack whose declared capability
  the published ask schema refuses cannot be governed by this plane at all: no
  policy rule can name that capability, no question about it can be put, and no
  run can report every point governed. The case that would prove every point
  governed carries exactly that as its reason for as long as such a pack is on
  disk — the condition is read from the packs themselves, so where there is
  none the case is a live green assertion instead.
  Article 9's Guard is amended to name the mechanism, and to keep the
  packaging test — which runs in that distribution's own gate, not this one —
  as the admission it is.

- `person` joins the published `approval-result`, additively within generation
  one: a wait somebody approved or rejected carries the reference of the person
  who acted, and a wait nobody acted on carries no such member at all — absent
  rather than null, because null would be a person the record does not have. It
  is the connection's verified principal, as it always was; what changes is that
  a reader of `read_approval` can now see who acted, where before it could see
  only that somebody had, and an approval is the one record in this core that
  exists because a person acted. A client of an earlier generation keeps the
  member it does not know, and neither client sends one: the resolution request
  still defines no member that could name a person. The shipped conformance fake
  names a person too — one of its own making, since a fake has no verified peer
  to read — so a resolved document read from it is not one that names nobody.
- The daemon composes a bounded, readable sink for its own event log in place of
  the no-op it composed before. `approval.resolved`, `approval.refused`,
  `approval.expired`, `approval.forgotten` and every other entry the core
  records went nowhere, which made the event log a mechanism indistinguishable
  from absent. The sink keeps the most recent entries, gives each one a
  sequence, and counts what it dropped past its bound, so a reader can tell
  "nothing happened" from "the sink lost it". It is an observation and never
  evidence: it is held in memory, a restart loses it, no operation of this
  generation serves it over the socket, and no decision is taken from it. The
  evidence chain remains the authority for what the daemon decided.
- The approval sweep reads what is due instead of walking the store. Both halves
  of it — ending the waits that ran out, and forgetting the records nothing can
  still need — sorted every reference the store held, on every decision request
  and every held-grant wake, so the cost of one request grew with everything the
  process had ever suspended. Two due-time indexes answer the same question from
  their front. What the sweep ends, what it forgets and the order it reports
  them in are unchanged, the approved approval nobody has spent is still never
  forgotten, and the store's record remains the authority the indexes are only
  a hint about.
- The daemon keeps a connection open after a document answer. Only the event
  stream a decision may be answered on ends its connection, and it ends it
  because the grant is bound to the channel that carried it (article 10); every
  other answer the decision surface writes — a decision read, the policy
  status, an ask the request did not select the stream for, and every refusal —
  now leaves the connection good for the next request, and no longer publishes
  `Connection: close` for one. A caller that read a decision and then its policy
  status paid a connect and a peer-credential verification for the second, and
  rule C4 forbids a client re-opening an address silently, so the cost was
  visible in every caller. Nothing about the stream moves: it still publishes
  the close, the write side is still shut down when it ends, and a grant still
  ends with its channel. The project's own transport keeps `reconnect()` and
  keeps needing it for a far end that does close.
- The shipped conformance fake serves all four reads the binding declares. A
  decision read back by reference and the policy status answered
  `operation_unknown`, so a third party could not build the pair a published
  read exists for — ask, then read back what was answered — against the fake at
  all. The decision read answers the published record and the refusal
  `decision_not_found` at the status the binding lists; the policy status
  answers `unknown` for a projection this fake keeps none of, which is the
  honest third value (article 2). A write to either target is now the method
  refusal rather than a missing route.
- The fake's two evidence reads answer from a real chain. The page and the
  export were placeholders — no entries and a verdict written by hand — so a
  conformance client could read their shape and nothing else, and the one thing
  an evidence read exists for, a chain that verifies, was proven only against
  the daemon. Entries are now placed with the published `chained_document` and
  judged by the published `verify_chain`, a page carries the grade entry its
  status read reports and then each decision's effect, and an export carries
  the v3 digest and the exact policy bytes its effects name — so an export the
  fake serves is one a holder of the contract distribution alone can verify. A
  range over a scope with no entries answers the verifier's `unverifiable`
  rather than an emptiness written here.
- The published evidence recipes move to `sayfirst_contract.evidence_recipes`,
  and `sayfirst_contract.evidence` re-exports every one of them, so no import a
  consumer writes moves and no recipe, hash or verdict changes. The split is a
  rule rather than a tidiness: the module it moved out of also holds the offline
  export verifier, which re-derives a recorded decision from the archived bytes,
  and re-deriving a decision is deciding — which article 1 keeps away from every
  boundary and every server, the shipped fake included. A writer that only
  places an entry, or a reader that only checks a chain, now reaches the recipes
  without reaching the evaluator, and the guard that resolves those import
  graphs is unchanged and still fails on a planted reach.
- `NegotiatedClient` forwards the decision read and the policy status, which
  the client protocol declares and it did not carry. A caller that negotiated
  the generation and then asked for either got an attribute error rather than a
  result.

- Within generation one, an entry whose `preimage_version` this distribution
  holds no reader for verifies as `unverifiable`, naming the sequence and the
  version, where it previously verified as `broken_at`. No recipe changes, no
  hash moves and no entry that verified before verifies differently now. What
  moves is a claim: `broken_at` is a negative fact about the chain, and a
  verifier that does not hold the recipe established none — the entry may be
  perfectly sound under a recipe published later (article 2). A reader that
  treated `broken_at` as « the chain is damaged » was reading a claim the
  verifier never made. An entry the declared recipe cannot be applied to at all
  — a delegation that is not a chain of principals, an instant outside the
  calendar — reaches the same verdict for the same reason. The daemon's
  verifier and the offline verifier in the contract distribution move together,
  and the published vectors are what hold them apart.
- The offline export verifier answers a verdict for every document it is
  handed, which is what its own description already promised. Six shapes used
  to raise instead: entries out of order and an entry of another scope, which
  are now `unverifiable` verdicts because a bundle's content is never the
  caller's argument error; a principal whose delegation is not a chain, and one
  whose delegation names something that is not a principal, both while a hash
  was being recomputed; an instant outside the calendar, which arrives as an
  arithmetic error and so passed every clause that named a value error; and a
  served grade that names no connection. The verdict gains one issue name,
  `chain_unverifiable`, beside `chain_damaged`, so that a range nothing could
  be established about is not reported as a range found damaged.
- A reply lost to a request that asks for something to be DONE — a decision, a
  person's act on a suspension — now reports `retryable` as null rather than
  true. The far end may have taken and recorded the act before the reply was
  lost, so nothing in a client may say that sending it again is safe; a request
  that never left the client took nothing, and keeps the retryability the
  registry publishes. Both clients of this contract move together, and the
  registry says so itself: the published `meaning` for `unreachable` now names
  both cases — the control plane could not be reached, or a write's reply was
  lost, in which case the occurrence states no retryability — so a third party
  implementing from the registry alone does not read the code as a licence to
  ask again. A caller
  that read `retryable` as a licence to repeat a decision now reads « unknown »
  and weighs it, which is the three-valued rule of article 2 applied to the one
  flag that can cause a second effect.
- A 200 whose body is not a document of this generation is reported as
  `answer_unreadable` rather than `unreachable`. The control plane WAS reached;
  what arrived cannot be read, and those are different facts (articles 1 and
  2). Both codes are could-not-asks, so no caller's classification moves and no
  exit code moves; what does move is the answer's retryability, which becomes
  the unknown the registry publishes for the code, where the code it replaced
  published true.
  The readers of a 200 report the same code for a body that is an array or a
  number rather than an object, and for a numeric member past the range an
  integer can hold, which used to escape the readers as an arithmetic error.
- The refusal a client mints when the generation it is asked for is not one it
  speaks takes its `retryable` from the registry that publishes the code, like
  every other problem this distribution builds. No observable change: the flag
  was written by hand and agreed with the published column. What changes is
  that it cannot silently stop agreeing.
- A peer that resets a grant's stream is the end of that stream. Article 10
  ends a grant when its channel ends, and a peer that reset is gone, so the
  holder's iteration finishes rather than raising a connection error the holder
  has to classify for itself — which is also what a real daemon looks like when
  it stops. A signal this generation cannot read still raises, unchanged: that
  one may be the signal that ends the grant.
- The problem-code registry gains a `class` member, within generation one: every
  published code says whether it is a `refused` — the question reached the
  control plane and was rejected — or a `could_not_ask` — no answer about the
  effect exists, so an effect that has not started does not start (article 1).
  Additive: no code is removed, no status moves, no meaning changes and the
  generation does not move. What it settles is a disagreement between the two
  clients of this contract, which each derived the class for themselves and
  derived it differently; both now read the one published column, and so does a
  code the reader does not know, which is a could-not-ask and never a refusal.
  Seven codes the decide route answers at 503 are now read as could-not-asks by
  the binding's client, which had read four of them as refusals —
  `decision_store_unavailable`, `policy_archive_unavailable`,
  `peer_credential_unavailable` and `principal_groups_unavailable`; a store or a
  directory that gave no usable answer took no decision, so a caller was being
  told it had been refused. `evidence_store_unavailable` moves the same way on
  the two evidence routes, for the same reason: an evidence authority that could
  not be read answered nothing about the range that was asked for. Sixteen codes
  are now read as refusals by the transport, which had read them as
  could-not-asks — `approval_resolved`,
  `approval_unknown`, `decision_not_found`, `delegation_invalid`,
  `evidence_range_invalid`, `generation_missing`, `generation_unreadable`,
  `generation_unsupported`, `member_unknown`, `operation_unknown`,
  `policy_writable_by_principal`, `principal_refused`, `request_malformed`,
  `scope_invalid`, `scope_refused` and `scope_required`; each is a verdict the
  daemon reached on the question it was given, so a caller was being told no
  answer existed when one did. A client that renders the two with distinct exit
  codes moves with the column.
- What the class column classifies is what the control plane PUBLISHED. A
  problem a client mints for itself — no address it could open, no answer it
  could read, a generation it does not speak, its own profile pinned to one it
  does not speak — is a « could not ask » by construction, whatever code it
  carries, because no control plane answered at all (articles 1 and 2). The
  same code is minted on both sides of the wire, `generation_unsupported`
  above all: a daemon that will not speak this generation has received the
  question and rejected it, and a client that will not speak the daemon's has
  dialled nothing. So the fact travels on the problem value, set where the
  value is made, and is never inferred from the code.
- The published fake reads the class column too. It already took each code's
  retryability from the registry; it now takes the class from the same row
  rather than deciding it, so `internal` answers « could not ask » from the
  fake as it does from both real clients. A consumer whose governed program
  passed against the fake and failed against a daemon on that code is the one
  outcome a conformance fake must not produce (article 13).
- Recipe `sayfirst/policy-evaluation/v1` accepts the rule member
  `review_deadline_seconds`, from this distribution version on. The identifier
  keeps its meaning: the member bounds a suspension's wait, no rule of the
  recipe reads it, and no triple any policy ever yielded moves — only bytes
  that used to re-derive `unverifiable` with cause `policy_unparseable` now
  re-derive their triple. Rule 2 names the member and states the one lane by
  which a later member that no rule reads may join it; a member any rule reads
  still mints a new identifier. Six vectors and one rederivation carry it:
  the member on a `suspend` rule re-deriving as before, each out-of-bound
  value refused, and the member misplaced on an `allow` rule re-deriving
  unparseable.
- Two decision reasons join the published enumeration within generation one:
  `approval_granted` and `approval_rejected`, what a re-ask of a suspended
  question answers once one person has acted. Additive: the three outcomes of
  article 1 are unchanged, a reader of this generation reads an unknown reason
  as unknown, and they appear in every enumeration that lists a reason — the
  decision result, the decision record, both evidence-entry schemas and the
  attribute registry.
- Both of those reasons now carry a shipped fixture. `review_approve` and
  `review_reject` each script the re-ask of the question their person answered
  and assert what it is answered — an allow on the first reason, a deny on the
  second — so each is proven by a named test against a shipped fixture rather
  than published and unreachable (article 13). The scenario document gains one
  optional member to carry it, `then.expect.after_resolution`: the generation
  does not move, every existing scenario parses unchanged, and a scenario that
  omits it scripts no re-ask. The reader that refuses an unknown scenario
  member ships in the same distribution as the fixtures it reads, so a consumer
  that takes the new fixtures takes the reader that accepts them.
- Two problem codes join the decide route within generation one, both
  could-not-asks at 503: `approval_provider_unavailable`, the approval provider
  gave no usable answer so the suspension could not be put to it, and
  `decision_contended`, another ask of the same question holds the one
  execution its approval authorises. Neither is a denial and neither takes a
  decision; a client of this generation that does not know a code cannot render
  what it means, so both are announced here.
- `approval_provider_unavailable` joins the resolution route within generation
  one, at the 503 it already carries on the decide route, and its published
  meaning now names both directions of the port: a suspension that could not be
  put to the provider, and a person's act that could not be applied to one.
  Additive — no code is removed, no status moves and the generation does not
  move — and it closes a could-not-ask that was answered as something else: a
  provider whose backend is down left the person who clicked approve reading a
  refusal, for a component outage that decided nothing and recorded no act
  (articles 1 and 2). The record stays pending and the code is retryable, so
  the act may be made again once the provider answers.
- The walking skeleton publishes `PrivacyRedactor` version 1 and
  `ApprovalProvider` version 1. Nothing is deprecated yet.
- `PrivacyRedactor` version 1 is one interface, declared once: a bounded
  capture in, a `Redaction` out. The skeleton had shipped two declarations
  under that name and version, and the daemon could compose only the no-op;
  it now composes the provider the configuration names, the conformance kit
  judges by one rule under both of its entrances and is proven against a
  second implementation, and a repository guard fails on a second
  declaration of any interface version (article 8).
- The durable decision lifecycle. The decision authority is a file per scope
  under the evidence root, so a daemon explains after a restart the
  decisions it took before it; the exact bytes of every policy version a
  decision names are archived before the decision; the effect entry carries
  the decision's reason, rule, digest, correlation and its source, principal
  references, evaluation recipe and store position inside its hashed body;
  an export attaches the policy bytes and is digested under manifest v3; and
  the contract distribution gains `sayfirst_contract.evidence`, the complete
  offline verifier, and `sayfirst_contract.retrospective_policy`, a
  historical evaluator that never authorises an effect. Response members
  added within generation one: `principal_references`, `evaluation_recipe`
  and `correlation_source` on decisions; the new-writer effect body, the
  `unflushed` gap reason and the `recovery` kind on evidence entries;
  `manifest_version`, `policy_versions` and `recovery_context` on exports;
  `decision_store` on the status result, where a scope whose authority
  cannot be read is `not_run` with null counts, never `disagrees`; problem
  codes `decision_store_unavailable` and `policy_archive_unavailable`. Two
  new internal ports at version 1: `PolicyArchive`, and `DecisionStore`
  gains `location()` and answers a position from `append`.
