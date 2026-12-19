<!-- SPDX-License-Identifier: Apache-2.0 -->
# Exception register

Article 0 keeps this register for a property relaxed for a named surface, for a
stated reason, with compensating evidence and a restoration condition. An
exception without a way back is an amendment and is treated as one, through the
procedure of article 16. Nothing here makes an unknown input more permissive
(article 3).

An entry whose restoration condition has been met is **closed here rather than
deleted**: it keeps its number, says on what date it closed and by what
mechanism, and drops the four parts a live relaxation carries, because it
relaxes nothing any more. A register that removed what it retired would stop
being a record of what was ever relaxed, and a reader meeting a citation of an
entry number would find nothing where the relaxation had been.

## 1 — The policy authority surface carries no `scope`

**Article relaxed.** Article 5: "scope is a field of every port that carries a
record and of every persisted structure."

**Named surface.** `LoadedPolicy`, `ProjectedPolicy`, `PolicyStore.load`,
`PolicyProjection.rebuild` and `PolicyProjection.current`, and no other port
operation or structure. `Decision`, `DecisionStore.append` and
`DecisionStore.get` carry `scope` and are not covered.

**Stated reason.** the policy authority is one administrator-owned file whose rules each carry their own scope, so no single scope is true of the file, of a load of it, or of a rebuild from it; making the read per-scope would make the published policy status scope-dependent, which needs a request member that a contract generation must define.

**Compensating evidence.** Every rule of the authority carries its own `scope`,
matched exactly with no wildcard, so the partition article 5 asks for holds
inside the file and is exercised by the evaluation tests. The scope register in
`architecture/scope.py` names each exempt operation and structure one by one,
and the architecture test enumerates the ports and the persisted structures and
fails on one that is neither scoped nor named here — including one added later.
The decision authority, which is the governed record this block writes, carries
`scope` on the structure and on the read, and its store refuses a read that
names none.

**Restoration condition.** The exception ends when the policy authority is read
per scope. That makes the policy status answer scope-dependent, which needs a
request member that a contract generation must define. Generation 2, opened by
release 0.4.0, did not define one, so the condition is met by the first
generation that defines a request member naming a scope for the policy status,
and this entry is removed in the same change. This condition was moved on
2026-12-16: it used to say that it would be met at the latest with the block
that opens generation two, and generation 2 did not define a per-scope policy
status request member.

## 3 — The policy archive carries no `scope`

**Article relaxed.** Article 5: "scope is a field of every port that carries a
record and of every persisted structure."

**Named surface.** `ArchivedPolicy`, `PolicyArchive.keep` and
`PolicyArchive.read`, and the content files the file adapter keeps under the
evidence root, one per policy version, named by the digest of their bytes.
`PolicyArchive.location` carries no record. Nothing of entry 1 is extended by
this entry: entry 1 concerns reads of the live policy authority, and this one
concerns the historical bytes a decision names.

**Stated reason.** the archive keeps the exact bytes of the one administrator-owned policy file under the digest a decision names, and no single scope is true of those bytes; a scoped archive needs scope-addressed policy versions, which generation one does not define, and the legacy whole-file blobs are retained under this exception until every decision and chain segment naming them has been retired with declared loss

**Compensating evidence.** A version is addressed by content and by nothing
else, so an archive read selects nothing by scope and partitions nothing: the
decision that names a version carries its own `scope`, and the export that
attaches the bytes is read per scope. The scope register in
`architecture/scope.py` names each exempt operation and structure one by one,
and the architecture test fails on one that is neither scoped nor named here.
The deployment documentation discloses what the exception costs: every
principal admitted to export a scope receives the whole policy file of every
version an included effect names.

**Restoration condition.** The exception ends when policy versions become
scope-addressed. From that generation on, new decisions name scoped versions
and use a scoped archive; the legacy whole-file blobs are retained under this
entry until every decision and every chain segment that names one has been
explicitly retired with a declared loss, then removed with this entry in the
same change. The condition is reviewed when that generation opens; an
inability to keep this way back is an amendment under article 16, never an
indefinite waiver.

## 4 — Closed on 2026-09-16: the configuration file's effective access in system mode

**Closed, not renewed.** This entry relaxed article 8's two protections of the
configuration in system mode — "at start, the daemon refuses a configuration
that anyone but root or its administrator group could write or replace; per
connection, it refuses a decision request from a principal with effective write
access to the configuration or to a directory that would let it be replaced" —
because no code implemented them: `load_settings()` read the configuration as
TOML and kept no path, so neither the start path nor the decision path had a
file to check, and both checks that did run read the policy authority, which is
a different file. The entry is kept here, closed, rather than deleted, because
a register that drops what it retired stops being a record of what was relaxed.

**The mechanism that closed it.** Exactly the three things article 8 named as
its own way back, and nothing else.

- `Settings` carries `configuration_path`, the name `load_settings()` opened,
  made absolute against the working directory and never normalised — `normpath`
  collapses `link/..` before any component is looked at, and the component a
  `..` pops decides which file the name reaches. A deployment started without
  `--config` read no file and carries `""`, and nothing is claimed about a
  configuration nothing read (article 2).
- `bootstrap.compose` applies at start the effective-access check the policy
  authority already receives, through a `FileConfiguration` adapter beside the
  policy store's, which hands the configured name to the same walk in
  `access/effective_access.py` and holds no reading of its own. It is applied
  before anything else the start
  could refuse over, including the early return for a deployment that named no
  policy authority: whoever can write the configuration chooses the address,
  the admission group, which file is the policy authority, where the evidence
  is kept and which plugins are composed, so a start that checked those and not
  this one checked whatever the writer chose. An `unknown` verdict refuses like
  an exposed one (article 3). The refusal is `configuration_unprotected`,
  naming the file, the component that decided it, the rule that decided it and
  the account that looked.
- `DecisionService` applies the same walk per decision request, beside the
  policy check and after it, under a code of its own:
  `configuration_writable_by_principal`, article 8, class `refused`, not
  retryable, additive within contract generation one. Two facts, two codes: an
  operator told only that a principal "could write the policy" would not learn
  that what it could write was the file that chooses which file the policy is.
  The principal crosses to the check as the two integers the question is about
  rather than as a structure, so nothing of the core is handed out (article 3).

**What holds it.**
`packages/control-plane/tests/integration/test_configuration_access.py` holds
the walk applied to the configured name — protected, exposed at a stranger's
write, exposed at a directory the file could be replaced through, and giving
the same verdict as the policy authority's own adapter for the same name — and
holds both wirings: the start refusing under its own name before anything else
it could refuse over, and the decision path refusing the writer, refusing the
principal that could replace the file through its directory, and serving
everyone else. Three guards no ordinary runner can hold run in the root
container, because `assemble()` refuses system mode below uid 0 and the
expectation the start applies admits root as the only owner:
`test_a_configuration_a_stranger_can_write_refuses_the_start_by_name`,
`test_a_configuration_only_root_and_the_administrator_group_can_write_starts`
and
`test_a_program_run_as_the_administrator_group_obtains_no_decision_but_is_admitted`,
the last of which also holds the other half of the article's sentence — the
administrative commands of that principal are served and graded.
`packages/control-plane/tests/identity/test_platform_coverage.py` holds the
three against the workflow leg that owes them, so a guard that stopped running
is a failure and not a silence.

**What changed with it.** `SECURITY.md` and `docs/deployment.md` no longer tell
an operator that they have ordinary filesystem permissions and nothing else;
each now says what the daemon refuses, and both consequences of the article —
that a governed program must run as another principal, and that a program run
as root, or run as the administrator group, obtains no decision in system mode,
since a configuration group-writable by that group starts and that group is
exactly who the article allows to write it. What the per-request check reads is
the group the program **runs as**, the one its peer credential carries; a
principal admitted through a named supplementary membership is not refused by
it, as it is not by the policy authority's own per-connection check, so the
file's permissions and not this refusal are what protect the file. Article 8's
Guard names the mechanism in place of its admission. The new code is announced
in `CHANGELOG.md`.

## 5 — The core's own approval provider is certified as a pair, not alone

**Opened.** 2026-09-20.

**Article relaxed.** Article 8: "The project ships a conformance kit,
`sayfirst.testing`, with a contract test suite per port; a provider that does
not pass it is not a provider."

**Named surface.** One registration — `SINGLE_APPROVER_REGISTRATION` in
`plugins/defaults.py`, whose factory builds `SimpleApprovalProvider` from
`application/approvals.py` — and nothing else. Every provider written
elsewhere, and both shipped privacy providers, are put to the published suite
whole and unassisted. What is relaxed is *alone*, not *passes*: this provider
is run against the unchanged published kit, with the two writes the core does
for it in the daemon supplied around it, and it passes.

**Stated reason.** the published kit drives a provider that **opens** its own
suspension and **ends** it; the registered one does neither, and cannot be made
to do either without taking authority the core holds. It cannot open, because
what makes a re-ask the same ask — the connection's principal reference and the
ask's arguments digest — is the `Question` inside the core's record and is not a
member of `ApprovalRequest`; a provider opening its own wait would have to
invent both, which moves the authority over what a re-ask is matched by out of
the core (article 3), and a wait opened under an invented question is a wait no
re-ask finds and a second human asked for an effect already approved. It cannot
end, because the one writer of a resolution is `write_resolution` under the
store's lock (article 12), and refusing a second act on a resolved approval —
which the kit requires of a provider on its own — means holding that state in
the provider, which is the defect that writer exists to fix: a provider from
elsewhere left the wait pending after answering a person, and the act was
recorded and then discarded. So passing the unchanged kit unassisted requires
exactly the two moves this divergence was found by, and both are worse than the
divergence.

**Compensating evidence.** The unchanged kit is run against the object the
registration's own factory builds, with the core's two writes supplied around
it:
`packages/control-plane/tests/test_default_providers.py::test_the_two_open_providers_pass_the_published_contract_suites`.
Nothing of the kit is relaxed for it — every act goes through the same guarded
seam and the same derivation rule, the forged suspension the kit never issued
is refused, the approve and the reject case are each driven through the whole
fixture, and a second act on a terminal approval is refused. What the provider
cannot do alone is held at exactly the two boundaries, so a change that quietly
moved either write into the provider fails:
`test_the_registered_provider_alone_stops_at_the_two_writes_the_core_owns`.
This entry is named by
`test_the_exception_register_records_why_the_registered_provider_is_certified_as_a_pair`,
which fails when the entry is removed or closed while the divergence stands. The
provider's own behaviour is held besides by `tests/test_approvals_store.py`,
`tests/test_approval_routes.py` and `tests/test_decisions_approvals.py`.

**Restoration condition.** The exception ends when the port carries a published
shape for a provider that takes up a wait its core keeps — the kit given a
published seam through which the core's opening and its writer are supplied, in
place of the fixture a test holds today, or a second interface version whose
request carries the question. From that generation on the registered provider is
run against the published suite through that seam like any other, the fixture in
`test_default_providers.py` becomes the published one, and this entry is removed
in the same change. Until then the relaxation is one word wide — *alone* — and
an inability to keep this way back is an amendment under article 16, never an
indefinite waiver.

## 6 — Release 0.4.0 opens contract generation 2 without a request for comments

**Opened.** 2026-12-16.

**Article relaxed.** Article 16: "Decisions that change a public contract, a
plugin interface or a constitutional article go through a request for comments,
open for comment for fourteen days, decided by lazy consensus among maintainers
and, failing that, by the lead." `GOVERNANCE.md` states the path as an issue
titled `RFC: …`, fourteen days open, lazy consensus, then the lead.

**Named surface.** The Article 16 procedure for one change, and for nothing
else: the opening of contract generation 2 by release 0.4.0. No request for
comments was opened for it at all; this is not a shortened comment period. No
other change, release or article is covered, and the exception is not a
precedent.

**Stated reason.** the security fixes that generation 2 carries were already
public on `main`, and the published release 0.3.3 remained affected; holding the
release back for the fourteen days of a request for comments would have left its
users exposed for that time.

**Compensating evidence.** The fixes were already public on `main` before the
release, so the release adds no disclosure. Each block of the release was
reviewed adversarially by a separate reviewer before it was merged, and the
generation-2 block was reviewed again, on a different model, until it was
accepted; no human or organisationally independent review is claimed. The
tag is cut only on a commit whose whole gate is green on the default branch,
as `docs/publication-checklist.md` requires: the whole suite, the format and
lint checks, and `build_contract.py --check`, which holds the generated
artefacts to their sources. Generation 1 is kept byte for byte as
release 0.3.3 published it and is served beside generation 2 until its
deprecation window ends, so no client is cut off by this exception
(`CHANGELOG.md`, release 0.4.0).

**Restoration condition.** A request for comments titled
`RFC: contract generation 2` is opened on the project's issue tracker when 0.4.0
is published, and held open for fourteen days. At their end the lead decides as
article 16 says. A change the request leads to goes into a later generation, and
never into generation 2 as published. Comments on generation 2 are welcome
there. The entry is closed here, by the mechanism
the introduction of this register describes, when that request closes. If no
such request is opened, the exception has no way back and is an amendment under
article 16, never an indefinite waiver.

The request was opened on 2026-12-17, the day after the release, as issue 28 of
the project's issue tracker,
<https://github.com/fredaime/sayfirst-control-plane/issues/28>, and stays open
until 2026-12-31, fourteen days. The entry is not closed: it closes when that
request closes.

## 7 — The project's open-source repositories and distributions are published before the marks are filed

**Opened.** 2026-12-19, by the lead.

**Article relaxed.** Article 0: "Nothing may be published under it — no
package on an index, no public repository, no announcement — until the marks
are filed." The first line of `docs/publication-checklist.md`, "File the marks
for the name", is not ticked.

**Named surface.** The project's open-source work under the Apache License 2.0,
and nothing else: its public repositories, the distributions they declare on
the package index, and announcements of them, the project's website included.
This records publications already made — the three public repositories and the
distributions published since release 0.3.3 on 2026-10-01 — as well as later
ones of the same kind. No private product, service or organisation is covered,
and no use of the name other than as the name of these open-source repositories
and distributions.

**Stated reason.** the name is already public on the package index and on the
hosting platform; holding announcements back until the filing withholds from
readers the published audit and the limits each release states, and adds no
protection to a name that is already in public use.

**Compensating evidence.** No page, package or post of the project claims a
filed or registered mark: `TRADEMARKS.md` applies its rules to the name "once
filed", and no ™ or ® sign is used. Only the maintainers publish under the name
on public indexes (`TRADEMARKS.md`). The checklist line stays unticked, so the
missing filing remains visible to every reader of the checklist until it is
done.

**Restoration condition.** The exception ends when the marks are filed for the
name: the checklist line is ticked with the filing's date and reference, and
this entry is closed in the same change, by the mechanism the introduction of
this register describes. If the marks cannot be filed for the name, the
exception has no way back and is an amendment of article 0 under article 16,
never an indefinite waiver.
