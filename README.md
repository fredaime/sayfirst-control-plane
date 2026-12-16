<!-- SPDX-License-Identifier: Apache-2.0 -->
# SayFirst control plane (`sayfirst-control-plane`) — ask before you act

**SayFirst (`sayfirst-control-plane`) is open-source runtime governance for AI
agents: a local control plane that a program asks before an effect.** The
daemon answers allow, deny or suspend from a policy file a person can read,
over a Unix socket that learns who is asking from the kernel; a suspension
waits for an approval — which a governed program can give itself in every
deployment this version provides — and every decision is kept in the decision
store, with a hash-chained record beside it that an offline check finds
consistent with itself — not authentic, not complete: in this version the
removal of a chain's last entries is not detected. No cloud account, no token, no port. Its command line is
[`sayfirst-cli`](https://github.com/fredaime/sayfirst-cli).

[![PyPI - sayfirst-control-plane](https://img.shields.io/pypi/v/sayfirst-control-plane.svg?label=PyPI%20sayfirst-control-plane)](https://pypi.org/project/sayfirst-control-plane/)
[![PyPI - sayfirst-cli](https://img.shields.io/pypi/v/sayfirst-cli.svg?label=PyPI%20sayfirst-cli)](https://pypi.org/project/sayfirst-cli/)
[![gate](https://github.com/fredaime/sayfirst-control-plane/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fredaime/sayfirst-control-plane/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)
[![Python versions](https://img.shields.io/pypi/pyversions/sayfirst-control-plane.svg)](https://pypi.org/project/sayfirst-control-plane/)

**Links:** [control plane on GitHub](https://github.com/fredaime/sayfirst-control-plane) ·
[control plane on PyPI](https://pypi.org/project/sayfirst-control-plane/) ·
[`sayfirst-cli` on GitHub](https://github.com/fredaime/sayfirst-cli) ·
[`sayfirst-cli` on PyPI](https://pypi.org/project/sayfirst-cli/)

[![A selection of the 0.3.3 quickstart, recorded: an allow, a denial, a suspension and its approval, the export with coverage unknown, and could not ask](docs/demo/sayfirst.gif)](docs/demo/README.md)

This repository is the engine room: the
daemon that answers, the contract it answers over, the boundary a governed
program calls, the policy format a person reads, and the evidence chain anyone
can check afterwards.

## The 30-second tour

A governed program puts one question to a local control plane before it does
anything that matters: *may I do this, with these arguments, as this account?*

- The daemon answers one of **three** things — **allow**, **deny**, **suspend**
  — from a policy file a person can read.
- It listens on a Unix socket and nowhere else, and it learns who is asking
  from the kernel's own peer credentials. No token, no port, nothing to leak.
- A suspension is a wait for an approval, which a governed program can give
  itself in this version. One command ends it, once; the same
  question asked again is allowed — or denied with the reason the person gave.
- Every decision is kept in the decision store, and a hash-chained record that a
  third party can read back and check offline, with the contract distribution
  alone, no daemon, is kept beside it. A decision the daemon answered is on the
  chain or in a gap the chain declares, which does not always name it; a
  decision whose write the store could not confirm is refused to its caller,
  and the chain may not declare it if it was written after all. The check finds
  a bundle consistent with itself, not authentic or complete.
- "Could not ask" is an answer of its own, never written as denied and never
  as allowed.

```mermaid
flowchart LR
    P[your program<br/>+ sayfirst-boundary] -- "ask: capability, scope, digest" --> D[(sayfirst-daemon<br/>policy.toml · evidence chain)]
    D -- "allow · deny · suspend" --> P
    H[a person<br/>sayfirst approvals approve] -- "one act, once" --> D
    V[anyone, offline<br/>sayfirst evidence exports] -. "verify the chain" .-> D
```

## Three lines worth repeating

**The program never decides.** It asks, and it does only what was allowed. The
boundary holds the answer as a grant for exactly the question it answers, and
stops honouring it the moment any of four things happens: the connection
carrying it ends, its lifetime runs out, the policy version it was issued under
changes, or the control plane goes silent for a lifetime.

**A person is in the loop by construction, not by dashboard.** An approval is
one person's act, taken once; the deadline is the policy's own
`review_deadline_seconds`, not the tool's; the allow it produces is the one
execution that act authorised, and a rejection stands until the wait's own
deadline — every ask of that question until then is a deny that says why, and a
restart forgets it. In per-user mode the governed program runs under the
daemon's own user id, so it can edit its policy and approve its own suspensions;
that mode does not put a person in the loop against a program that is hostile or
has been manipulated, and no deployment this version provides prevents a
governed program from approving its own suspension ([`SECURITY.md`](SECURITY.md)).

**The evidence is honest about itself.** The two paragraphs below are the
product's spine, not a footnote — read them before anything else on this page.

## The grade, said plainly

A deployment of this version is graded **observability** — the governed program
can write or replace the evidence store, so the record it keeps is one that
program could have forged — or **unverified**, which claims nothing, and which
is also the answer where the program *cannot* write the store, exclusivity
being a separate thing to prove. At neither grade is any claim of proof or of
tamper detection made.

Article 7 of the constitution defines a third grade, **evidence**, and no
deployment of this version reaches it. It will require the daemon under its own
user id, no principal but that one and root able to write or replace the store
on any mutation path the store adapter knows, and a store adapter that can
prove that exclusivity. It is a rule this project holds itself to, not a
capability shipped here — which is why the grade this version reports is the
conservative one. [`SECURITY.md`](SECURITY.md) states all three.

## Install

```console
$ uvx --from sayfirst-cli==0.4.0 sayfirst --help
usage: sayfirst [-h]
                {ask,trace,explain,evidence,approvals,instrument,packs} ...
…
```

Seven verbs; `uv tool install sayfirst-cli==0.4.0` keeps them on your path.
Every distribution is on the index at 0.4.0: the client `sayfirst-cli`, and
from this repository the daemon (`sayfirst-control-plane`), its operator
surface (`sayfirstd`), the contract (`sayfirst-contract`), the boundary
(`sayfirst-boundary`), the contract's fake (`sayfirst-contract-stub`), the
two conformance kits (`sayfirst-conformance`, `sayfirst-testing`) and
`sayfirst-daemon`, which holds the name of the daemon's command and installs
the daemon. A checkout
of this repository runs them too:
`uv sync --frozen --all-packages && uv run --frozen sayfirst-daemon --help`.

**Upgrading from 0.3.x.** Upgrade the daemon first: 0.4.0 serves contract
generations 2 and 1, while a client of 0.4.0 speaks generation 2 only and is
answered `generation_unsupported` by a daemon of 0.3.3. Release 0.3.x receives
no fixes; the security fixes of 0.4.0 are in 0.4.0 only
([`CHANGELOG.md`](CHANGELOG.md), [`SECURITY.md`](SECURITY.md)).

## Try it in three commands

```console
$ uv tool install sayfirst-cli --with-executables-from sayfirst-control-plane --with-executables-from sayfirstd
$ sayfirst-daemon up --quickstart
```

The third is the product client's, and it is shown where that command is
published — the client's
[`README`](https://github.com/fredaime/sayfirst-cli/blob/main/README.md): its
`instrument run` verb, given `--pack subprocess --scope local -- python3
my_agent.py`, runs a program you already have with every process it starts
asked about first. It is told neither where this daemon is nor where the pack
is: the address is the per-user default, which the daemon and the client each
compute by the one rule the contract distribution publishes, and `subprocess`
names a pack the client ships and finds by that name — a rule of the client's
alone.

`up --quickstart` is a first run's convenience over `serve`, and only that. It
writes a commented starter policy and a per-user configuration under
`~/.sayfirst/quickstart/` **when they are not there** — a file that exists is
yours and is never written over — starts this same daemon in the background,
and says « ready » only once that daemon has answered a status request over its
socket:

```console
$ sayfirst-daemon up --quickstart
SayFirst Control Plane ready
mode: per_user
socket: /run/user/1000/sayfirst/daemon.sock
policy: ~/.sayfirst/quickstart/policy.toml
evidence: ~/.sayfirst/quickstart/evidence
integrity grade: observability (the caller can write the store; the chain detects accidental corruption only)
…
stop: sayfirst-daemon down
```

`up` prints every path absolute; `~` above stands for your home directory. The
grade line is the daemon's own answer, not the quickstart's: a per-user caller
can write the store it is asking about, so the grade is `observability`, and a
convenient start does not get to say anything better. `sayfirstd status` asks
the same question later. A second `up` reports the daemon it started as
« already running », with the socket, policy and evidence that daemon was
started on — it reads its configuration once — and a `note:` line for each of
them `daemon.toml` now names differently. `sayfirst-daemon down` stops the
daemon `up` started and no other: it signals a process only when the start
instant the system reports for the recorded id, on the boot it was recorded on,
is the one `up` recorded. A living process it cannot prove is that daemon is
left running and its record kept, and `down` says so and exits 1;
[`docs/deployment.md`](docs/deployment.md) has the whole of it.

The client's
[`QUICKSTART.md`](https://github.com/fredaime/sayfirst-cli/blob/main/QUICKSTART.md)
walks the whole of it: an allow, a denial by changing one word of the policy, a
suspension and the person who ends it, the check, and the chain read back. Every
command on it was run, in that order, before it was written down. Those three
commands were run against 0.3.3, the release recorded above, and every
distribution they install is on the index (the section above). A deployment of your own goes on using
`sayfirst-daemon serve --config`
under its own supervisor — [`docs/deployment.md`](docs/deployment.md).

## What you get

The daemon and the boundary are here; the verbs below are the client's, and the
client is a repository of its own (see Architecture).

- **Three outcomes, closed** (article 1), with exit codes a shell can branch on:
  `0` allow, `1` deny, `5` suspend, `3` refused, `4` could not ask.
- **A person's approval with a deadline** — `approvals show`, `approvals
  approve`, `approvals reject`. The deadline comes from the policy file.
- **Evidence you can read and hand over** — `trace` follows one decision into
  the chain, `explain` gives the daemon's own reason and policy version,
  `evidence export` writes a bundle, and `evidence exports DIRECTORY` re-checks
  a directory of them with the contract distribution alone.
- **Instrumentation for programs whose effects are library calls** —
  `instrument run` puts the boundary in front of a program, and
  `instrument verify` checks, from the interpreter's own audit hook and the
  chain alone, that every named effect was decided first — for a cooperative
  program only, since a hostile one can forge the verdict. `packs list` prints
  the three that name them: `database`, `http-client`, `subprocess`.
- **The boundary by hand for programs that are not** — `sayfirst-boundary` is
  an in-process object you wrap an effect in. It publishes no exit codes;
  outcomes leave as exceptions.
- **Two deployment modes** — per-user (one account, socket `0700`) and system
  (several accounts admitted by a group, socket `0660` owned by root);
  `docs/deployment.md` has the forms, the revocation latency and what a peer
  credential means per platform.
- **A conformance replay and an operator surface** — `sayfirst-conformance`
  replays the published scenarios against a real server, and `sayfirstd status`
  names the caller's grade, its basis and the active privacy provider.

## What it is not, yet

- **Not a sandbox.** A governed program *calls* the boundary; a program that
  does not call it is not governed, and nothing here stops it. Pair this with
  operating-system sandboxing for code you do not trust (article 2).
- **No proof, no tamper detection.** The hash chain catches accidental
  corruption and incomplete tampering; a program that can replace the store can
  rewrite the chain whole and nothing would notice, and the removal of the last
  entries of a chain is not detected. See the grade above.
- **`confirmed` means consistent with itself.** An offline check of a bundle
  uses no key and no signature: it does not say the bundle is authentic or
  complete, and a fabricated bundle can be `confirmed` with `coverage: complete`.
- **Per-user mode is not a person in the loop against a hostile program.** The
  program shares the daemon's user id, so it can edit its policy and approve its
  own suspensions; no deployment this version provides prevents the latter.
- **Honest verdicts rather than flattering ones.** A bundle taken while the
  daemon's epoch is open reports `coverage: unknown` and exits `7` — « could
  not check », not « broken ». A decision a person granted re-derives as
  `unverifiable`, cause `reason_outside_recipe`: a policy file cannot
  re-derive a human act.
- **No fleet, no tenancy, no console.** Article 1 keeps them out on purpose:
  they belong to products built on top, which depend on this, never the reverse.
- **Two rules held by review rather than by code** — a store adapter's proof of
  exclusivity, and re-evaluating a grade *at* the documented interval instead
  of when an idle connection next asks. Article 7's own Guard says so, and
  `docs/exceptions.md` holds no entry relaxing it: both rules stay binding.
- **One number is « not reported »** for this release, never zero: article 18
  measures it beyond the boundary, where nothing here can check it
  (`docs/NEUTRALITY.md`).

## Architecture

| Repository | What it is | Distributions |
|---|---|---|
| [`sayfirst-control-plane`](https://github.com/fredaime/sayfirst-control-plane) | this one: the daemon, the contract, the boundary, the policy format, the evidence chain | eight, below |
| [`sayfirst-cli`](https://github.com/fredaime/sayfirst-cli) | the `sayfirst` command: ask, trace, explain, evidence, approvals, instrument, packs | `sayfirst-cli` |
| [`sayfirst-governed-agent-demo`](https://github.com/fredaime/sayfirst-governed-agent-demo) | an agent governed end to end, four capabilities and four answers set in one policy file — the demonstrator, not a product | none; cloned and run |

Inside this repository:

- **`packages/contract`** — generation 2 of the transport-neutral domain
  contract and its generated HTTP-over-Unix-socket binding, with generation
  1 kept byte for byte as a frozen tree while it is served; no runtime
  dependencies. It carries the offline verifier, which is why a third party
  needs nothing else.
- **`packages/control-plane`** — the host-scoped server core: `domain`,
  `ports`, `application`, `adapters` and `plugins`, wired together in exactly
  one place. The direction of dependency runs inward.
  The same distribution carries a second, small package, `sayfirst_quickstart`:
  the front of the `sayfirst-daemon` command, which hands `serve` to the server
  untouched and adds `up --quickstart` and `down`. It stands outside the server's
  package because what it writes — a log, a note of the process it started, two
  starter files — is no fact of the control plane, and the server imports
  nothing from it.
- **`packages/boundary`** — the in-process boundary and the grant. It holds no
  policy and decides nothing.
- **`packages/cli`** — `sayfirstd`, the operator surface: `plugins`, `whoami`,
  `status`, `conformance`. It inspects; it starts nothing.
- **`packages/daemon-name`** — `sayfirst-daemon`, the distribution: no module
  and no command, one pin on `sayfirst-control-plane`. It exists so that the
  name of the daemon's command, handed to an installer, installs the daemon.
- **`packages/conformance`**, **`packages/contract-stub`**, **`packages/testing`**
  — the replay that proves a server, the scriptable fake that decides nothing,
  and the port suites an adapter passes to be a provider.

## Guards, the gate and contributing

Every claim above is checked by something in this tree. The whole of it:

```console
$ uv run --frozen --all-packages pytest
$ uv run ruff check .
$ uv run ruff format --check .
```

`.github/workflows/ci.yml` runs that in four legs: the suite with the format
pair, the identity guards on Linux and on macOS, system mode as root in a
container, and the constitution's Guard column on its own — because the guard
that keeps that column honest has to run on a day the workspace cannot be
installed, which is the day it drifted. Repository-scope guards read the tree
rather than trust it: public vocabulary, published pointers, licence headers,
the decided name, and `tests/test_grade_claims.py`, which fails if this page
ever offers a grade this version cannot obtain. Sign off every commit
(`git commit -s`); the Developer Certificate of Origin check runs on each one.

- Governance and how decisions are made: [`GOVERNANCE.md`](GOVERNANCE.md)
- What this software does and does not protect against: [`SECURITY.md`](SECURITY.md)
- Contributing, the DCO and the corporate CLA: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Names and marks: [`TRADEMARKS.md`](TRADEMARKS.md)
- Licence: [`LICENSE`](LICENSE) (Apache-2.0) and [`NOTICE`](NOTICE)

## Status

**0.2.0 is the first public release**; [`CHANGELOG.md`](CHANGELOG.md) says what
it carries. This repository was born empty on 2026-09-01 under the Apache
License 2.0. Its first content is its constitution —
[`CONSTITUTION.md`](CONSTITUTION.md) — which binds everything that arrived
after it, and every other open repository of the project, which adopts it by
pointer and never by copy.

What the next releases carry, as documents in this tree already state it: the
third integrity grade, once a store adapter can prove the exclusivity article 7
asks for; the sweep of a connection that holds no grant and asks nothing
(article 10); the number `docs/NEUTRALITY.md` will publish once the integrating
side reports one; and the corporate contributor agreement, `CCLA.md`, once
counsel approves it.
