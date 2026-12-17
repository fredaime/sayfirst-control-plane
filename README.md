<!-- SPDX-License-Identifier: Apache-2.0 -->
<div align="center">

# SayFirst

### Ask before you act.

**Open-source runtime governance for AI agents.**<br/>
Before an agent starts a process, opens a URL or opens a database, it asks a
local control plane, and gets **allow**, **deny** or **suspend until approved**
from a policy file you can read.

[![PyPI - sayfirst-control-plane](https://img.shields.io/pypi/v/sayfirst-control-plane.svg?label=PyPI%20sayfirst-control-plane)](https://pypi.org/project/sayfirst-control-plane/)
[![PyPI - sayfirst-cli](https://img.shields.io/pypi/v/sayfirst-cli.svg?label=PyPI%20sayfirst-cli)](https://pypi.org/project/sayfirst-cli/)
[![gate](https://github.com/fredaime/sayfirst-control-plane/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fredaime/sayfirst-control-plane/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)
[![Python versions](https://img.shields.io/pypi/pyversions/sayfirst-control-plane.svg)](https://pypi.org/project/sayfirst-control-plane/)
<br/>
[![Security audit of 0.3.3: 38 findings, 6 advisories published](https://img.shields.io/badge/audit%20of%200.3.3-38%20findings%20%C2%B7%206%20advisories-0366d6.svg)](#security-audited-in-the-open)

[Quickstart](#quickstart) ·
[How it works](#how-it-works) ·
[Security audit](#security-audited-in-the-open) ·
[Know the limits](#know-the-limits) ·
[Documentation](#documentation)

[![The sayfirst 0.4.0 quickstart, recorded: an allow, a denial, a suspension and its approval, the export with coverage unknown, and could not ask](docs/demo/sayfirst.gif)](docs/demo/README.md)

<sub>Every command shown was typed into a real shell, against 0.4.0 as it is
published on PyPI: <a href="docs/demo/README.md">how the recording is made</a>.</sub>

</div>

> [!IMPORTANT]
> **Built for programs that ask, and plain about the ones that will not.**
> SayFirst governs a program that *calls* it: it is not a sandbox. In this
> version a governed program can approve its own suspension, and the offline
> check finds a record consistent with itself, not authentic or complete. Pair
> it with operating-system sandboxing for code you do not trust, and read
> [Know the limits](#know-the-limits) before you rely on it.

## Why SayFirst

Agents no longer only talk. They start processes, call APIs and write to
databases. A prompt can ask a model to behave; it cannot give you an answer you
can read back afterwards. SayFirst takes the decision out of the model and puts
it where a person can see it.

| | |
|---|---|
| **A policy, not a prompt** | The rules live in one TOML file a person can read and diff. Change one word, `allow` to `deny`, and the next question gets the new answer. Nothing restarts. |
| **A person, when it matters** | A `suspend` rule parks the request until someone approves or rejects it, once, before a deadline the policy sets (300 s when the rule names none). That holds for a program that behaves as asked: in this version a governed program can approve its own wait. |
| **A record, afterwards** | Every decision is kept, with a hash-chained record beside it that can be exported and checked offline for consistency. |
| **Local by design** | One daemon, one Unix socket. No cloud account, no token, no open port, and no third-party runtime dependency. The kernel says who is asking. |
| **Closed when in doubt** | When the control plane cannot be asked, a governed effect does not happen, and that is reported as « could not ask »: never as a denial, never as an allow. |
| **Audited in the open** | An adversarial security audit of 0.3.3: its first fixes and six advisories are published, and the three findings it rated high are stated as limits. See [Security](#security-audited-in-the-open). |

## Quickstart

Two commands start a control plane on your machine. You need
[uv](https://docs.astral.sh/uv/) and Python 3.12 to 3.14, on Linux or macOS.

```console
$ uv tool install sayfirst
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

`up` prints every path absolute; `~` above stands for your home directory.

The install brings three commands into one environment: the client, `sayfirst`,
which is published by [`sayfirst-cli`](https://github.com/fredaime/sayfirst-cli);
this repository's daemon, `sayfirst-daemon`; and its operator surface,
`sayfirstd`.

**Now govern a program you already have.** The client's `instrument run` verb,
given `--pack subprocess --scope local -- python3 my_agent.py`, runs your
program with every process it starts through `subprocess` asked about first.
You change no line of its code. The recording above shows it, and the client's
[`QUICKSTART.md`](https://github.com/fredaime/sayfirst-cli/blob/main/QUICKSTART.md)
walks every step.

**The policy is a file you edit.** This is the first rule the quickstart writes,
for the account that ran it (`user:alice` here):

```toml
[[rule]]
id = "local-processes-run"
capability = "process.spawn"
scope = "local"
principals = ["user:alice"]
outcome = "allow"
reason = "starting a local process is allowed on this machine"
```

Change `outcome`, save, and run the program again. The daemon reads the file
when it decides, so nothing is restarted.

| The policy says | What happens to the program | The client's exit code |
|---|---|---|
| `"allow"` | It runs. | the program's own |
| `"deny"` | It stops before the process starts: `Denied`, with a reason code and the decision's reference. | `1` |
| `"suspend"` | The run stops with `Suspended`, and the request waits for an approval. Once approved, the next run goes through, once. | `5` |
| *(daemon stopped)* | The effect does not happen: `CouldNotAsk`, never a denial. | `4` |

<details>
<summary><b>What <code>up --quickstart</code> does, exactly</b></summary>

`up --quickstart` is a first run's convenience over `serve`, and only that. It
writes a commented starter policy and a per-user configuration under
`~/.sayfirst/quickstart/` **when they are not there** — a file that exists is
yours and is never written over — starts this same daemon in the background,
and says « ready » only once that daemon has answered a status request over its
socket.

The grade line is the daemon's own answer, not the quickstart's: a per-user
caller can write the store it is asking about, so the grade is `observability`,
and a convenient start does not get to say anything better. `sayfirstd status`
asks the same question later. A second `up` reports the daemon it started as
« already running », with the socket, policy and evidence that daemon was
started on — it reads its configuration once — and a `note:` line for each of
them `daemon.toml` now names differently. `sayfirst-daemon down` stops the
daemon `up` started and no other: it signals a process only when the start
instant the system reports for the recorded id, on the boot it was recorded on,
is the one `up` recorded. A living process it cannot prove is that daemon is
left running and its record kept, and `down` says so and exits 1.

A deployment of your own goes on using `sayfirst-daemon serve --config` under
its own supervisor: [`docs/deployment.md`](docs/deployment.md) has the whole of
it.

</details>

## How it works

A governed program puts one question to a local control plane before it does
anything that matters: *may I do this, with these arguments, as this account?*

```mermaid
flowchart LR
    P[your program<br/>+ sayfirst-boundary] -- "ask: capability, scope, digest" --> D[(sayfirst-daemon<br/>policy.toml · evidence chain)]
    D -- "allow · deny · suspend" --> P
    H[a person<br/>sayfirst approvals approve] -- "one act, once" --> D
    V[anyone, offline<br/>sayfirst evidence exports] -. "verify the chain" .-> D
```

- **Three outcomes, closed.** The daemon answers **allow**, **deny** or
  **suspend** from the policy file. An effect no rule names is denied.
- **The program never decides.** It asks, and it does only what was allowed. The
  boundary holds the answer as a grant for exactly the question it answers, and
  stops honouring it the moment any of four things happens: the connection
  carrying it ends, its lifetime runs out, the policy version it was issued
  under changes, or the control plane goes silent for a lifetime.
- **Identity comes from the kernel.** The daemon listens on a Unix socket and
  nowhere else, and it learns who is asking from the kernel's own peer
  credentials. There is no token to leak and no port to scan.
- **An approval is one act, taken once.** A suspension waits for it until the
  policy's own `review_deadline_seconds`, or 300 s when the rule names none. The allow it produces is the one
  execution that act authorised; a rejection stands until the wait's deadline,
  and every ask of that question until then is a deny that says why, and a
  restart forgets it. In this version a governed program can give that
  approval itself.
- **Every decision leaves a record.** It is kept in the decision store, with a
  hash-chained record beside it that a third party can read back and check
  offline, with the contract distribution alone and no daemon. A decision the
  daemon answered is on the chain or in a gap the chain declares, which does
  not always name it; a decision whose write the store could not confirm is
  refused to its caller, and the chain may not declare it if it was written
  after all. The check finds a bundle consistent with itself, not authentic or
  complete.
- **« Could not ask » is an answer of its own**, never written as denied and
  never as allowed.

## Security: audited, in the open

A tool that governs agents has to survive an agent that turns against it. So
SayFirst was attacked on purpose. What the six advisories fixed is named here,
and so are the three most serious limits that are not fixed.

**In December 2026 the maintainer ran an adversarial security audit of release
0.3.3 with Claude Mythos 5.2, a model of Anthropic's, used with the access
Anthropic's Cyber Verification Program (CVP) grants to verified security
practitioners.**

| | |
|---|---|
| **Scope** | Both repositories and the ten packages of 0.3.3 as published on PyPI, on seven axes: the daemon process and identity, the request surface, decision semantics, evidence, instrumentation, the clients and the human approval path, and the supply chain. |
| **Adversary** | The one the audit took: a governed program that is hostile or has been manipulated — an agent hit by a prompt injection — and that still calls the boundary. |
| **Method** | Read-only, in a sandbox. Every finding is anchored in the code, and the serious ones were reproduced against real daemons, in per-user mode and, for several, in system mode with separate accounts. |
| **Result** | 38 findings, 3 of them rated high by the audit. |

**What was done with it.** Release 0.4.0 is the first round of fixes. Six
advisories are published, each with a CVE requested:

| Advisory | What was wrong in 0.3.3 |
|---|---|
| [GHSA-cp2p-qxmc-vvqh](https://github.com/fredaime/sayfirst-control-plane/security/advisories/GHSA-cp2p-qxmc-vvqh) | An allowed decision could be missing from the evidence chain without a declared gap. |
| [GHSA-575h-27mg-r5hq](https://github.com/fredaime/sayfirst-control-plane/security/advisories/GHSA-575h-27mg-r5hq) | A corrupted line of the evidence chain silently stopped evidence recording. |
| [GHSA-276v-33rg-9w5j](https://github.com/fredaime/sayfirst-control-plane/security/advisories/GHSA-276v-33rg-9w5j) | Approvals did not show what they approve. The fix is partial, and the advisory says what remains. |
| [GHSA-w6cc-48qr-jcm7](https://github.com/fredaime/sayfirst-cli/security/advisories/GHSA-w6cc-48qr-jcm7) | Evidence checks could exit with « could not check » or success for a falsified or unreadable bundle. |
| [GHSA-gp99-mxqr-rcvx](https://github.com/fredaime/sayfirst-cli/security/advisories/GHSA-gp99-mxqr-rcvx) | `instrument verify` could import code from the working directory or the script's directory. |
| [GHSA-39m7-w92c-vvrj](https://github.com/fredaime/sayfirst-cli/security/advisories/GHSA-39m7-w92c-vvrj) | Terminal output could be rewritten by control and bidirectional characters from the daemon or a bundle. |

- **Each batch of fixes was reviewed before it was accepted.** The fixes were
  written by AI agents under the maintainer's direction, and a separate AI
  reviewer read each batch adversarially and could refuse it. Several batches
  were refused more than once before they were accepted. Every arbitration was
  the maintainer's decision, and each fix ships with its regression tests.
  [`CHANGELOG.md`](CHANGELOG.md) names every change.
- **The three findings the audit rated high are not fixed yet, and they are not hidden.** They
  are limits of the design in this version: a governed program can approve its
  own suspension, a hostile program can forge the verdict of `instrument
  verify`, and a fabricated evidence bundle can pass the offline check.
  [Know the limits](#know-the-limits) and [`SECURITY.md`](SECURITY.md) state
  each of them. Separating the one who asks from the one who approves is
  planned, with no date; no date is given for the other two. Other findings
  are open too: the report stays private until they are fixed, and
  `CHANGELOG.md` names every fix as it ships.
- **Releases can be verified.** Every file of 0.4.0 on PyPI is published from
  GitHub Actions by trusted publishing, with no long-lived token, and carries a
  signed attestation of the repository that built it:

  ```console
  $ uvx pypi-attestations verify pypi --repository https://github.com/fredaime/sayfirst-control-plane pypi:sayfirst_contract-0.4.0-py3-none-any.whl
  OK: sayfirst_contract-0.4.0-py3-none-any.whl
  ```

- **Found something?** Report it through
  [GitHub's private vulnerability reporting](https://github.com/fredaime/sayfirst-control-plane/security/advisories/new),
  never in a public issue. [`SECURITY.md`](SECURITY.md) says what counts.

The audit is the maintainer's own work. Anthropic has not reviewed, certified,
endorsed or sponsored SayFirst, and the project is not affiliated with Anthropic. An audit lowers risk; it does not prove that no
vulnerability is left.

## Know the limits

This section is the product's spine, not a footnote.

- **Not a sandbox.** A governed program *calls* the boundary; a program that
  does not call it is not governed, and nothing here stops it. Pair this with
  operating-system sandboxing for code you do not trust (article 2).
- **A governed program can approve its own suspension.** No deployment this
  version provides prevents it. In per-user mode the program runs under the
  daemon's own user id, so it can also edit its policy: that mode does not put
  a person in the loop against a program that is hostile or has been
  manipulated ([`SECURITY.md`](SECURITY.md)).
- **No proof, no tamper detection.** The hash chain catches accidental
  corruption and incomplete tampering; a program that can replace the store can
  rewrite the chain whole and nothing would notice, and the removal of the last
  entries of a chain is not detected.
- **`confirmed` means consistent with itself.** An offline check of a bundle
  uses no key and no signature: it does not say the bundle is authentic or
  complete, and a fabricated bundle can be `confirmed` with `coverage: complete`.
- **`instrument verify` vouches for a cooperative program only.** A hostile
  program can forge its verdict.
- **The client's `instrument run` can fail open.** It asks about the calls a
  pack names — today `subprocess.Popen`, `urllib.request.urlopen` and
  `sqlite3.connect` — and an effect the interposition does not reach runs
  unasked: a decision never taken, not a denial overridden. `instrument verify`
  reports an unasked call of a kind the pack names as a finding, answers
  « could not check » for the other routes the pack names, and sees nothing of
  a route no pack names.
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

### The grade, said plainly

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

## What you get

The daemon and the boundary are here; the verbs below are the client's, and the
client is a repository of its own (see [Architecture](#architecture)).

- **Three outcomes, closed** (article 1), with exit codes a shell can branch on:
  `0` allow, `1` deny, `5` suspend, `3` refused, `4` could not ask.
- **A person's approval with a deadline** — `approvals show`, `approvals
  approve`, `approvals reject`. The deadline comes from the policy file, or is
  300 s when the rule names none.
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

## Install and upgrade

```console
$ uv tool install sayfirst==0.4.0
```

That one distribution, published from the client's repository, installs the
client, the daemon and the operator surface, all at 0.4.0. If the three
commands are already installed as the tool `sayfirst-cli`, remove it first:
`uv` refuses to write a command another tool already owns.

```console
$ sayfirst-daemon down
$ uv tool uninstall sayfirst-cli
$ uv tool install sayfirst==0.4.0
```

To try the client without installing anything:

```console
$ uvx --from sayfirst-cli==0.4.0 sayfirst --help
usage: sayfirst [-h]
                {ask,trace,explain,evidence,approvals,instrument,packs} ...
…
```

Every distribution is on the index at 0.4.0: the client `sayfirst-cli` and
`sayfirst`, the product installed whole, and from this repository the daemon (`sayfirst-control-plane`), its operator
surface (`sayfirstd`), the contract (`sayfirst-contract`), the boundary
(`sayfirst-boundary`), the contract's fake (`sayfirst-contract-stub`), the
two conformance kits (`sayfirst-conformance`, `sayfirst-testing`) and
`sayfirst-daemon`, which holds the name of the daemon's command and, under
`pip`, installs the daemon. A checkout of this repository runs them too:
`uv sync --frozen --all-packages && uv run --frozen sayfirst-daemon --help`.

**Upgrading from 0.3.x.** Upgrade the daemon first: 0.4.0 serves contract
generations 2 and 1, while a client of 0.4.0 speaks generation 2 only and is
answered `generation_unsupported` by a daemon of 0.3.3. Release 0.3.x receives
no fixes; the security fixes of 0.4.0 are in 0.4.0 only
([`CHANGELOG.md`](CHANGELOG.md), [`SECURITY.md`](SECURITY.md)).

## Documentation

| If you want to… | Read |
|---|---|
| Walk the whole flow, step by step | the client's [`QUICKSTART.md`](https://github.com/fredaime/sayfirst-cli/blob/main/QUICKSTART.md) |
| Use the `sayfirst` command | the client's [`README`](https://github.com/fredaime/sayfirst-cli/blob/main/README.md) |
| Deploy a daemon, per-user or system-wide | [`docs/deployment.md`](docs/deployment.md) |
| Know what is and is not protected | [`SECURITY.md`](SECURITY.md) |
| See how it compares with other projects | [`docs/COMPARISON.md`](docs/COMPARISON.md) |
| See how it can support the EU AI Act's Articles 12 and 14 | [`docs/EU-AI-ACT.md`](docs/EU-AI-ACT.md) |
| See an agent governed end to end | [`sayfirst-governed-agent-demo`](https://github.com/fredaime/sayfirst-governed-agent-demo) |
| Read the rules the project holds itself to | [`CONSTITUTION.md`](CONSTITUTION.md) |
| See what changed | [`CHANGELOG.md`](CHANGELOG.md) |

## Architecture

| Repository | What it is | Distributions |
|---|---|---|
| [`sayfirst-control-plane`](https://github.com/fredaime/sayfirst-control-plane) | this one, the engine room: the daemon, the contract, the boundary, the policy format, the evidence chain | eight, below |
| [`sayfirst-cli`](https://github.com/fredaime/sayfirst-cli) | the `sayfirst` command: ask, trace, explain, evidence, approvals, instrument, packs | `sayfirst-cli`, and `sayfirst`, the product installed whole |
| [`sayfirst-governed-agent-demo`](https://github.com/fredaime/sayfirst-governed-agent-demo) | an agent governed end to end, four capabilities and four answers set in one policy file — the demonstrator, not a product | none; cloned and run |

<details>
<summary><b>Inside this repository</b></summary>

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
  `status`, `conformance`. It starts no daemon; all but `conformance replay`
  only read.
- **`packages/daemon-name`** — `sayfirst-daemon`, the distribution: no module
  and no command, one pin on `sayfirst-control-plane`. It exists so that the
  name of the daemon's command, handed to `pip`, installs the daemon.
- **`packages/conformance`**, **`packages/contract-stub`**, **`packages/testing`**
  — the replay that proves a server, the scriptable fake that decides nothing,
  and the port suites an adapter passes to be a provider.

</details>

## Contributing

Contributions are welcome. What this page says about the code is held by
guards in this tree, and the whole gate is four commands:

```console
$ uv run --frozen --all-packages pytest
$ uv run ruff check .
$ uv run ruff format --check .
$ uv run --frozen --all-packages python packages/contract/scripts/build_contract.py --check
```

`.github/workflows/ci.yml` runs that in four legs: the suite with the format
pair and the check that the generated artefacts match their sources, the identity guards on Linux and on macOS, system mode as root in a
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

**0.4.0 is the current release**, and the first one after the security audit.
0.2.0 (2026-09-17) was the first public release (`sayfirst-control-plane`, `sayfirstd` and
`sayfirst-testing` first reached the index with 0.3.0, on 2026-09-23);
[`CHANGELOG.md`](CHANGELOG.md) says what each one carries. This repository was born empty on 2026-09-01 under the Apache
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

<div align="center">

**If SayFirst is useful to you, a star helps other people find it.**

</div>
