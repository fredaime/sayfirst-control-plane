<!-- SPDX-License-Identifier: Apache-2.0 -->
# `sayfirst` server conformance

**The replayer of [SayFirst](https://github.com/fredaime/sayfirst-control-plane#readme): it runs the published conformance scenarios
against a real control-plane server and says whether that server proves,
fails or leaves them unknown.**

- **What it is.** One command, `sayfirst-conformance`, and nothing else.
- **Who installs it.** Whoever writes or deploys a server for the SayFirst
  contract and has to show that it conforms, in a test environment or in CI.
- **Who should not.** Someone who only wants to run SayFirst: the replay is for
  servers, not for programs governed by one. They want `uv tool install
  sayfirst`.
- **Install.** `uv tool install sayfirst-conformance==0.4.0`, which brings
  `sayfirst-contract==0.4.0` and nothing else. To try it once without
  installing anything: `uvx --from sayfirst-conformance==0.4.0
  sayfirst-conformance --help`. The project is described in the [root README](https://github.com/fredaime/sayfirst-control-plane#readme).

This control-plane distribution exposes only the `sayfirst-conformance`
command and depends only on the public contract distribution. It replays the
authoritative server conformance scenarios:

```console
sayfirst-conformance replay --socket allow=/run/conformance/allow.sock
```

Complete runs exit 0 as `proven`, disagreements exit 1 as `failed`, invalid
invocations exit 2, and incomplete runs exit 3 as `unknown`. A run is complete
when every server-bound scenario has a `--socket` and is replayed, and the daemon
for `grant_miss_after_policy_version_change` is given `--change-policy-command`,
the command that changes its policy. A `--socket` for that scenario without
`--change-policy-command` is not an incomplete run but an invalid invocation,
refused (exit 2) before anything is replayed. A scenario declared with
`--expected-absent SCENARIO=REASON` leaves the run incomplete, and one named by
neither fails it. The contract distribution's README shows a run that names all
of them, and what each daemon must be arranged to do.

The `sayfirst-cli` distribution, the `sayfirst_cli` import package and the
`sayfirst` console script are the product command-line interface's, and are
not published from this repository (the operator's decision of 2026-09-05).

What this repository publishes beside the daemon is the operator surface that
inspects it, from `packages/cli`: the distribution `sayfirstd`, the import
package `sayfirstd` and the console script `sayfirstd`. The constitution names
one command with subcommands and one console script can point at one module, so
that surface re-exports replay as `sayfirstd conformance replay` by handing the
operation to the contract distribution that implements it — with the options,
the whole-run verdict and the exit statuses of this command. This distribution
claims neither set of names; it exposes `sayfirst-conformance` and nothing else,
so a deployment that wants the replayer alone installs one wheel and no operator
surface at all — one command, and it is the replayer's (article 14).
