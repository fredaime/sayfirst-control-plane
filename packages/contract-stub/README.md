<!-- SPDX-License-Identifier: Apache-2.0 -->
# `sayfirst-contract-stub`

**The fake of [SayFirst](https://github.com/fredaime/sayfirst-control-plane#readme): a scriptable stand-in for the control plane,
for testing a client without a daemon. It decides nothing and is never a
deployment.**

- **What it is.** A library holding a non-authoritative fake of the contract's
  routes, answering what a test writes into it.
- **Who installs it.** The author of a client, a boundary or a test who needs
  something to ask that is not a real daemon.
- **Who should not.** Anyone who wants decisions: they come only from the
  daemon, `sayfirst-control-plane`, and most people want `uv tool install
  sayfirst`. Keep this distribution out of production.
- **Install.** `pip install sayfirst-contract-stub==0.4.0`, or, as the contract
  distribution spells it, `pip install "sayfirst-contract[stub]==0.4.0"`. The
  project is described in the [root README](https://github.com/fredaime/sayfirst-control-plane#readme).

A scriptable, **non-authoritative** fake of the control plane contract.

It exists so that a client can be exercised without a daemon: it answers the routes the binding
declares, from answers a test writes into it, and it decides nothing. Nothing it returns is a
decision of this control plane, and no deployment installs it to obtain one — it is installed by
the `stub` extra of `sayfirst-contract` and it belongs in a test environment.

What it is good for: proving that a client renders an answer as it was given, that it exits on the
code it published, and that it refuses a peer it did not verify. What it is not good for: any
claim about what the control plane would decide. For that, the conformance replay
(`sayfirst-conformance`) drives a real server against the published scenarios.

Licensed under the Apache License 2.0; see `LICENSE` and `NOTICE` in the distribution.
