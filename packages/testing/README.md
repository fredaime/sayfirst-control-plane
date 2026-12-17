<!-- SPDX-License-Identifier: Apache-2.0 -->
# `sayfirst` port conformance kit

**The port suites of [SayFirst](https://github.com/fredaime/sayfirst-control-plane#readme): the tests an adapter passes to be a
provider of the control plane.**

- **What it is.** A library of reusable `pytest` suites for the policy
  authority, the policy projection and the append-only decision store.
- **Who installs it.** The author of a store or policy adapter, in the test
  environment of that adapter.
- **Who should not.** Someone who only wants to run SayFirst: these suites
  test adapters, they do not govern a program. They want
  `uv tool install sayfirst`.
- **Install.** `pip install sayfirst-testing==0.4.0`, which brings
  `sayfirst-contract==0.4.0`, `sayfirst-control-plane==0.4.0` and
  `pytest>=8.4,<9`. The project is described in the [root README](https://github.com/fredaime/sayfirst-control-plane#readme).

This distribution publishes reusable contract suites for the policy authority,
policy projection, and append-only decision store ports. A provider is a
provider only when its adapter passes the corresponding suite.
