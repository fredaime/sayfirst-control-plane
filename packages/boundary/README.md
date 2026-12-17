<!-- SPDX-License-Identifier: Apache-2.0 -->
# sayfirst-boundary

**The in-process boundary of [SayFirst](https://github.com/fredaime/sayfirst-control-plane#readme): a small Python library that
makes a program ask a local control plane before an effect, and do the effect
only if the answer allows it.**

- **What it is.** A library, with no command of its own and no policy. It holds
  the grant an `allow` earns, and nothing else.
- **Who installs it.** A developer who wants to wrap an effect of their own
  program in a question to the control plane, in code.
- **Who should not.** Most people want to govern a program they already have,
  without changing a line of it: that is the client's `instrument run` verb,
  and `uv tool install sayfirst` installs it, with the daemon it asks.
- **Install.** `pip install sayfirst-boundary==0.4.0`, which brings
  `sayfirst-contract==0.4.0` and nothing else.
- **Where it fits.** A daemon (`sayfirst-control-plane`) has to be running for
  the boundary to have anyone to ask; without one, the effect does not happen,
  and that is reported as « could not ask ». The whole project is described in
  the [root README](https://github.com/fredaime/sayfirst-control-plane#readme).

## What it does

The in-process boundary. A governed program opens `Boundary.request(...)` around
an effect; the decision lands before the body runs, or the body does not run.

This distribution holds no policy and decides nothing. It asks the control plane
over a socket whose peer it verified, caches an `allow` as a grant for exactly
the question it answers, and stops honouring that grant the moment any of four
things happens: the connection carrying it ends, its lifetime runs out, the
policy version it was issued under changes, or the control plane goes silent for
a lifetime. Built with `hold_grants=False`, it holds nothing and asks for every
act — what a verifier needs, whose evidence is one recorded decision for each
effect, while a grant hit records none.

It publishes no exit codes. Outcomes leave as exceptions, and a caller that runs
a process decides what to exit with.
