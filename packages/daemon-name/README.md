<!-- SPDX-License-Identifier: Apache-2.0 -->
# `sayfirst-daemon`

**A name, held for [SayFirst](https://github.com/fredaime/sayfirst-control-plane#readme): the command of the control plane's daemon
is `sayfirst-daemon`, and this distribution makes `pip install sayfirst-daemon` install
the daemon.**

- **What it is.** An empty distribution with one dependency,
  `sayfirst-control-plane==0.4.0`. It has no code and no command.
- **Who installs it.** Nobody on purpose: it exists for the person who types
  the daemon's command name into an installer.
- **Who should not.** Most people want `uv tool install sayfirst`, which puts
  the client, the daemon and the operator surface on the path together.
- **Install.** `pip install sayfirst-daemon==0.4.0`, or, for a command-line
  tool, `uv tool install sayfirst-control-plane==0.4.0` (see below). The
  project is described in the [root README](https://github.com/fredaime/sayfirst-control-plane#readme).

This distribution holds a name and installs one thing: the open control
plane's daemon, `sayfirst-control-plane`, at the same version.

The daemon's command is spelled `sayfirst-daemon`, so that is the name a
reader is most likely to hand an installer. This distribution makes that
install do what the reader meant:

```console
$ pip install sayfirst-daemon
$ sayfirst-daemon --help
```

It installs no code and declares no command of its own. The command arrives with
`sayfirst-control-plane`, which is where it is declared and documented:
[`packages/control-plane`](https://github.com/fredaime/sayfirst-control-plane/tree/main/packages/control-plane).

A tool installer that exposes only the commands of the package it was given
finds none here. Give it the owning distribution instead:

```console
$ uv tool install sayfirst-control-plane
```
