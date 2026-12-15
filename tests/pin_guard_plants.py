# SPDX-License-Identifier: Apache-2.0
"""Planted workflow files for `test_actions_are_pinned_by_commit.py`.

Each entry is a label and the files it plants under `.github/`, as lists of
lines. A label beginning CONTROL or LEGIT must be accepted; every other one
must be refused. A module rather than a data file, so the licence check reads
its first line and not a string inside it.
"""

from __future__ import annotations

LONG = "x" * 200_000

PLANTS: dict[str, dict[str, list[str]]] = {
    "!!binary key dXNlcw== (uses)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - ? !!binary dXNlcw==\n",
            "        : actions/checkout@v4\n",
        ]
    },
    "!!bool tag on key uses": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - !!bool uses: actions/checkout@v4\n",
        ]
    },
    "!!int tag on key uses": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - !!int uses: actions/checkout@v4\n",
        ]
    },
    "!!map flow container": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: !!map {image: python:3.12-slim}\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "!!null tag on job id + container": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  !!null a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "!!null tag on key container": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    !!null container: python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "!!null tag on key uses": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - !!null uses: actions/checkout@v4\n",
        ]
    },
    "!!python/name tag": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: !!python/name:os.system actions/checkout@v4\n",
        ]
    },
    "!!python/object/apply": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: !!python/object/apply:os.system ['true']\n",
        ]
    },
    "BOM + CRLF + no final newline": {
        "workflows/new.yml": [
            "\ufeff# SPDX-License-Identifier: Apache-2.0\r\n",
            "on: push\r\n",
            "jobs:\r\n",
            "  a:\r\n",
            "    runs-on: ubuntu-latest\r\n",
            "    steps:\r\n",
            "      - uses: actions/checkout@v4",
        ]
    },
    "CONTROL container block, comment, image digest": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container:\n",
            "      # the root image\n",
            "      image: "
            "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "CONTROL container digest": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: "
            "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "CONTROL pinned uses": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86 # v5.4.2\n",
        ]
    },
    "DQ \\x escapes in key and value": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            '      - "u\\x73es": "actions/checkout\\x40v4"\n',
        ]
    },
    "DQ escaped line break in value": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses:\n",
            '          "actions/checkout\\\n',
            '          @v4"\n',
        ]
    },
    "LEGIT container options before image": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container:\n",
            "      options: --user 0\n",
            "      image: "
            "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "LEGIT job id on (bool) without container": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - run: echo on\n",
        ]
    },
    "LEGIT local action under .github/actions": {
        "actions/setup/action.yml": [
            "name: s\n",
            "runs:\n",
            "  using: composite\n",
            "  steps:\n",
            "    - uses: astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86 # v5.4.2\n",
        ],
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: ./.github/actions/setup\n",
        ],
    },
    "LEGIT name with escaped quote": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            '      - name: "Build \\"x\\""\n',
            "        run: make\n",
        ]
    },
    "LEGIT run | with backslash continuation": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - run: |\n",
            '          python -c "import sys; print(sys.version)" \\\n',
            "            && echo done\n",
            '          printf "%s\\n" "$X"\n',
        ]
    },
    "LEGIT run | with jq JSON escape": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - run: |\n",
            '          jq -n \'{"a": "b\\nc"}\'\n',
        ]
    },
    "LEGIT run: docker run image@sha256": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - run: docker run "
            "ghcr.io/org/img@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        ]
    },
    "LEGIT run: heredoc compose with image": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - run: |\n",
            "          cat > compose.yml <<'EOF'\n",
            "          services:\n",
            "            db:\n",
            "              image: postgres:16\n",
            "          EOF\n",
        ]
    },
    "LEGIT run: npx @scope/pkg@1": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - run: npx @scope/pkg@1\n",
        ]
    },
    "LEGIT with: double-quoted backslash": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86 # v5.4.2\n",
            "        with:\n",
            '          args: "--path C:\\\\temp"\n',
        ]
    },
    "LEGIT with: single-quoted backslash": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86 # v5.4.2\n",
            "        with:\n",
            "          pattern: 'foo\\.bar'\n",
        ]
    },
    "NEL U+0085 inside line": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - name: a\x85        uses: actions/checkout@v4\n",
        ]
    },
    "U+0085 swallows uses for PyYAML (1.1)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            '      - name: x # \x85        run: "\n',
            "        uses: actions/checkout@v4\n",
            '        # "\n',
        ]
    },
    "U+2028 inside line": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - name: a\u2028        uses: actions/checkout@v4\n",
        ]
    },
    "U+2028 swallows uses for PyYAML (1.1)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            '      - name: x # \u2028        run: "\n',
            "        uses: actions/checkout@v4\n",
            '        # "\n',
        ]
    },
    "anchor + alias *ref": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    env:\n",
            "      X: &co actions/checkout@v4\n",
            "    steps:\n",
            "      - uses: *co\n",
        ]
    },
    "anchor on key-less scalar + alias": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            'x-a: &co "actions/checkout\\x40v4"\n',
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: *co\n",
        ]
    },
    "anchor then value next line (container)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: &c\n",
            "      python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "comment after key, value next line": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: # c\n",
            "      python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "complex key [uses]": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - ? [uses]\n",
            "        : actions/checkout@v4\n",
        ]
    },
    "composite under .github/actions": {
        "actions/setup/action.yml": [
            "name: s\n",
            "runs:\n",
            "  using: composite\n",
            "  steps:\n",
            "    - uses: actions/checkout@v4\n",
        ]
    },
    "confusable key (Cyrillic s)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - u\u0455es: actions/checkout@v4\n",
        ]
    },
    "container block mapping image": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container:\n",
            "      image: python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "container digest removed": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "container digest truncated": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: "
            "python:3.12-slim@sha256:555555555555555555555555555555555555555555555555555555555555555\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "container {image:} flow": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: {image: python:3.12-slim}\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "container: null": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: ~\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "docker action runs.image Docker:// (case)": {
        "../tools/d/action.yml": [
            "name: d\n",
            "runs:\n",
            "  using: docker\n",
            "  image: Docker://alpine:3\n",
        ],
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: ./tools/d\n",
        ],
    },
    "docker action runs.image Dockerfile FROM tag": {
        "../tools/d/Dockerfile": ["FROM python:3.12-slim\n"],
        "../tools/d/action.yml": [
            "name: d\n",
            "runs:\n",
            "  using: docker\n",
            "  image: Dockerfile\n",
        ],
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: ./tools/d\n",
        ],
    },
    "docker action runs.image docker:// tag": {
        "../tools/d/action.yml": [
            "name: d\n",
            "runs:\n",
            "  using: docker\n",
            "  image: docker://alpine:3\n",
        ],
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: ./tools/d\n",
        ],
    },
    "escape \\/ in value": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            '      - uses: "actions\\/checkout@v4"\n',
        ]
    },
    "explicit key ? uses": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - ? uses\n",
            '        : "actions/checkout\\x40v4"\n',
        ]
    },
    "explicit key ? uses, plain value": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - ? uses\n",
            "        : actions/checkout@v4\n",
        ]
    },
    "flow explicit key ? image one line": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: { ? image : python:3.12-slim }\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "flow explicit key ? image over lines": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: { ? image\n",
            "        : python:3.12-slim }\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "flow explicit key ? uses action over lines": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - { ? uses\n",
            "          : actions/checkout@v4 }\n",
        ]
    },
    "flow explicit key ? uses docker:// over lines": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - { ? uses\n",
            "          : docker://alpine:3 }\n",
        ]
    },
    "flow implicit key, colon next line (image)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: { image\n",
            "        : python:3.12-slim }\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "flow implicit key, colon next line (uses docker)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - { uses\n",
            "          : docker://alpine:3 }\n",
        ]
    },
    "flow mapping over lines": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - {\n",
            "          uses:\n",
            "            actions/checkout@v4\n",
            "        }\n",
        ]
    },
    "flow mapping {uses:}": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - {uses: actions/checkout@v4}\n",
        ]
    },
    "folded >- value": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: >-\n",
            "          actions/checkout@v4\n",
        ]
    },
    "image DQ escaped line break": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container:\n",
            '      image: "python:3.12-slim\\\n',
            '        "\n',
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "image explicit key ? image": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container:\n",
            "      ? image\n",
            "      : python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "image folded >-": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: >-\n",
            "      python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "image key escaped": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            '    container: {"im\\x61ge": python:3.12-slim}\n',
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "image value on next line": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container:\n",
            "      python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "image via alias": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "x-i: &img python:3.12-slim\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: *img\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "job id yes (bool in 1.1) + container": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  yes:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "jobs via alias": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "x-j: &j\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
            "on: push\n",
            "jobs: *j\n",
        ]
    },
    "literal | value": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: |-\n",
            "          actions/checkout@v4\n",
        ]
    },
    "local composite OUTSIDE .github/actions": {
        "../tools/setup/action.yml": [
            "name: s\n",
            "runs:\n",
            "  using: composite\n",
            "  steps:\n",
            "    - uses: actions/checkout@v4\n",
        ],
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: ./tools/setup\n",
        ],
    },
    "matrix include + expression": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    strategy:\n",
            "      matrix:\n",
            "        include:\n",
            "          - a: actions/checkout@v4\n",
            "            i: python:3.12-slim\n",
            "    container: ${{ matrix.i }}\n",
            "    steps:\n",
            "      - uses: ${{ matrix.a }}\n",
        ]
    },
    "merge << container from anchor": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "x-c: &c {image: python:3.12-slim}\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container:\n",
            "      <<: *c\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "merge << overriding pinned with tag": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "x-s: &s {uses: astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86}\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - <<: *s\n",
            "        uses: actions/checkout@v4\n",
        ]
    },
    "merge << step from anchor": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "x-s: &s {uses: actions/checkout@v4}\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - <<: *s\n",
        ]
    },
    "merge key <<: with image anchor": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "x-i: &i\n",
            "  image: python:3.12-slim\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container:\n",
            "      <<: *i\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "multiple documents ---": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86 # v5.4.2\n",
            "---\n",
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: actions/checkout@v4\n",
        ]
    },
    "new .yaml workflow": {
        "workflows/new.yaml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: actions/checkout@v4\n",
        ]
    },
    "plain value on next line": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses:\n",
            "          actions/checkout@v4\n",
        ]
    },
    "quote opened on key line (image, double)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            '    container: "\n',
            '      python:3.12-slim"\n',
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "quote opened on key line (image, single)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: '\n",
            "      python:3.12-slim'\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "quote opened on key line (uses docker, single)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: '\n",
            "          docker://alpine:3'\n",
        ]
    },
    'quoted key "uses"': {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            '      - "uses": actions/checkout@v4\n',
        ]
    },
    "services as list": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    services: [python:3.12-slim]\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "services image on next line": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    services:\n",
            "      db:\n",
            "        image:\n",
            "          postgres:16\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "services.db.image": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    services:\n",
            "      db:\n",
            "        image: postgres:16\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "single quotes with '' in value": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: 'actions/checkout@v4'''\n",
        ]
    },
    "single-quoted keys": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    'container': 'python:3.12-slim'\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "spaced colon uses :": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses : actions/checkout@v4\n",
        ]
    },
    "tab after colon": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses:\tactions/checkout@v4\n",
        ]
    },
    "tab indentation": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "\t- uses: actions/checkout@v4\n",
        ]
    },
    "tag on key !!str (container)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    !!str container: python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "tag on key !!str (uses)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - !!str uses: actions/checkout@v4\n",
        ]
    },
    "tag on value !!str (uses)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: !!str actions/checkout@v4\n",
        ]
    },
    "tag then value next line (container)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    container: !!str\n",
            "      python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "uppercase key Container": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    Container: python:3.12-slim\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "uppercase key Image in services": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    services:\n",
            "      db:\n",
            "        Image: postgres:16\n",
            "    steps:\n",
            "      - run: 'true'\n",
        ]
    },
    "uppercase key Uses": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - Uses: actions/checkout@v4\n",
        ]
    },
    "LEGIT uses docker:// with a digest": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: "
            "docker://alpine:3@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        ]
    },
    "uses in matrix + expression": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    strategy:\n",
            "      matrix:\n",
            "        a: [actions/checkout@v4]\n",
            "    steps:\n",
            "      - uses: ${{ matrix.a }}\n",
        ]
    },
    "uses under with: (input named uses)": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            "      - uses: astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86 # v5.4.2\n",
            "        with:\n",
            "          uses: actions/checkout@v4\n",
        ]
    },
    "uses: at line 1 with BOM": {"workflows/new.yml": ["\ufeff- uses: actions/checkout@v4"]},
    "very long flow line": {
        "workflows/new.yml": [
            "# SPDX-License-Identifier: Apache-2.0\n",
            "on: push\n",
            "jobs:\n",
            "  a:\n",
            "    runs-on: ubuntu-latest\n",
            "    steps:\n",
            f"      - {{name: '{LONG}', uses: actions/checkout@v4}}\n",
        ]
    },
}
