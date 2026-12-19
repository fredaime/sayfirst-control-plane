# SPDX-License-Identifier: Apache-2.0
"""The code of conduct is adopted by reference, never by copy.

Article 0 adopts a document by pointer because a copy drifts, and article 15
puts this project's licence identifier on every file it writes. Both hold for
`CODE_OF_CONDUCT.md` only if it is the project's own short text pointing to the
published Contributor Covenant, not the Covenant's text, which carries a
licence of its own. The file also names the one address reports go to.
"""

from __future__ import annotations

from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
CODE_OF_CONDUCT = REPOSITORY / "CODE_OF_CONDUCT.md"
COVENANT = "https://www.contributor-covenant.org/version/2/1/code_of_conduct/"
REPORTS_TO = "contact@fredaime.com"


def _text() -> str:
    return CODE_OF_CONDUCT.read_text(encoding="utf-8")


def test_the_code_of_conduct_points_to_the_published_covenant() -> None:
    text = _text()
    assert text.startswith("<!-- SPDX-License-Identifier: Apache-2.0 -->\n")
    assert COVENANT in text


def test_the_code_of_conduct_names_where_reports_go() -> None:
    assert REPORTS_TO in _text()


def test_the_covenant_text_is_not_copied() -> None:
    text = _text()
    # Section headings of the Covenant itself: a copy would carry them.
    for heading in ("Our Pledge", "Enforcement Guidelines", "Attribution"):
        assert heading not in text, heading
