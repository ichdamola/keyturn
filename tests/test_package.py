import re

import keyturn


def test_version_is_set() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", keyturn.__version__)
