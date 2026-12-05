"""The ursadb client must quote any string so it round-trips exactly."""

import sys

sys.path = [".."] + sys.path
from lib.ursadb import escape  # noqa


def test_plain():
    assert escape("/mnt/samples/a.exe") == '"/mnt/samples/a.exe"'


def test_quote_and_backslash():
    assert escape('a"b\\c') == '"a\\"b\\\\c"'


def test_control_and_non_ascii():
    assert escape("a\nb\tc") == '"a\\x0ab\\x09c"'
    assert escape("zażółć") == '"za\\xc5\\xbc\\xc3\\xb3\\xc5\\x82\\xc4\\x87"'


def test_undecodable_file_name_bytes():
    # os.listdir() returns undecodable bytes as surrogates.
    assert escape("bad\udcffname") == '"bad\\xffname"'
