"""Raw file paths, from the scan to the stored match."""

import base64
import json
import os
import time

from .. import scanworker, tasks
from ..lib import yarax
from ..lib.paths import decode_path, encode_path
from ..models.match import FsPath


def test_non_utf8_name_to_scan(tmp_path):
    raw_dir = encode_path(str(tmp_path))
    raw_path = raw_dir + b"/bad\xff\x80name.bin"
    payload = b"unique_marker_0xff_payload"
    with open(raw_path, "wb") as fh:
        fh.write(payload)

    names = [decode_path(raw_path)]
    # Through the real scan process: the name crosses its pipe and its
    # journal.
    try:
        ((name, outcome, row),) = scanworker.run(
            scanworker.ScanJob(
                "job1",
                'rule hit { strings: $a = "unique_marker_0xff" condition: $a }',
                time.time_ns() + 10**10,
            ),
            names,
            {},
            lambda: None,
        )
    finally:
        scanworker._process.stop()
    assert encode_path(name) == raw_path
    assert outcome.kind == yarax.MATCH and outcome.size == len(payload)
    found = json.loads(row)
    assert found["matches"] == ["hit"] and found["meta"]["sha256"]
    assert base64.b64decode(found["file_b64"]) == raw_path

    fspath = FsPath()
    stored_bytes = fspath.process_bind_param(name, None)
    assert stored_bytes == raw_path
    assert fspath.process_result_value(stored_bytes, None) == decode_path(
        raw_path
    )


def test_filesystem_boundary_handles_mixed_utf8_without_locale(
    tmp_path, monkeypatch
):
    raw_dir = encode_path(str(tmp_path))
    raw_path = raw_dir + b"/za\xc5\xbc\xff.bin"
    payload = b"mixed_utf8_nonutf8_payload"
    with open(raw_path, "wb") as fh:
        fh.write(payload)

    decoded = decode_path(raw_path)

    def ascii_locale_fail(_):
        raise UnicodeEncodeError("ascii", "", 0, 1, "ordinal not in range")

    monkeypatch.setattr(os, "fsencode", ascii_locale_fail)

    assert yarax.read_file_stat(decoded)[0] == payload
    with tasks.opened_once(decoded) as fd:
        assert os.pread(fd, len(payload) + 1, 0) == payload
