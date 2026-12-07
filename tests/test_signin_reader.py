"""Exercise the OS audit query on hosts provisioned with native log access."""

import os
import sys
from datetime import UTC, datetime, timedelta

import pytest

from nexguard.agent.signins import read_native


@pytest.mark.skipif(os.environ.get("NEXGUARD_NATIVE_AUDIT_TEST") != "1",
                    reason="requires local OS audit log read access")
def test_native_audit_query():
    end = datetime.now(UTC).replace(microsecond=0)
    start = end - timedelta(seconds=2)
    platform = "windows" if sys.platform == "win32" else "linux"
    for native_id, observed, address in read_native(platform, start, end):
        assert native_id and address and start <= observed <= end
