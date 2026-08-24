#!/usr/bin/env python3
"""Test-only fake driver for the graph-live lifecycle regression tests.

`run.sh` normally runs `infra/graph-live/graph_live.py`. For lifecycle tests it
honours the `GRAPH_LIVE_DRIVER=<path>` env hook and runs this deterministic fake
driver instead, so the report/driver/signal handling of `run.sh` can be
exercised without a real Inquisition node.

It is invoked with the SAME argument list as the real driver
(`--helper --data --report --workdir --provenance --run-token`), but only
`--report` and `--run-token` matter here. Behaviour is controlled by env vars so
tests are deterministic:

  FAKE_DRIVER_PUBLISH_DELAY  seconds to sleep before publishing the PASS report
                             (default 0).
  FAKE_DRIVER_STAY_ALIVE     if "1", loop forever after publishing so run.sh is
                             still managing the driver (used to simulate a
                             driver that has published but not yet returned 0).

It signals progress through two marker files next to the report (never part of
the preserved evidence):
  <report>.started    written as soon as the driver process is up.
  <report>.published  written after the PASS report has been atomically
                      published.
"""

import json
import os
import sys
import time


def arg(name, default=None):
    for i, a in enumerate(sys.argv):
        if a == name and i + 1 < len(sys.argv):
            return sys.argv[i + 1]
    return default


report = arg("--report")
token = arg("--run-token")
assert report, "fake driver requires --report"
assert token, "fake driver requires --run-token"

# Signal that the managed driver process is up.
with open(report + ".started", "w") as fh:
    fh.write("started\n")

delay = float(os.environ.get("FAKE_DRIVER_PUBLISH_DELAY", "0"))
if delay > 0:
    time.sleep(delay)

# Atomically publish a PASS report carrying the current run token (the same
# shape the real driver writes on success).
data = {
    "schemaVersion": 1,
    "task": "009-transaction-graph",
    "summary": {"accepted": 1, "rejected": 0},
    "runToken": token,
    "final": {"reportWritten": True},
}
os.makedirs(os.path.dirname(report) or ".", exist_ok=True)
tmp = report + ".tmp"
with open(tmp, "w") as fh:
    json.dump(data, fh, indent=2, sort_keys=True)
os.replace(tmp, report)
with open(report + ".published", "w") as fh:
    fh.write("published\n")
print("fake driver published", flush=True)

if os.environ.get("FAKE_DRIVER_STAY_ALIVE", "0") == "1":
    # Never return: run.sh must kill+wait us and must NOT preserve this report
    # (the driver never returned 0).
    while True:
        time.sleep(1)

sys.exit(0)
