#!/usr/bin/env python3
"""Test-only fake driver for the guardian-live lifecycle regression tests.

`run.sh` normally runs `infra/guardian-live/guardian_live.py`. For lifecycle
tests it honours the `GUARDIAN_LIVE_DRIVER=<path>` env hook and runs this
deterministic fake driver instead, so the report/driver/signal handling of
`run.sh` can be exercised without a real Inquisition node (skip-node mode) or
with one.

It is invoked with the SAME argument list as the real driver
(`--node-data --gateway-port --gateway-pid --guardian-port --guardian-pid
--helper --key-file --audit-log --report --workdir --provenance --run-token`),
but only `--report` and `--run-token` matter here. Behaviour is controlled by
env vars so tests are deterministic:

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

with open(report + ".started", "w") as fh:
    fh.write("started\n")

gateway_pid = arg("--gateway-pid")
if gateway_pid:
    with open(report + ".gatewaypid", "w") as fh:
        fh.write(gateway_pid + "\n")
guardian_pid = arg("--guardian-pid")
if guardian_pid:
    with open(report + ".guardianpid", "w") as fh:
        fh.write(guardian_pid + "\n")

delay = float(os.environ.get("FAKE_DRIVER_PUBLISH_DELAY", "0"))
if delay > 0:
    time.sleep(delay)

data = {
    "schemaVersion": 1,
    "task": "014-guardian",
    "summary": {"vaultsRegistered": 2, "cancellationsSubmitted": 2,
                "reconciliationsCompleted": 1, "reorgObserved": True,
                "teardownClean": True, "portsFree": True},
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
    while True:
        time.sleep(1)

sys.exit(0)
