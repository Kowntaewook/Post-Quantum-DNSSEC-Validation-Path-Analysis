"""Record one exact client query and its wire response during a cache phase."""

import argparse
import json
from pathlib import Path

from pqdnssec.probe import CASES, probe_query, utc_now


parser = argparse.ArgumentParser()
parser.add_argument("--phase", required=True)
parser.add_argument("--output", required=True)
args = parser.parse_args()

observation = probe_query("127.0.0.1", 5300, 10, CASES["valid_pq"], "A", False)
result = {
    "kind": "recursor-cache-client-probe",
    "phase": args.phase,
    "captured_at": utc_now(),
    "resolver": "127.0.0.1",
    "port": 5300,
    "observation": observation,
}
Path(args.output).write_text(json.dumps(result, indent=2) + "\n")
if not any("response_b64" in attempt and "error" not in attempt for attempt in observation["attempts"]):
    raise SystemExit(f"{args.phase}: no usable DNS response")
