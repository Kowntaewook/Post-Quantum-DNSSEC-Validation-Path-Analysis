#!/usr/bin/env bash
set -euo pipefail

# Run on a Linux host with Docker, tcpdump and TShark. Evidence stays under one directory.
image='powerdns/pdns-recursor-55@sha256:6acd1e00d1ff4c7526be361c480822edbc2fedd462057ea59016dc4368df4d28'
name='pqdnssec-controlled-recursor'
directory="${CONTROLLED_EVIDENCE_DIR:-evidence/controlled}"
mkdir -p "$directory"

cleanup() {
  if [[ -n "${client_capture_pid:-}" ]]; then sudo kill -INT "$client_capture_pid" 2>/dev/null || true; wait "$client_capture_pid" || true; fi
  if [[ -n "${authority_capture_pid:-}" ]]; then sudo kill -INT "$authority_capture_pid" 2>/dev/null || true; wait "$authority_capture_pid" || true; fi
  sudo chown "$USER" "$directory"/*.pcap "$directory"/*tcpdump.log 2>/dev/null || true
  docker logs "$name" > "$directory/recursor.log" 2>&1 || true
  docker cp "$name:/tmp/pqdnssec-controlled-trace.log" "$directory/trace.log" 2>/dev/null || true
  docker rm -f "$name" >/dev/null 2>&1 || true
  if [[ -n "${authority_pid:-}" ]]; then kill "$authority_pid" 2>/dev/null || true; wait "$authority_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT

python -m lab.controlled_authority --output-dir "$directory" > "$directory/authority.log" 2>&1 &
authority_pid=$!
for attempt in $(seq 1 30); do
  if [[ -s "$directory/zone.json" ]] && kill -0 "$authority_pid" 2>/dev/null; then break; fi
  sleep 1
done
test -s "$directory/zone.json"
kill -0 "$authority_pid"

python - "$directory" <<'PY'
import json
import sys
from pathlib import Path

directory = Path(sys.argv[1])
fixture = json.loads((directory / "zone.json").read_text())
lines = [
    "incoming:",
    "  listen:",
    "    - 127.0.0.1:5300",
    "  allow_from:",
    "    - 127.0.0.1/32",
    "recursor:",
    "  forward_zones:",
    f"    - zone: {fixture['zone']}",
    "      forwarders:",
    "        - 127.0.0.1:5301",
    "dnssec:",
    "  validation: validate",
    "  aggressive_nsec_cache_size: 0",
    "  log_bogus: true",
    "  max_rrsigs_per_record: 8",
    "  x_dnssec_names:",
    f"    - {fixture['zone']}",
    "  trustanchors:",
    f"    - name: {fixture['zone']}",
    "      dsrecords:",
    *("        - " + json.dumps(ds) for ds in fixture["dsrecords"]),
    "packetcache:",
    "  disable: true",
    "logging:",
    "  quiet: false",
    "  loglevel: 6",
    "  structured_logging: true",
]
(directory / "recursor.yml").write_text("\n".join(lines) + "\n")
PY

docker pull "$image" > "$directory/docker-pull.txt"
config_path="$(realpath "$directory/recursor.yml")"
docker run -d --name "$name" --network host \
  -v "$config_path:/etc/powerdns/recursor.conf:ro" \
  "$image" > "$directory/container-id.txt"
ready=0
for attempt in $(seq 1 30); do
  if docker exec "$name" rec_control ping > "$directory/recursor-ping.txt" 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" != 1 ]]; then docker logs "$name" >&2; exit 1; fi
docker exec "$name" rec_control version > "$directory/recursor-version.txt"
docker exec "$name" rec_control list-dnssec-algos > "$directory/dnssec-algorithms.txt"
docker exec "$name" rec_control get-tas > "$directory/trust-anchors.txt"
grep -Eq 'MLDSA44|ML-DSA-44' "$directory/dnssec-algorithms.txt"
grep -Fq 'mixed.pqdnssec.test' "$directory/trust-anchors.txt"

sudo tcpdump -U -i lo -nn -s 0 -w "$directory/client.pcap" 'port 5300' > "$directory/client-tcpdump.log" 2>&1 &
client_capture_pid=$!
sudo tcpdump -U -i lo -nn -s 0 -w "$directory/authority.pcap" 'port 5301' > "$directory/authority-tcpdump.log" 2>&1 &
authority_capture_pid=$!
sleep 2
docker exec "$name" rec_control trace-regex '.*\.mixed\.pqdnssec\.test\.$' /tmp/pqdnssec-controlled-trace.log > "$directory/trace-command.txt"
docker exec "$name" rec_control get-all > "$directory/stats-before.txt"

python - "$directory" <<'PY'
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from pqdnssec.probe import probe_query

directory = Path(sys.argv[1])
fixture = json.loads((directory / "zone.json").read_text())
observations = []
for case_id, case in fixture["cases"].items():
    for kind, cd in (("validator", False), ("answer_evidence", True)):
        wipe = subprocess.run(
            ["docker", "exec", "pqdnssec-controlled-recursor", "rec_control",
             "wipe-cache", "mixed.pqdnssec.test$"],
            check=True, capture_output=True, text=True).stdout.strip()
        item = probe_query("127.0.0.1", 5300, 10, case["qname"], "A", cd)
        item.update(case_id=case_id, kind=kind, preceding_cache_wipe=wipe)
        observations.append(item)
result = {"kind": "controlled-mixed-dnssec-client-probe", "schema_version": 1,
          "captured_at_utc": datetime.now(timezone.utc).isoformat(),
          "resolver": "127.0.0.1", "port": 5300, "observations": observations}
(directory / "client-probe.json").write_text(json.dumps(result, indent=2) + "\n")
PY

docker exec "$name" rec_control get-all > "$directory/stats-after.txt"
docker exec "$name" rec_control trace-regex > "$directory/trace-stop.txt"
sleep 2
sudo kill -INT "$client_capture_pid" "$authority_capture_pid"
wait "$client_capture_pid" || true
wait "$authority_capture_pid" || true
unset client_capture_pid authority_capture_pid
sudo chown "$USER" "$directory"/*.pcap "$directory"/*tcpdump.log
docker logs "$name" > "$directory/recursor.log" 2>&1
docker cp "$name:/tmp/pqdnssec-controlled-trace.log" "$directory/trace.log" || true

pqdnssec import-pcap "$directory/client.pcap" --vantage resolver-downstream \
  --clock-source github-runner-system-clock --dns-port 5300 --output "$directory/client-events.json"
pqdnssec import-pcap "$directory/authority.pcap" --vantage resolver-upstream \
  --clock-source github-runner-system-clock --dns-port 5301 --output "$directory/authority-pcap-events.json"
pqdnssec import-recursor-log "$directory/recursor.log" --resolver-id controlled-recursor \
  --resolver-address 127.0.0.1 --resolver-version "$(cat "$directory/recursor-version.txt")" \
  --clock-source github-runner-system-clock --output "$directory/recursor-log-events.json"
pqdnssec join "$directory/client-events.json" "$directory/recursor-log-events.json" \
  --window-ms 1000 --output "$directory/joined.json"
python -m lab.assess_controlled_lab "$directory"
