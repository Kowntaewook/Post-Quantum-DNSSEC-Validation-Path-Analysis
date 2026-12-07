#!/usr/bin/env bash
set -euo pipefail

image='powerdns/pdns-recursor-55@sha256:6acd1e00d1ff4c7526be361c480822edbc2fedd462057ea59016dc4368df4d28'
name='pqdnssec-lab-recursor'
mkdir -p evidence
cp lab/recursor.yml evidence/recursor.yml

cleanup() {
  sudo pkill -INT -x tcpdump 2>/dev/null || true
  if [[ -n "${client_capture_pid:-}" ]]; then wait "$client_capture_pid" || true; fi
  if [[ -n "${upstream_capture_pid:-}" ]]; then wait "$upstream_capture_pid" || true; fi
  sudo chown "$USER" evidence/*.pcap evidence/*tcpdump.log 2>/dev/null || true
  docker logs "$name" > evidence/recursor.log 2>&1 || true
  docker cp "$name:/tmp/pqdnssec-trace.log" evidence/trace.log 2>/dev/null || true
  docker rm -f "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker pull "$image" > evidence/docker-pull.txt
docker image inspect "$image" --format '{{json .RepoDigests}}' > evidence/image-digests.json
docker run -d --name "$name" --network host \
  -v "$PWD/lab/recursor.yml:/etc/powerdns/recursor.conf:ro" \
  "$image" > evidence/container-id.txt

ready=0
for attempt in $(seq 1 30); do
  if docker exec "$name" rec_control ping > evidence/recursor-ping.txt 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" != 1 ]]; then
  docker logs "$name" >&2
  exit 1
fi

docker exec "$name" rec_control version > evidence/recursor-version.txt
docker exec "$name" rec_control list-dnssec-algos > evidence/dnssec-algorithms.txt
docker exec "$name" rec_control get-tas > evidence/trust-anchors.txt
docker exec "$name" sh -c 'ldd /usr/local/sbin/pdns_recursor | grep -E "lib(ssl|crypto)"' > evidence/linked-crypto.txt
docker exec "$name" sh -c 'openssl version 2>&1 || true' > evidence/openssl-version.txt
grep -Eq '(^|[^0-9])18([^0-9]|$)|MLDSA44|ML-DSA-44' evidence/dnssec-algorithms.txt
grep -q 38696 evidence/trust-anchors.txt

sudo tcpdump -U -i lo -nn -s 0 -w evidence/client.pcap 'port 5300' > evidence/client-tcpdump.log 2>&1 &
client_capture_pid=$!
upstream_interface=$(ip -o route get 1.1.1.1 | awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}')
test -n "$upstream_interface"
printf '%s\n' "$upstream_interface" > evidence/upstream-interface.txt
sudo tcpdump -U -i "$upstream_interface" -nn -s 0 -w evidence/upstream.pcap 'host 1.1.1.1 and port 53' > evidence/upstream-tcpdump.log 2>&1 &
upstream_capture_pid=$!
sleep 2

docker exec "$name" rec_control trace-regex '.*\.dnstest\.dev\.$' /tmp/pqdnssec-trace.log > evidence/trace-command.txt
docker exec "$name" rec_control wipe-cache 'dnstest.dev$' > evidence/wipe-before.txt
docker exec "$name" rec_control get-all > evidence/stats-before.txt
python lab/cache_probe.py --phase cold --output evidence/cache-cold.json
docker exec "$name" rec_control get-all > evidence/stats-after-cold.txt
python lab/cache_probe.py --phase warm --output evidence/cache-warm.json
docker exec "$name" rec_control get-all > evidence/stats-after-warm.txt
docker exec "$name" rec_control wipe-cache 'dnstest.dev$' > evidence/wipe-after-warm.txt
docker exec "$name" rec_control get-all > evidence/stats-after-wipe.txt
python lab/cache_probe.py --phase cold-after-wipe --output evidence/cache-cold-after-wipe.json
docker exec "$name" rec_control get-all > evidence/stats-after-recold.txt

pqdnssec probe --resolver 127.0.0.1 --port 5300 --output evidence/recursor-probe.json
pqdnssec analyze evidence/recursor-probe.json --format json > evidence/recursor-report.json
pqdnssec collect-chain --resolver 127.0.0.1 --port 5300 --output evidence/recursor-chain.json
pqdnssec verify-chain evidence/recursor-probe.json evidence/recursor-chain.json \
  --output evidence/recursor-chain-verification.json

docker exec "$name" rec_control trace-regex > evidence/trace-stop.txt
sleep 2

sudo pkill -INT -x tcpdump 2>/dev/null || true
wait "$client_capture_pid" || true
wait "$upstream_capture_pid" || true
unset client_capture_pid upstream_capture_pid
sudo chown "$USER" evidence/*.pcap evidence/*tcpdump.log
docker logs "$name" > evidence/recursor.log 2>&1
docker cp "$name:/tmp/pqdnssec-trace.log" evidence/trace.log || true

pqdnssec import-pcap evidence/client.pcap --vantage resolver-downstream \
  --clock-source github-runner-system-clock --dns-port 5300 --output evidence/client-events.json
pqdnssec import-pcap evidence/upstream.pcap --vantage resolver-upstream \
  --clock-source github-runner-system-clock --output evidence/upstream-events.json
pqdnssec import-recursor-log evidence/recursor.log --resolver-id github-runner-recursor \
  --resolver-address 127.0.0.1 --resolver-version "$(cat evidence/recursor-version.txt)" \
  --clock-source github-runner-system-clock --output evidence/recursor-log-events.json
pqdnssec join evidence/client-events.json evidence/recursor-log-events.json \
  --window-ms 1000 --output evidence/joined.json
python lab/assess_recursor_lab.py evidence
