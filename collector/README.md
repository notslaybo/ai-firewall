# Experimental live collector for macOS and Linux

Development branch only. This package reads real TCP/UDP packet metadata through tcpdump and writes local CSV flow records. It does not send attack traffic, block traffic, connect to a remote server, or feed the dashboard automatically yet. Do not replace the presentation checkout with this branch today.

## Install in a separate checkout

```bash
git clone --branch feature/real-log-import https://github.com/notslaybo/ai-firewall.git ai-firewall-development
cd ai-firewall-development
python3 -m venv .collector-venv
.collector-venv/bin/python -m pip install ./collector
.collector-venv/bin/ai-firewall-collector --help
```

The package requires Python 3.9 or newer and has no Python runtime dependencies. Live capture additionally requires tcpdump and OS permission to read the chosen interface. Repository access is required while the GitHub repository is private. It is not published on PyPI.

## Start authorized local collection

Choose an actual interface on your machine. `en0` is an example on macOS; `eth0` is an example on Linux. Confirm interface names with `tcpdump -D`. Capture sees only traffic visible on that interface, not automatically an entire home network.

If your account already has capture permissions:

```bash
.collector-venv/bin/ai-firewall-collector capture --interface en0 --output flows-session-1.csv
```

If capture needs elevated permissions, elevate **only tcpdump**, keeping the Python collector and its output under your normal account:

```bash
sudo tcpdump -p -n -U -s 128 -i en0 -w - 'ip or ip6' | .collector-venv/bin/ai-firewall-collector ingest-pcap --output flows-session-1.csv
```

Use your Linux interface instead of `en0` as appropriate. These commands start a real capture only when you explicitly execute them. Press Control+C to stop; the final buffered window is written as partial. The collector never invokes sudo automatically. Do not run the dashboard as root.

Output paths must be new files in an existing directory. Existing files are never overwritten. Each run uses distinct flow IDs. File permissions are owner-only on POSIX systems. Keep records local; addresses and communication patterns can be sensitive. Captures and generated flow CSVs must not be committed to GitHub.

## Test without capturing any traffic

```bash
.collector-venv/bin/ai-firewall-collector ingest-pcap --input authorized-example.pcap --output imported-flows.csv
PYTHONPATH=collector/src .collector-venv/bin/python -m unittest discover -s collector/tests -v
```

Classic PCAP is supported; pcapng is explicitly rejected. Tests build artificial packet headers in memory and do not access a network interface.

## Record definitions

One flow record groups a **directional source/destination IP and port pair plus protocol**, split at five-minute UTC boundaries. Reverse traffic is a separate flow. Repeated connections reusing the same five-tuple in one window are combined; this is not complete TCP session reconstruction.

- `timestamp`: first observed packet time in that flow/window, timezone-aware UTC.
- `bytes`: sum of original captured packet lengths reported by PCAP, including link-layer overhead where present; not application payload bytes.
- `packets`: count of accepted packets in the flow.
- `duration_ms`: elapsed time between first and last observed packets, not verified TCP session lifetime. A single packet has zero observed duration.
- `window_complete`: true only for an interior bucket closed by a later accepted packet. The first and final buckets are partial. This flag does not guarantee lossless capture.
- `collector_version`: implementation version for provenance.

CSV columns are compatible with the existing `firewall.windows()` validator and six-feature aggregation. Compatibility is not validation of the synthetic model on real data. Packet-derived flow counts, byte accounting, and durations differ from some exported flow logs; train and evaluate on consistently collected data before interpreting live scores.

## Current implementation limits

Supported link types: Ethernet (up to two VLAN tags), raw IP, BSD/macOS loopback, Linux cooked capture v1/v2. Supports IPv4 and IPv6 TCP/UDP with a bounded set of IPv6 extension headers. Fragmented packets, encrypted transport headers, unsupported protocols, and truncated transport headers are skipped. Unsupported capture link types fail explicitly.

Only metadata is written. tcpdump supplies up to 128 captured bytes per packet in memory; that prefix can include payload bytes, which are discarded and are never written by the collector. Original packet length supplies the volume measurement.

The first version buffers a five-minute window and writes it when a later accepted window arrives, or when collection stops. With no subsequent accepted traffic, records remain buffered until stop. It is not a real-time alert transport. A configurable flow limit bounds active state; overflow stops collection rather than silently evicting flows. Cross-window timestamp regression fails explicitly. No background service, installer UI, heartbeat, retry queue, output rotation, remote delivery, dashboard source selector, or real-data model calibration is complete yet. tcpdump's own drop statistics remain on stderr; structured capture-loss health is a planned step.

## Development references

- Classic PCAP layout: https://www.ietf.org/ietf-ftp/internet-drafts/draft-ietf-opsawg-pcap-09.html (work-in-progress format description).
- tcpdump capture options: https://www.tcpdump.org/manpages/tcpdump.1.html and the installed `man tcpdump`.
- Link types: https://www.tcpdump.org/linktypes.html.
