# Windows-to-Linux monitoring demo

The Windows Server runner makes one HTTP request to a local Linux guest.
QEMU mirrors that guest interface into a packet capture. The capture workflow
requires the expected HTTP response and traffic in both directions before it
exports timestamps, addresses, ports and IP byte counts. Only the header
metadata is retained. Windows appears through QEMU's NAT address. The lab's
explicit restricted-service policy flags the first matching inbound flow.
This is an authorized benign request used to demonstrate a policy violation.

## View the recorded run

[Watch the dashboard walkthrough](console-demo.mp4) or inspect the [13 captured packet headers](peer-metadata.json).
The [Windows/Linux capture job](https://github.com/areebaf29/SIH-26145/actions/runs/47821085508)
verified the HTTP response. The trace contains seven Windows-to-guest packets
and six replies, totaling 794 IP bytes. The server demo produced one
restricted-service finding and 14 timeline entries. The recording shows the
browser flow without audio; enable sound in the interactive console.

## One-command local demo

From a clean checkout on Linux (including Kali or WSL Linux), install `uv` and run:

```sh
./demo/start
```

The launcher downloads the pinned PostgreSQL binary package and LightGBM, starts a private temporary database on a Unix socket, runs migrations, imports the recorded peer capture, and prints the authenticated dashboard URL and generated credentials after a successful overview read. Ctrl+C stops the services and removes that run's data. If 8101 is occupied, the launcher selects an available port. Use `--port PORT` to require a specific port. Native Windows users can run this command inside WSL.

## Offline replay benchmark

```sh
./demo/start benchmark
```

Default target rates are 20, 60 and 120 single-event HTTP posts per second. Override them with `--rates 20 60`. Each run gets a fresh scope. The benchmark sends ordinary synthetic traffic, the recorded 13-header capture, ten synthetic failed sign-ins delivered out of order across a five-minute boundary, and duplicate deliveries. It compares findings and their exact evidence IDs with the scenario labels, and paginates the full timeline to check missing, unexpected and duplicate receipts. A mismatch exits nonzero.

JSON output includes achieved throughput, p95 HTTP ingestion and overview latency, and elapsed time from acknowledgement of the triggering input to the first dashboard API response showing its finding. The reader polls 50 ms after each response. Browser rendering and the normal three-second UI poll are outside this timing. Rates describe a short, single-producer run with one concurrent dashboard reader.

## Use an existing PostgreSQL installation

From this checkout, start PostgreSQL. Create a dedicated database once, as the
local account that will launch the demo (the example matches a Kali root shell).

```sh
service postgresql start
runuser -u postgres -- createdb --owner=root --template=template0 --locale=C --encoding=UTF8 nx_console_demo
export NEXGUARD_DATABASE_URL='postgresql+psycopg:///nx_console_demo?host=/var/run/postgresql'
uv run --locked --with lightgbm==4.6.0 python demo/run_peer.py
```

Open http://127.0.0.1:8101 in the same machine's browser. Use the printed
demo account and password. Add `--port 8110` if 8101 is occupied. On restart
reuse the same state directory and database; packet IDs are deterministic.
For a new capture, use a new `--state DIRECTORY` to keep its scope and signed
checkpoint separate.

1. Select **Enable sound**, then **Play capture**. Playback reads stored
   evidence in order and sounds the alarm at the flagged record.
2. Open **Threat alerts**, select the finding, and inspect its measured value,
   observation window, time of detection and evidence. Select an event ID to
   see the original packet metadata.
3. Open **Network traffic** to change the chart range and units. **Event
   timeline** includes packet receipts and detection time in one history.
4. Open **Evidence integrity** and select **Verify full chain**. The demo signs
   its checkpoint with an ephemeral lab key. Operational deployments hold the
   signing key separately and distribute the verification key independently.
5. **Signal path** maps the diagram to the implemented pages. The shadow
   follower also scores settled capture windows with the logistic and LightGBM
   research models. The alarm is driven by the service-access policy.

The receiver processes the captured observations through its authenticated
HTTP endpoint during import. The browser polls the server for new records
and alerts. Playback revisits the same captured interaction while retaining
its original timestamps. No packets are sent to the original hosts by the
replay button.
