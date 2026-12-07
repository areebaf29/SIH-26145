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

## Run on Kali or Linux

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
