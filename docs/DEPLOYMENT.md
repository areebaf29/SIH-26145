# Install and recover NexGuard on Ubuntu 24.04

Use a dedicated Ubuntu Server 24.04 host with systemd, Python 3.12, PostgreSQL
16 or newer with a local cluster and default Unix-socket peer authentication,
libseccomp2, curl, Git, and uv 0.13.9 on root's PATH. The same procedure applies
to a local VM or a private cloud VM. Allocate storage for PostgreSQL, evidence,
and backups based on measured intake and site retention. Use a reviewed Git
commit and an administrator-controlled checkout. Treat the VM as an enclave
receiver. The listener configuration binds both HTTP services to loopback.

## Fresh host

```sh
sudo apt-get update
sudo apt-get install postgresql postgresql-client python3.12 libseccomp2 curl git
# Install the verified uv 0.13.9 binary on root's PATH.
git clone --branch nexguard/phase-14-deployment https://github.com/areebaf29/SIH-26145.git
cd SIH-26145
git rev-parse HEAD
sudo deploy/install
sudo systemctl status nexguard-ingest nexguard-dashboard nexguard-monitor.timer
sudo /opt/nexguard/current/deploy/monitor
```

Review the printed commit before running the installer. It archives that commit
into /opt/nexguard, installs the locked application, applies Alembic migrations,
and enables both services and the monitoring timer at boot. The database roles
use local peer authentication. Ingestion can insert and read telemetry for
idempotent retries. The dashboard can only select telemetry. Registry files
are readable by their respective service accounts.

On initial install, root receives /root/nexguard-initial.json with the three
scope UUIDs, the sensor secret and the passwords for viewer and exporter. Move
it into the operator's secret store and distribute each credential only to its
owner. Restore preserves the registries; retrieve the original credentials
from that secret store. The initial sensor credential authorizes PCAP replay.
See [the dashboard guide](DASHBOARD.md) to provision other accounts or scopes.

For access from your laptop, run
`ssh -L 8101:127.0.0.1:8101 user@vm`, then open http://127.0.0.1:8101/.
An approved remote ingestion path requires its own authenticated transport.
The installer assumes a fresh database and service accounts. After a partial
installation, review the output and correct the cause on a fresh VM before
retrying. Keep the previous instance available until cutover verification.

## Health, evidence and backups

Check `sudo journalctl -u nexguard-monitor --since today`. The one-minute
timer records the latest DB receipt, disk usage and counts of intake POST
errors in the previous five minutes. Inactive services, a missing dashboard
authentication challenge, an unavailable database or liveness endpoint,
recent intake errors and disk usage at 90% or greater produce a failed check.
Compare receipt age to the site's expected traffic. Route failed checks to the
site's paging system. Set site-specific journal limits and disk alerts as needed.

Follow [evidence export](EVIDENCE.md) on the trusted signing system. Install
the trusted public key as /etc/nexguard/trusted.pem. Publish ZIPs under
/var/lib/nexguard/evidence/ORGANIZATION/SITE/SOURCE.zip with root ownership and
group nxdash read/traverse access. Keep signing private keys in separate custody.

Pause registry edits, evidence publication and software updates during backup.
PostgreSQL takes a consistent online dump. Schedule backups to meet the required
recovery point and store copies encrypted off-host. Run with a fresh destination:

```sh
sudo /opt/nexguard/current/deploy/backup /root/nexguard-backup-001
```

The snapshot contains a custom-format database dump, both hashed registries,
published evidence, the public key if provisioned, the release revision and a
checksum manifest. Scope excludes ephemeral upload results, producer spools and
operator-held secrets. An optional shadow-data service needs its own backup.
Record a digest of the manifest in a separate trusted location. Checksums detect
copy errors; authorize the backup source before restoring a database dump.

## Restore and cut over

On a second fresh host install the prerequisites above, securely transfer the
snapshot, check the trusted manifest digest and check out the recorded revision.
Run the following with the backup's absolute path:

```sh
sudo deploy/install /root/nexguard-backup-001
sudo /opt/nexguard/current/deploy/monitor
systemctl is-enabled nexguard-ingest nexguard-dashboard nexguard-monitor.timer
```

Sign in with the original viewer account, check the expected scope and receipts,
then use the exporter to download a bundle and verify it with the independently
held public key. Confirm the viewer receives HTTP 403 for /api/evidence. During
a maintenance window reboot the target, repeat the checks, and switch producers
to the approved destination. Retain the original instance for rollback. Record
cutover time and reconcile any receipts newer than the snapshot before retiring
the old receiver.

The deployment rehearsal uses two separate Ubuntu 24.04 CI VMs and synthetic
data. The second VM checks every replayed event ID and original receipt time,
credential scope, role restrictions, the signed ZIP and service outage recovery.
It also restores into a local Ubuntu KVM guest, reboots the guest and repeats
those checks after verifying that the kernel boot ID changed.
