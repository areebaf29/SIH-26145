"""Start a private, disposable local demo or benchmark on Linux."""

import argparse
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory

from importlib.metadata import distribution

POSTGRES_BIN_PATH = distribution("pgserver").locate_file("pgserver/pginstall/bin")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode", choices=("dashboard", "benchmark"), nargs="?", default="dashboard"
    )
    parser.add_argument(
        "--port", type=int, help="dashboard port (default: 8101 or an available port)"
    )
    parser.add_argument("--rates", nargs="+", type=int, default=[20, 60, 120])
    args = parser.parse_args()
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if min(args.rates) < 1:
        parser.error("rates must be positive")

    def stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    with (
        TemporaryDirectory(prefix="nx-db-", dir="/tmp") as tmp,
        TemporaryDirectory(prefix="nx-demo-") as state,
    ):
        db = Path(tmp) / "data"
        identity = {}
        bin_dir = POSTGRES_BIN_PATH
        if os.geteuid() == 0:
            user = pwd.getpwnam("nobody")
            # Root's uv cache may live under /root, which the database account cannot traverse.
            install = Path(tmp) / "pginstall"
            shutil.copytree(POSTGRES_BIN_PATH.parent, install, symlinks=True)
            bin_dir = install / "bin"
            os.chown(tmp, user.pw_uid, user.pw_gid)
            identity = dict(user=user.pw_uid, group=user.pw_gid, extra_groups=[])

        def postgres(tool, *args):
            result = subprocess.run(
                [bin_dir / tool, *args],
                cwd=tmp,
                capture_output=True,
                text=True,
                **identity,
            )
            if result.returncode:
                raise RuntimeError(
                    f"Local database {tool} failed: {result.stderr.strip() or result.stdout.strip()}"
                )

        env = {k: v for k, v in os.environ.items() if not k.startswith("NEXGUARD_")}
        env["NEXGUARD_DATABASE_URL"] = (
            f"postgresql+psycopg://postgres@/nx_console_demo?host={tmp}"
        )
        postgres(
            "initdb",
            "-D",
            db,
            "-U",
            "postgres",
            "-A",
            "trust",
            "-E",
            "UTF8",
            "--no-locale",
        )
        postgres(
            "pg_ctl",
            "-D",
            db,
            "-l",
            Path(tmp) / "postgres.log",
            "-o",
            f"-k {tmp} -c listen_addresses=''",
            "-w",
            "start",
        )
        try:
            postgres("createdb", "-h", tmp, "-U", "postgres", "nx_console_demo")
            if args.mode == "benchmark":
                subprocess.run(
                    [sys.executable, "-m", "alembic", "upgrade", "head"],
                    env=env,
                    check=True,
                )
                cmd = ["demo/benchmark.py", "--rates", *map(str, args.rates)]
            else:
                with socket.socket() as sock:
                    try:
                        sock.bind(("127.0.0.1", args.port or 8101))
                    except OSError:
                        if args.port:
                            raise RuntimeError(
                                f"Port {args.port} is busy. Omit --port to select an available port."
                            )
                        sock.bind(("127.0.0.1", 0))
                    port = sock.getsockname()[1]
                cmd = ["demo/run_peer.py", "--state", state, "--port", str(port)]
            child = subprocess.Popen([sys.executable, *cmd], env=env)
            try:
                return child.wait()
            finally:
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=20)
        finally:
            postgres("pg_ctl", "-D", db, "-m", "fast", "-w", "stop")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"Demo startup failed: {error}")
