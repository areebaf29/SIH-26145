"""Paced, loopback HTTP benchmark against an isolated, migrated NexGuard database."""

import argparse
import base64
import hashlib
import json
import math
import os
import secrets
import socket
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from uuid import uuid4

from scenarios import scenarios


def request(url, headers=None, body=None):
    req = Request(url, headers=headers or {}, data=body)
    with urlopen(req, timeout=10) as response:
        data = response.read()
        return json.loads(data) if data else None


@contextmanager
def service(module, env, ready, headers=None):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{sock.getsockname()[1]}"
        sock.listen()
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                module + ":create_app",
                "--factory",
                "--fd",
                str(sock.fileno()),
                "--log-level",
                "warning",
            ],
            env=env,
            pass_fds=(sock.fileno(),),
        )
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError(f"{module} exited during startup")
                try:
                    request(url + ready, headers)
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError(f"{module} startup timed out")
            yield url
        finally:
            process.terminate()
            process.wait(timeout=15)


def run(rate):
    scope = {k: str(uuid4()) for k in ("organization_id", "site_id", "source_id")}
    cases = scenarios(scope)
    tokens = {
        origin: secrets.token_hex(24) for origin in ("pcap_replay", "endpoint_agent")
    }
    password = secrets.token_hex(24)
    basic = {
        "Authorization": "Basic "
        + base64.b64encode(("operator:" + password).encode()).decode()
    }
    with TemporaryDirectory() as tmp, ExitStack() as stack:
        registry = Path(tmp) / "sources.json"
        registry.write_text(
            json.dumps(
                [
                    dict(
                        scope,
                        origin=k,
                        token_sha256=hashlib.sha256(v.encode()).hexdigest(),
                    )
                    for k, v in tokens.items()
                ]
            )
        )
        env = {k: v for k, v in os.environ.items() if not k.startswith("NEXGUARD_")}
        env.update(
            {
                "NEXGUARD_DATABASE_URL": os.environ["NEXGUARD_DATABASE_URL"],
                "NEXGUARD_INGEST_CREDENTIALS_FILE": str(registry),
                "NEXGUARD_DASHBOARD_PASSWORD": password,
                "NEXGUARD_RESTRICTED_TCP_SCOPE": "/".join(scope.values()),
                "NEXGUARD_RESTRICTED_TCP_DESTINATION": cases[1][1][0]["data"][
                    "destination_ip"
                ],
                **{"NEXGUARD_DASHBOARD_" + k.upper(): v for k, v in scope.items()},
            }
        )
        api = stack.enter_context(service("nexguard.api", env, "/healthz"))
        ui = stack.enter_context(
            service("nexguard.dashboard", env, "/api/overview", basic)
        )
        stop = Event()
        observed = {}
        reads = []

        def operator():
            while not stop.is_set():
                began = time.perf_counter()
                overview = request(ui + "/api/overview", basic)
                now = time.perf_counter()
                reads.append((now - began) * 1000)
                for alert in overview["alerts"]["recent"]:
                    observed.setdefault(alert["height"], now)
                stop.wait(0.05)

        expected_ids, expected_alerts, latencies, acks = set(), {}, [], {}
        checks = []
        sent = 0
        with ThreadPoolExecutor(max_workers=1) as pool:
            reader = pool.submit(operator)
            try:
                started = time.perf_counter()
                for name, events, findings in cases:
                    for event in events:
                        time.sleep(max(0, started + sent / rate - time.perf_counter()))
                        origin = event["origin"]
                        path = "endpoint" if origin == "endpoint_agent" else "passive"
                        body = json.dumps({"events": [event]}).encode()
                        before = time.perf_counter()
                        request(
                            api + "/v1/telemetry/" + path,
                            {
                                "Authorization": "Bearer " + tokens[origin],
                                "Content-Type": "application/json",
                            },
                            body,
                        )
                        ack = time.perf_counter()
                        acks.setdefault(event["event_id"], ack)
                        latencies.append((ack - before) * 1000)
                        expected_ids.add(event["event_id"])
                        sent += 1
                    expected_alerts.update(findings)
                    results = request(ui + "/api/alerts", basic)
                    correct = Counter(r["record"]["title"] for r in results) == Counter(
                        expected_alerts.keys()
                    )
                    checks.append(
                        {
                            "scenario": name,
                            "expected_total": len(expected_alerts),
                            "actual_total": len(results),
                            "passed": correct,
                        }
                    )
                elapsed = time.perf_counter() - started
                deadline = time.monotonic() + 3
                while len(observed) < len(results) and time.monotonic() < deadline:
                    time.sleep(0.01)
            finally:
                stop.set()
                reader.result()
        ids = []
        query = ""
        while page := request(ui + "/api/timeline" + query, basic):
            ids.extend(
                r["cursor_id"]
                for r in page
                if r["payload"]["event_type"] != "detection"
            )
            query = "?" + urlencode(
                {"before": page[-1]["received_at"], "event_id": page[-1]["cursor_id"]}
            )
        findings = []
        for alert in results:
            detail = request(ui + f"/api/alerts/{alert['height']}", basic)
            refs = {e["event_id"] for e in detail["record"]["evidence"]}
            title = detail["record"]["title"]
            valid = (
                refs == set(expected_alerts.get(title, []))
                and detail["link_valid"]
                and detail["verified_events"] == len(refs)
            )
            visible = observed.get(alert["height"])
            lag = (
                max(0, visible - max(acks[k] for k in refs)) * 1000
                if visible and refs <= acks.keys() and refs
                else None
            )
            findings.append(
                {"rule": title, "evidence_matches": valid, "ack_to_visible_ms": lag}
            )

        def p95(values):
            return round(sorted(values)[math.ceil(0.95 * len(values)) - 1], 2)

        missing = len(expected_ids - set(ids))
        unexpected = len(set(ids) - expected_ids)
        duplicates = len(ids) - len(set(ids))
        return dict(
            target_posts_per_second=rate,
            achieved_posts_per_second=round(sent / elapsed, 2),
            posts=sent,
            distinct_expected=len(expected_ids),
            distinct_observed=len(set(ids)),
            missing=missing,
            unexpected=unexpected,
            duplicates=duplicates,
            ingestion_p95_ms=p95(latencies),
            overview_p95_ms=p95(reads),
            overview_reads=len(reads),
            cases=checks,
            alerts=findings,
            passed=all(c["passed"] for c in checks)
            and all(
                f["evidence_matches"] and f["ack_to_visible_ms"] is not None
                for f in findings
            )
            and not (missing or unexpected or duplicates),
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rates", nargs="+", type=int, default=[20, 60, 120])
    args = parser.parse_args()
    if min(args.rates) <= 0:
        parser.error("rates must be positive")
    reports = [run(rate) for rate in args.rates]
    print(json.dumps(reports, indent=2))
    sys.exit(0 if all(r["passed"] for r in reports) else 1)
