"""Bounded offline PCAP summaries for the single-process dashboard."""

import asyncio
import json
import sys
from time import monotonic
from uuid import UUID, uuid4

from fastapi import HTTPException, Request

from nexguard.identity import Account


class UploadJobs:
    def __init__(self):
        self.active = asyncio.Semaphore(2)
        self.results = {}

    def expire(self):
        now = monotonic()
        for key in list(self.results):
            if self.results[key][0] <= now:
                del self.results[key]

    async def submit(self, request: Request, account: Account):
        account.require("uploader")
        if request.headers.get("content-type") != "application/vnd.tcpdump.pcap":
            raise HTTPException(415, "Send a classic Ethernet PCAP")
        if self.active.locked():
            raise HTTPException(429, "Upload workers busy")
        async with self.active:
            capture = bytearray()
            try:
                async with asyncio.timeout(15):
                    async for chunk in request.stream():
                        if len(capture) + len(chunk) > 1024 * 1024:
                            raise HTTPException(413, "Capture exceeds 1 MiB")
                        capture.extend(chunk)
            except TimeoutError:
                raise HTTPException(408, "Upload timed out") from None
            worker = await asyncio.create_subprocess_exec(
                sys.executable, "-I", "-m", "nexguard.upload_worker", env={},
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                output, _ = await asyncio.wait_for(worker.communicate(capture), timeout=8)
            except TimeoutError:
                raise HTTPException(422, "Capture exceeded processing time") from None
            finally:
                if worker.returncode is None:
                    worker.kill()
                    await worker.wait()
            if worker.returncode == 2:
                raise HTTPException(503, "Upload isolation unavailable")
            if worker.returncode:
                raise HTTPException(422, "Unable to process capture")
            self.expire()
            owned = [key for key in self.results if key[0] == account.username]
            if len(owned) >= 32:
                del self.results[owned[0]]
            job_id = uuid4()
            result = {"job_id": str(job_id), "status": "completed", **json.loads(output)}
            self.results[account.username, job_id] = (monotonic() + 3600, result)
            return result

    def get(self, account: Account, job_id: UUID):
        account.require("uploader")
        self.expire()
        record = self.results.get((account.username, job_id))
        if record is None:
            raise HTTPException(404, "Job unavailable")
        return record[1]
