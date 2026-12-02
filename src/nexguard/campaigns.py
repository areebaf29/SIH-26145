"""Build reviewable campaign groups from stored network telemetry."""

import argparse
import sys
from collections import defaultdict
from collections.abc import Iterable
from contextlib import closing
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from itertools import groupby
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, ValidationError
from sqlalchemy.exc import SQLAlchemyError

from nexguard.config import Settings
from nexguard.database import database_engine, postgres_url
from nexguard.events import NetworkFlowEvent, UtcTimestamp
from nexguard.feature_export import read_flow_events, utc_time
from nexguard.features import FlowOrigin, feature_windows, window_start
from nexguard.rules import RuleFinding, RulePolicy, evaluate_rules

WINDOW = timedelta(minutes=5)
CAMPAIGN_GAP = timedelta(minutes=30)
MAX_REPORT_REFERENCES = 250_000
Note = Annotated[str, Field(min_length=1, max_length=500)]


class Member(BaseModel):
    finding: RuleFinding
    fingerprint_sha256: str
    event_ids: list[UUID]


class Campaign(BaseModel):
    campaign_id: str
    members: list[Member]


class Amendment(BaseModel):
    finding_id: str
    previous_campaign_id: str
    campaign_id: str
    analyst: Note
    reason: Note
    recorded_at: UtcTimestamp


class CampaignReport(BaseModel):
    version: Literal[1] = 1
    organization_id: UUID
    site_id: UUID
    source_id: UUID
    origin: FlowOrigin
    start: UtcTimestamp
    end: UtcTimestamp
    campaigns: list[Campaign]
    amendments: list[Amendment] = Field(default_factory=list)


def correlate(events: Iterable[NetworkFlowEvent]) -> list[Campaign]:
    """Group matching fingerprint and rule pairs within one authorized source stream."""
    campaigns = []
    latest: dict[tuple[str, str], tuple[datetime, Campaign]] = {}
    policy = RulePolicy()
    source = None
    reference_count = 0

    def index_bucket(bucket, evidence):
        nonlocal source
        for event in bucket:
            scope = (event.organization_id, event.site_id, event.source_id, event.origin)
            if source is None:
                source = scope
            if scope != source:
                raise ValueError("campaign correlation requires one source scope and origin")
            evidence[str(event.data.source_ip)].append(event.event_id)
            yield event

    for _, bucket in groupby(events, key=lambda event: window_start(event.observed_at, WINDOW)):
        evidence: dict[str, list[UUID]] = defaultdict(list)
        for window in feature_windows(index_bucket(bucket, evidence), WINDOW):
            for finding in evaluate_rules(window, policy):
                event_ids = evidence[window.observed_source_ip]
                reference_count += len(event_ids)
                if reference_count > MAX_REPORT_REFERENCES:
                    raise ValueError("campaign report exceeds the evidence limit; shorten the range")
                key = (finding.rule_id, window.fingerprint.sha256)
                previous = latest.get(key)
                if previous is None or window.window_start - previous[0] > CAMPAIGN_GAP:
                    campaign_id = sha256(f"campaign-v1:{finding.finding_id}".encode()).hexdigest()
                    campaign = Campaign(campaign_id=campaign_id, members=[])
                    campaigns.append(campaign)
                else:
                    campaign = previous[1]
                latest[key] = (window.window_end, campaign)
                campaign.members.append(Member(
                    finding=finding, fingerprint_sha256=window.fingerprint.sha256,
                    event_ids=event_ids,
                ))
    return campaigns


def amend(report: CampaignReport, finding_id: str, target: str, analyst: str, reason: str) -> None:
    matches = [
        (campaign, member) for campaign in report.campaigns for member in campaign.members
        if member.finding.finding_id == finding_id
    ]
    if len(matches) != 1:
        raise ValueError("finding must exist exactly once in the report")
    source, member = matches[0]
    if target == "new":
        destination = Campaign(campaign_id=str(uuid4()), members=[])
    else:
        destinations = [campaign for campaign in report.campaigns if campaign.campaign_id == target]
        if len(destinations) != 1:
            raise ValueError("destination campaign must exist exactly once in the report")
        destination = destinations[0]
    if source is destination:
        raise ValueError("finding already belongs to this campaign")
    change = Amendment(
        finding_id=finding_id, previous_campaign_id=source.campaign_id,
        campaign_id=destination.campaign_id, analyst=analyst.strip(), reason=reason.strip(),
        recorded_at=datetime.now(UTC),
    )
    if target == "new":
        report.campaigns.append(destination)
    source.members.remove(member)
    destination.members.append(member)
    report.amendments.append(change)


def build_report(args: argparse.Namespace) -> CampaignReport:
    if not timedelta(0) < args.end - args.start <= timedelta(hours=24):
        raise ValueError("use a positive report range of at most 24 hours")
    if any(window_start(bound, WINDOW) != bound for bound in (args.start, args.end)):
        raise ValueError("report bounds must align with five-minute UTC windows")
    settings = Settings()
    if settings.database_url is None:
        raise ValueError("set NEXGUARD_DATABASE_URL before building a campaign report")
    scope = {name: getattr(args, name) for name in ("organization_id", "site_id", "source_id", "origin")}
    engine = database_engine(postgres_url(settings.database_url.get_secret_value()))
    try:
        with closing(read_flow_events(engine, **scope, start=args.start, end=args.end)) as events:
            campaigns = correlate(events)
    finally:
        engine.dispose()
    return CampaignReport(**scope, start=args.start, end=args.end, campaigns=campaigns)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="correlate a scoped PostgreSQL export")
    for scope in ("organization", "site", "source"):
        build.add_argument(f"--{scope}-id", type=UUID, required=True)
    build.add_argument("--origin", choices=("passive_sensor", "pcap_replay"), required=True)
    build.add_argument("--start", type=utc_time, required=True)
    build.add_argument("--end", type=utc_time, required=True)

    edit = commands.add_parser("amend", help="publish an amended report to stdout")
    edit.add_argument("report", type=Path)
    edit.add_argument("--finding", required=True, help="finding ID to move")
    edit.add_argument("--to", required=True, help="existing campaign ID or new")
    edit.add_argument("--analyst", required=True)
    edit.add_argument("--reason", required=True)
    args = parser.parse_args()

    try:
        if args.command == "build":
            report = build_report(args)
        else:
            report = CampaignReport.model_validate_json(args.report.read_bytes())
            amend(report, args.finding, args.to, args.analyst, args.reason)
    except ValidationError:
        print("Campaign report failed: invalid report, stored event, or setting", file=sys.stderr)
        return 1
    except SQLAlchemyError:
        print("Campaign report failed: PostgreSQL read unavailable", file=sys.stderr)
        return 1
    except (OSError, ValueError, OverflowError) as error:
        print(f"Campaign report failed: {error}", file=sys.stderr)
        return 1

    print(report.model_dump_json())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
