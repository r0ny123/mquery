"""Types for the JSON fields returned by mquery."""

from typing import Literal, NotRequired, TypedDict


class HuntOptions(TypedDict, total=False):
    files_limit: int
    reference: str
    required_plugins: list[str]
    force_slow_queries: bool
    full_run: bool


class HuntAccounting(TypedDict):
    candidates: int
    files_scanned: int
    bytes_scanned: int
    bytes_read: int
    index_bytes: int
    timeouts: int
    scan_cpu_seconds: float
    index_lookup_seconds: float
    scan_seconds: float
    translate_seconds: float | None
    admission_seconds: float | None


class Job(TypedDict):
    id: str
    status: Literal["new", "processing", "done", "cancelled", "incomplete"]
    error: str | None
    rule_name: str
    rule_author: str
    raw_yara: str
    submitted: int
    finished: int | None
    files_limit: int
    reference: str
    files_processed: int
    files_matched: int
    files_in_progress: int
    total_files: int
    files_errored: int
    files_filtered: int
    retry_at: int | None
    datasets_left: int
    total_datasets: int
    agents_left: int
    lane: str
    lane_reason: str | None
    reused_from: str | None
    candidates_reused: int
    accounting: NotRequired[HuntAccounting]


class Match(TypedDict):
    id: int
    file: str
    meta: dict[str, object]
    matches: list[str]
    job_id: int
    context: dict[str, dict[str, dict[str, str]]]
    tags: NotRequired[list[str]]


class MatchPage(TypedDict):
    job: Job
    matches: list[Match]
    next_cursor: int | None


class LiveRule(TypedDict):
    id: int
    name: str
    namespace: str
    owner: str
    raw_yara: str
    enabled: bool
    created: int
    updated: int


class LivehuntCursor(TypedDict):
    agent_group: str
    ruleset_version: int
    start_id: int
    cursor: int
    high_water: int


class LivehuntListing(TypedDict):
    rules: list[LiveRule]
    ruleset_version: int | None
    cursors: list[LivehuntCursor]
