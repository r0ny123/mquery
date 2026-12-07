from datetime import datetime
from enum import Enum
from typing import Any, List, Dict, Optional, Sequence, Literal
from pydantic import BaseModel, Field, validator  # type: ignore
from .models.job import JobView
from .models.agentgroup import AgentGroupView


class JobsSchema(BaseModel):
    jobs: Sequence[JobView]


class ConfigSchema(BaseModel):
    plugin: str
    key: str
    value: str
    description: str


class TaskSchema(BaseModel):
    connection_id: str
    epoch_ms: int
    id: str
    request: str
    work_done: int
    work_estimated: int


class RequestQueryMethod(str, Enum):
    query = "query"
    parse = "parse"


class RequestConfigEdit(BaseModel):
    plugin: str
    key: str
    value: str


# Longest rule source accepted, in UTF-8 bytes.
MAX_RULE_BYTES = 1 << 20


def rule_source(value: Optional[str]) -> Optional[str]:
    """Rule source text: well-formed Unicode, at most MAX_RULE_BYTES."""
    if value is None:
        return None
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError("the rule is not valid Unicode") from None
    if size > MAX_RULE_BYTES:
        raise ValueError(f"the rule is over {MAX_RULE_BYTES} bytes")
    return value


def _rule_source() -> Any:
    return validator("raw_yara", allow_reuse=True)(rule_source)


class RuleCheckSchema(BaseModel):
    raw_yara: str
    _raw_yara = _rule_source()


class QueryRequestSchema(BaseModel):
    raw_yara: str
    _raw_yara = _rule_source()
    taints: Optional[List[str]]
    method: str
    files_limit: Optional[int]
    reference: Optional[str]  # arbitrary data specified by the user
    required_plugins: List[str] = Field([])
    force_slow_queries: bool = False
    # Scan every file, instead of taking over what the last finished
    # search of the same rules found and scanning only newer files.
    full_run: bool = False


class QueryResponseSchema(BaseModel):
    query_hash: str
    warnings: List[str] = []


class ParseResponseSchema(BaseModel):
    rule_name: str
    rule_author: str
    is_global: bool
    is_private: bool
    is_degenerate: bool
    parsed: str


class MatchesSchema(BaseModel):
    job: JobView
    matches: List[Dict]
    next_cursor: Optional[int] = None
    """Pass as `after` to get the next page (only set on a full page)."""


class StatusSchema(BaseModel):
    status: str


class UserSettingsSchema(BaseModel):
    can_register: bool
    plugin_name: str


class UserInfoSchema(BaseModel):
    id: int
    name: str


class UserAuthSchema(BaseModel):
    username: str
    password: str


class AgentSchema(BaseModel):
    name: str
    alive: bool
    tasks: List
    spec: AgentGroupView


class BackendStatusSchema(BaseModel):
    agents: List[AgentSchema]
    components: Dict[str, str]


class BackendStatusDatasetsSchema(BaseModel):
    datasets: Dict


class ServerSchema(BaseModel):
    version: str
    auth_enabled: Optional[str]
    openid_url: Optional[str]
    openid_client_id: Optional[str]
    about: str


class FileToQueueSchema(BaseModel):
    path: str
    index_types: List[Literal["gram3", "text4", "hash4", "wide8"]]
    tags: List[str]


class QueueStatusDatabaseSchema(BaseModel):
    size: int
    oldest_file: Optional[datetime]
    newest_file: Optional[datetime]


class QueueStatusSchema(QueueStatusDatabaseSchema):
    ursadb_id: str


class LivehuntRuleSchema(BaseModel):
    name: Optional[str] = None
    raw_yara: Optional[str] = None
    _raw_yara = _rule_source()
    enabled: Optional[bool] = None


class HuntAccounting(BaseModel):
    candidates: int
    files_scanned: int
    """Files given to the scanner: with a verdict or without one."""
    bytes_scanned: int
    timeouts: int
    scan_cpu_seconds: float
    index_lookup_seconds: float
    scan_seconds: float
    translate_seconds: Optional[float]
    admission_seconds: Optional[float]


class JobDetail(JobView):
    accounting: HuntAccounting
