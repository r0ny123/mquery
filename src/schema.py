from enum import Enum
from typing import Any, List, Dict, Literal, Optional, Sequence
from pydantic import BaseModel, Field, field_validator, model_validator
from pydantic_core import PydanticCustomError
from .models.job import JobView
from .models.agentgroup import AgentGroupView


class JobsSchema(BaseModel):
    jobs: Sequence[JobView]


class ConfigSchema(BaseModel):
    plugin: str
    key: str
    value: str
    description: str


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
    # Not ValueError, whose message pydantic prefixes with "Value error, ".
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise PydanticCustomError(
            "value_error", "the rule is not valid Unicode"
        ) from None
    if size > MAX_RULE_BYTES:
        raise PydanticCustomError(
            "value_error", f"the rule is over {MAX_RULE_BYTES} bytes"
        )
    return value


def _rule_source() -> Any:
    return field_validator("raw_yara")(rule_source)


class RuleCheckSchema(BaseModel):
    raw_yara: str
    _raw_yara = _rule_source()


class RuleQualitySchema(RuleCheckSchema):
    # Some of the groups of quality.family_group (comma-separated) to
    # check the rule's recall on, in place of all of them.
    family_group: Optional[str] = None


class QueryRequestSchema(BaseModel):
    @model_validator(mode="before")
    @classmethod
    def reject_taints(cls, value: Any) -> Any:
        if isinstance(value, dict) and "taints" in value:
            raise ValueError("taints are no longer supported")
        return value

    raw_yara: str
    _raw_yara = _rule_source()
    method: str
    files_limit: Optional[int] = None
    reference: Optional[str] = None  # arbitrary data specified by the user
    required_plugins: List[str] = Field([])
    force_slow_queries: bool = False
    # Scan every file, instead of taking over what the last finished
    # search of the same rules found and scanning only newer files.
    full_run: bool = False


class QueryResponseSchema(BaseModel):
    query_hash: str
    warnings: List[str] = []


class QuickRequestSchema(BaseModel):
    kind: Literal["hex", "text", "hash"]
    value: str = Field(max_length=16384)
    ascii: bool = False
    wide: bool = False
    nocase: bool = False


class QuickResponseSchema(BaseModel):
    rule: str


class ParseResponseSchema(BaseModel):
    rule_name: str
    rule_author: str
    is_global: bool
    is_private: bool
    is_degenerate: bool
    parsed: str


class JobResult(JobView):
    certificate: Optional[Dict[str, Any]] = None
    live: bool = False
    """Kept live: the search takes a pass over new files as they are
    indexed."""
    new_matches: Optional[int] = None
    """Kept live: the matches new in its last pass."""


class MatchesSchema(BaseModel):
    job: JobResult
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
    spec: AgentGroupView


class BackendStatusSchema(BaseModel):
    agents: List[AgentSchema]
    components: Dict[str, str]


class BackendStatusDatasetsSchema(BaseModel):
    datasets: Dict


class ServerSchema(BaseModel):
    version: str
    auth_enabled: Optional[str] = None
    openid_url: Optional[str] = None
    openid_client_id: Optional[str] = None
    about: str


class LivehuntRuleSchema(BaseModel):
    name: Optional[str] = None
    raw_yara: Optional[str] = None
    _raw_yara = _rule_source()
    enabled: Optional[bool] = None
    webhook: Optional[str] = None
    """Where its new matches are POSTed; empty for the default."""


class LibraryImportSchema(BaseModel):
    # Rule set sources by name, each like a livehunt rule set's.
    rules: Dict[str, str]
    tags: Optional[List[str]] = None

    @field_validator("rules")
    @classmethod
    def _sources(cls, value: Dict[str, str]) -> Dict[str, str]:
        for source in value.values():
            rule_source(source)
        return value


class LibrarySourceSchema(BaseModel):
    name: str = Field(min_length=1, pattern=r"^[\w.-]+$")
    url: str
    branch: str = Field("main", pattern=r"^[\w.][\w./-]*$")
    glob: str = "*.yar"
    # Seconds between syncs (0: only when asked).
    interval: int = Field(86400, ge=0)


class HuntAccounting(BaseModel):
    candidates: int
    files_scanned: int
    """Files given to the scanner: with a verdict or without one."""
    bytes_scanned: int
    """Bytes of file content scanned, a stored sample decoded."""
    bytes_read: int
    """Bytes read from disk for them: a stored sample's compressed size,
    nothing for a file answered from its record."""
    index_bytes: int
    """Bytes of index pages the selects read: ursadb directory nodes and
    blocks, posting lists, sizes and catalog ids, each page once per
    select, which is what they cost from disk with a cold page cache."""
    timeouts: int
    scan_cpu_seconds: float
    index_lookup_seconds: float
    scan_seconds: float
    translate_seconds: Optional[float] = None
    admission_seconds: Optional[float] = None


class HuntCost(BaseModel):
    """What the search was predicted to cost when it was submitted, next
    to what it took. A search in a shared sweep took the sweep's bytes
    and CPU."""

    lane: str
    """The lane it was predicted for."""
    predicted_bytes: int
    predicted_cpu_seconds: float
    predicted_seconds: float
    bytes: int
    cpu_seconds: float
    seconds: Optional[float] = None
    """From submission to the end, once the search is done."""


class JobDetail(JobResult):
    accounting: HuntAccounting
    cost: Optional[HuntCost] = None
