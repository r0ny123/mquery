from typedconfig import Config, key, section  # type: ignore
from typedconfig.source import EnvironmentConfigSource, IniFileConfigSource  # type: ignore
import os
from typing import Any, List, Tuple
from urllib.parse import urlsplit


def strict_bool(value: str) -> bool:
    """Parse a boolean setting. Plain bool() would turn "false" into True."""
    text = str(value).strip().lower()
    if text in ("true", "1", "yes", "on"):
        return True
    if text in ("false", "0", "no", "off", ""):
        return False
    raise ValueError(f"Not a boolean: {value!r} (use true or false)")


def share(value: str) -> float:
    """Parse a share of the indexed bytes, from 0 to 1."""
    number = float(value)
    if not 0 <= number <= 1:
        raise ValueError(f"Must be from 0 to 1: {value!r}")
    return number


def non_negative_float(value: str) -> float:
    number = float(value)
    if not 0 <= number < float("inf"):
        raise ValueError(f"Must be a number, not negative: {value!r}")
    return number


def non_negative_int(value: str) -> int:
    number = int(value)
    if number < 0:
        raise ValueError(f"Must not be negative: {value!r}")
    return number


def near_span(value: str) -> int:
    """Parse a near setting: a span in bytes, true for 256 (ursadb's default
    window) or false for off (0)."""
    try:
        return 256 if strict_bool(value) else 0
    except ValueError:
        span = non_negative_int(value)
        if 2 <= span <= 7:
            raise ValueError(
                f"A near span of {span} is too short to help, use true"
            )
        return span


def positive_int(value: str) -> int:
    """Parse a number of seconds that must be more than 0."""
    number = int(value)
    if number <= 0:
        raise ValueError(f"Must be more than 0: {value!r}")
    return number


@section("database")
class DatabaseConfig(Config):
    # URL of a configured sql database.
    url = key(
        cast=str, required=False, default="postgresql://localhost:5432/mquery"
    )
    # File holding the password, for a url without one (a Docker secret,
    # for example), so the password stays out of the environment.
    password_file = key(cast=str, required=False, default="")


@section("queue")
class QueueConfig(Config):
    # Seconds one search step (a dataset select or a batch scan) may run.
    job_timeout = key(cast=positive_int, required=False, default=300)
    # Seconds a search may sit in the queue with no worker touching it
    # before its attempt is given up as incomplete (0: wait forever).
    wait = key(cast=int, required=False, default=86400)
    # Seconds a worker holds a step without a heartbeat. A worker that
    # died loses its step after this, and the step is run again.
    lease = key(cast=positive_int, required=False, default=30)


@section("mquery")
class MqueryConfig(Config):
    # Serve Prometheus metrics without API authentication.
    metrics_public = key(cast=strict_bool, required=False, default=False)
    # List of plugin specifications separated by comma, for example
    # "mquery.plugins.archive:GzipPlugin"
    plugins = key(cast=str, required=False, default="")
    # Maximum number of yara-scanned files per query (0 means no limit).
    yara_limit = key(cast=int, required=False, default=0)
    # Most matches one search may store (0 means no limit). A search that
    # finds more keeps the ones it has and ends incomplete.
    match_limit = key(cast=int, required=False, default=1_000_000)
    # Every index segment is verified in full this often (days). Used by
    # the indexer, and by the health check to tell what is overdue.
    scrub_days = key(cast=positive_int, required=False, default=30)
    # Directory on a fast disk for the index segments' fast copies: all
    # but the posting lists (ursadb fast-copy). Empty: no copies.
    ursadb_fast_dir = key(cast=str, required=False, default="")
    # Html code to be displayed on the about page.
    about = key(cast=str, required=False, default="")


@section("yarax")
class YaraxConfig(Config):
    # Compile with YARA-X's relaxed regex syntax, for rules written for
    # classic YARA. Recorded with the compiled ruleset.
    legacy_regex = key(cast=strict_bool, required=False, default=False)
    # Comma separated externals to declare and bind for every file
    # (filename, filepath, extension). None by default.
    externals = key(cast=str, required=False, default="")
    # Seconds YARA-X may spend on one file before it gives up by itself.
    scan_timeout = key(cast=int, required=False, default=60)
    # Seconds one file may take from fetch to verdict before the worker
    # kills its scan process. Must be above scan_timeout.
    hard_timeout = key(cast=int, required=False, default=180)
    # Files above this many bytes are not read into memory (0: no limit).
    max_file_size = key(cast=int, required=False, default=1 << 30)
    # Upper bound for the per-pattern match cap (0: none). A file whose
    # size + 2 is above it can't be certified and is left incomplete.
    match_cap_limit = key(cast=int, required=False, default=0)
    # Compiled rulesets each scan process keeps loaded.
    rules_cache = key(cast=int, required=False, default=8)
    # Rules are compiled in a child process, so a rule that takes forever
    # or eats memory can't take the web server with it. Seconds and bytes
    # that child may use; a rule that needs more is treated as rejected.
    compile_timeout = key(cast=int, required=False, default=30)
    compile_memory = key(cast=int, required=False, default=2 << 30)
    # Compiles allowed to run at once in one web process. When they
    # stay busy, a new submission gets a "try again" answer.
    compile_concurrency = key(cast=int, required=False, default=2)
    # Seconds to remember that the translator gave no answer for a rule,
    # so a rule it always times out on doesn't keep taking the slots.
    compile_retry_after = key(cast=int, required=False, default=600)
    # Address space limit, in bytes, of the process each worker scans
    # in (0: none).
    worker_memory = key(cast=int, required=False, default=0)

    # Longest query, in bytes, the translator may hand to ursadb. A rule
    # whose query is longer has no plan and needs a full scan (a file with
    # thousands of rules can translate to megabytes).
    translator_max_query = key(cast=int, required=False, default=1 << 20)
    # Ask the translator for near nodes: a string whose matches are at
    # most this many bytes long must have its grams within one chunk of a
    # chunked ursadb segment (see mquery-indexer --chunk-bytes). true means
    # 256, ursadb's window; keep it at or below the window segments are built
    # with, or near nodes fall back to file level. 0 or false: off.
    translator_near = key(cast=near_span, required=False, default=0)
    # Keep a record of every file indexed from now on (YARA-X's pe, elf,
    # dotnet and macho output, the first 4 KiB and the size), and answer
    # a job from those records instead of reading the files when every
    # one of its rules needs nothing else. Files without a current record
    # are read as usual. Needs the yx2ursa package.
    # Records assume samples are written once: a file changed in place
    # through a shared memory mapping keeps its size and times, and its
    # old record would still be used.
    file_records = key(cast=strict_bool, required=False, default=False)


@section("lanes")
class LanesConfig(Config):
    # True puts every search in a lane when it is submitted: interactive,
    # batch, or the shared sweep that scans every file once for all the
    # broad rules waiting for it. Workers take interactive steps first.
    # False keeps every search in the batch lane, first come first served.
    enabled = key(cast=strict_bool, required=False, default=False)
    # Lane boundaries, as the share of the indexed bytes a search's
    # candidates take, measured on the pinned ursadb index. Below
    # `interactive` a search is interactive, below
    # `batch` it is batch, and from there on it goes to the sweep. The
    # same shares of the indexed bytes are the lanes' byte budgets: a
    # search that scans more than its lane allows moves down a lane.
    # `interactive` may not be above `batch`.
    interactive = key(cast=share, required=False, default=0.001)
    batch = key(cast=share, required=False, default=0.025)
    # The longest a search waits for a shared sweep, in seconds. A sweep
    # starts sooner once the searches waiting for it would together read
    # as much as the whole index (or one of them can't be narrowed down).
    sweep_interval = key(cast=non_negative_int, required=False, default=3600)
    # Comma-separated paths of indexed files that the rules of a search
    # are timed on before its sweep (empty: off). Over the CPU seconds per
    # GB per rule budget, or the rule cap, it waits for a sweep of such
    # searches (see lanes.sweep_members).
    sweep_samples = key(cast=str, required=False, default="")
    sweep_rule_budget = key(
        cast=non_negative_float, required=False, default=0.5
    )
    sweep_max_rules = key(cast=positive_int, required=False, default=1000)
    # Workers of each mquery-daemon process (out of its --scale) that
    # take interactive steps only, so a selective search does not wait
    # for a worker to finish a step of a broad one. -1 (the default)
    # means half of them, rounded down. One worker of each process always
    # takes every lane, so --scale 1 reserves none.
    reserved_workers = key(cast=int, required=False, default=-1)


def webhook_target(value: str) -> Tuple[str, str, int, str]:
    """The scheme, host, port and path (with the query) of an http(s)
    URL to POST to. ValueError, without the URL, if it is not one."""
    try:
        parts = urlsplit(value)
        host, port = parts.hostname or "", parts.port
        host.encode("idna")  # Label rules: no empty or long labels.
    except (ValueError, UnicodeError) as exc:
        raise ValueError("A webhook URL needs a valid host and port") from exc
    if (
        parts.scheme not in ("http", "https")
        or not host
        or "@" in parts.netloc
    ):
        raise ValueError("A webhook URL must be http:// or https://host/...")
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    default = 443 if parts.scheme == "https" else 80
    return parts.scheme, host, port or default, path


def webhook_url(value: str) -> str:
    """An http(s) URL to POST to, or empty for none."""
    if value:
        webhook_target(value)
    return value


@section("webhook")
class WebhookConfig(Config):
    # Where the new matches of livehunt rule sets and searches kept live
    # are POSTed when they have no webhook of their own (empty: nowhere).
    url = key(cast=webhook_url, required=False, default="")
    # File holding the secret that signs each POST (X-Mquery-Signature).
    # Without one, POSTs are not signed.
    secret_file = key(cast=str, required=False, default="")
    # Allow webhooks to loopback, private and link-local addresses.
    allow_private_networks = key(
        cast=strict_bool, required=False, default=False
    )


@section("canary")
class CanaryConfig(Config):
    enabled = key(cast=strict_bool, required=False, default=False)


@section("library")
class LibraryConfig(Config):
    # Directory that library syncs fetch git sources into, one fresh
    # directory each (empty: the system's temporary directory, which may
    # be a tmpfs that takes up to max_bytes of memory per sync).
    cache_dir = key(cast=str, required=False, default="")
    # A fetch that takes more bytes or seconds than this is given up.
    max_bytes = key(cast=positive_int, required=False, default=256 << 20)
    fetch_timeout = key(cast=positive_int, required=False, default=300)


@section("quality")
class QualityConfig(Config):
    # Worker groups (comma-separated) a rule check searches: known-good
    # files, for false positives, and files of a known family, for recall
    # (a check may name others). Empty: that part of the check is off.
    goodware_group = key(cast=str, required=False, default="")
    family_group = key(cast=str, required=False, default="")
    # Seconds a check waits for its searches before it reports what they
    # found so far.
    timeout = key(cast=positive_int, required=False, default=20)


class AppConfig(Config):
    def __init__(self, sources: List[Any]) -> None:
        super().__init__(sources=sources)
        # Not as group_key: that looks up its own name at each read.
        self.database = DatabaseConfig(provider=self.provider)
        self.queue = QueueConfig(provider=self.provider)
        self.mquery = MqueryConfig(provider=self.provider)
        self.yarax = YaraxConfig(provider=self.provider)
        self.lanes = LanesConfig(provider=self.provider)
        self.canary = CanaryConfig(provider=self.provider)
        self.webhook = WebhookConfig(provider=self.provider)
        self.library = LibraryConfig(provider=self.provider)
        self.quality = QualityConfig(provider=self.provider)


def _config_sources():
    return [
        EnvironmentConfigSource(),
        IniFileConfigSource("mquery.ini", must_exist=False),
        IniFileConfigSource(
            os.path.expanduser("~/.config/mquery/mquery.ini"), must_exist=False
        ),
        IniFileConfigSource("/etc/mquery/mquery.ini", must_exist=False),
    ]


app_config = AppConfig(sources=_config_sources())


def database_connect_args() -> dict:
    """Extra arguments for the database driver."""
    path = app_config.database.password_file
    if not path:
        return {}
    with open(path, newline="") as f:
        # Only the line break an editor or `echo` adds at the end.
        return {"password": f.read().rstrip("\r\n")}


# Reject invalid settings before the web server or daemon starts.
app_config.mquery.read()
app_config.yarax.read()
app_config.lanes.read()
app_config.canary.read()
app_config.webhook.read()
app_config.library.read()
app_config.quality.read()
if app_config.lanes.interactive > app_config.lanes.batch:
    raise ValueError("lanes.interactive must not be above lanes.batch")
