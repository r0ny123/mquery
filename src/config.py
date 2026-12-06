from typedconfig import Config, key, section, group_key  # type: ignore
from typedconfig.source import EnvironmentConfigSource, IniFileConfigSource  # type: ignore
import os


def strict_bool(value: str) -> bool:
    """Parse a boolean setting. Plain bool() would turn "false" into True."""
    text = str(value).strip().lower()
    if text in ("true", "1", "yes", "on"):
        return True
    if text in ("false", "0", "no", "off", ""):
        return False
    raise ValueError(f"Not a boolean: {value!r} (use true or false)")


def translator_mode(value: str) -> str:
    """Parse yarax.translator. A typo must not quietly mean "off"."""
    text = str(value).strip().lower()
    if text not in ("off", "shadow", "on"):
        raise ValueError(
            f"Not a translator mode: {value!r} (use off, shadow or on)"
        )
    return text


def share(value: str) -> float:
    """Parse a share of the indexed bytes, from 0 to 1."""
    number = float(value)
    if not 0 <= number <= 1:
        raise ValueError(f"Must be from 0 to 1: {value!r}")
    return number


def non_negative_int(value: str) -> int:
    number = int(value)
    if number < 0:
        raise ValueError(f"Must not be negative: {value!r}")
    return number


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
    # URL to a UrsaDB instance.
    backend = key(cast=str, required=False, default="tcp://127.0.0.1:9281")
    # List of plugin specifications separated by comma, for example
    # "plugins.archive:GzipPlugin, plugins.custom:CustomPlugin"
    plugins = key(cast=str, required=False, default="")
    # Maximum number of yara-scanned files per query (0 means no limit).
    yara_limit = key(cast=int, required=False, default=0)
    # Most matches one search may store (0 means no limit). A search that
    # finds more keeps the ones it has and ends incomplete.
    match_limit = key(cast=int, required=False, default=1_000_000)
    # Html code to be displayed on the about page.
    about = key(cast=str, required=False, default="")
    # The indexer leaves a local file alone until it has not been written
    # to for this many seconds. An index entry is never refreshed, so a
    # file must not be indexed while its producer is still writing it
    # (0: index at once, for producers that rename finished files in).
    index_min_file_age = key(cast=int, required=False, default=60)
    # Set this once every ursadb this server indexes into is new enough to
    # index empty files (r0ny123/ursadb after "Index empty files", #15).
    # Older ones skip them silently, so until then the indexer keeps
    # empty files in the queue instead of losing them.
    index_empty_files = key(cast=strict_bool, required=False, default=False)


@section("yarax")
class YaraxConfig(Config):
    # "off" keeps YARA-X out of the picture. "shadow" compiles every
    # submitted rule with YARA-X and has YARA-X workers re-check the files
    # libyara scanned. libyara's results stay the ones users see.
    mode = key(cast=str, required=False, default="off")
    # Refuse a submission when YARA-X rejects the rule. Off by default, so
    # that turning shadow mode on can't change what users are able to run.
    strict_submit = key(cast=strict_bool, required=False, default=False)
    # Compile with YARA-X's relaxed regex syntax, for rules written for
    # libyara. Recorded with the compiled ruleset.
    legacy_regex = key(cast=strict_bool, required=False, default=False)
    # Comma separated externals to declare and bind for every file
    # (filename, filepath, extension). None by default, like libyara here.
    externals = key(cast=str, required=False, default="")
    # Long-lived YARA-X scan processes per daemon. One per core you want
    # to give them, the binding holds the GIL while it scans.
    workers = key(cast=int, required=False, default=1)
    # Seconds YARA-X may spend on one file before it gives up by itself.
    scan_timeout = key(cast=int, required=False, default=60)
    # Seconds one file may take from fetch to verdict before the
    # supervisor kills the scan process. Must be above scan_timeout.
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
    # Compiles allowed to run at once in one web process. When they are
    # all busy a new rule is not compiled by YARA-X at all (and with
    # strict_submit on the submission gets a "try again" answer).
    # Seconds to remember that a rule's compile gave no answer, so a rule
    # that always times out doesn't keep taking the compile slots.
    compile_retry_after = key(cast=int, required=False, default=600)
    compile_concurrency = key(cast=int, required=False, default=2)
    # Secret used to sign compiled rules stored in the database. With it,
    # scan processes load the stored rules. Without it they don't trust
    # the database with something the engine will execute, and compile
    # the job's source themselves, once per process.
    artifact_key = key(cast=str, required=False, default="")
    # Address space limit of one scan process in bytes (0: none).
    worker_memory = key(cast=int, required=False, default=0)
    # Batches allowed to wait for the YARA-X workers. Past that, new
    # batches are not handed over (and are reported as such).
    max_queued_batches = key(cast=int, required=False, default=10000)

    # What the yx2ursa translator (YARA-X's parser) does with a rule that
    # YARA-X compiled. "off": nothing. "shadow": its ursadb query is stored
    # with the job, next to the one the old parser made, and the old one
    # is still the one sent to ursadb. "on": its query is the one sent,
    # and the old parser's only when there is none to trust. Needs mode =
    # shadow and the yx2ursa package; without them it stays off.
    translator = key(cast=translator_mode, required=False, default="off")
    # Let the translator use ursadb's filesize filter. Leave off until
    # every ursadb this server talks to understands `filesize < N`.
    translator_filesize = key(cast=strict_bool, required=False, default=False)
    # Longest query, in bytes, the translator may hand to ursadb. A longer
    # one is not used and not stored (a file with thousands of rules can
    # translate to megabytes).
    translator_max_query = key(cast=int, required=False, default=1 << 20)
    # Keep a record of every file indexed from now on (YARA-X's pe, elf,
    # dotnet and macho output, the first 4 KiB and the size), and answer
    # a job from those records instead of reading the files when every
    # one of its rules needs nothing else. Files without a current record
    # are read as usual. Needs mode = shadow and the yx2ursa package.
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
    # candidates are estimated to take, from the pilot sample (see
    # mquery-pilot). Below `interactive` a search is interactive, below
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
    # Workers of each mquery-daemon process (out of its --scale) that
    # take interactive steps only, so a selective search does not wait
    # for a worker to finish a step of a broad one. -1 (the default)
    # means half of them, rounded down. One worker of each process always
    # takes every lane, so --scale 1 reserves none.
    reserved_workers = key(cast=int, required=False, default=-1)


class AppConfig(Config):
    database = group_key(DatabaseConfig)
    queue = group_key(QueueConfig)
    mquery = group_key(MqueryConfig)
    yarax = group_key(YaraxConfig)
    lanes = group_key(LanesConfig)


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

# Read the YARA-X settings once now, so that a typo like
# strict_submit=flase stops the web server and the daemon at startup
# instead of failing a request later.
app_config.yarax.read()
app_config.lanes.read()
