"""YARA-X verification: compile once, read once, one outcome per file.

This module has no database or queue code in it. It knows how to turn a
rule source into a compiled artifact, how to get a file's bytes exactly
once, and how to turn one scan into exactly one outcome.

The rule the whole module is built around: a file is `no_match` only if
YARA-X finished a whole-file scan of the bytes we verified, with nothing
truncated. Anything else (a read that came back short, a timeout, a match
cap we cannot prove harmless, a crash in the binding) gets its own outcome
and is never folded into "nothing matched".
"""

import base64
import hashlib
import importlib
import io
import json
import logging
import math
import os
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from contextlib import contextmanager, suppress
from functools import cache
from importlib import metadata
from mmap import ACCESS_READ, mmap
from typing import (
    Any,
    Callable,
    Dict,
    Generator,
    List,
    Mapping,
    NamedTuple,
    NoReturn,
    Optional,
    Sequence,
    Tuple,
    Union,
)

import yara_x

try:
    from . import rulespeed, samples
    from .paths import encode_path, fs_path
except ImportError:
    import rulespeed  # type: ignore
    import samples  # type: ignore
    from paths import encode_path, fs_path  # type: ignore

# Outcomes. `match` and `no_match` are verdicts, the other three mean the
# file still has to be looked at by somebody.
MATCH = "match"
NO_MATCH = "no_match"
ERROR = "error"
TIMEOUT = "timeout"
INCOMPLETE = "incomplete"

VERDICTS = (MATCH, NO_MATCH)
OUTCOMES = (MATCH, NO_MATCH, ERROR, TIMEOUT, INCOMPLETE)

# Externals a deployment may switch on. Values come from the name the file
# is indexed under, never from a temporary path a plugin handed us.
SUPPORTED_EXTERNALS: Dict[str, Callable[[str], str]] = {
    "filename": os.path.basename,
    "filepath": lambda name: name,
    "extension": lambda name: os.path.splitext(name)[1],
}

CONTEXT_BYTES = 32

# The match-cap argument in FileScanner.scan ("a pattern stores at most one
# match per start offset") was checked against this engine version. It has
# to be checked again before this constant, and the pin, move.
CAP_BOUND_CHECKED_FOR = "1.25.0"


_NATIVE: Any = importlib.import_module("yara_x.yara_x").__file__


def _installed() -> Tuple[int, ...]:
    """Which build of YARA-X is installed, to compare."""
    try:
        info = os.stat(_NATIVE)
    except OSError:
        return ()
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


_LOADED = _installed()


def engine_replaced() -> bool:
    """Whether another YARA-X was installed since this process loaded its
    own. The processes it starts load that one, so what they say must not
    be kept under the build hash of this one."""
    return _installed() != _LOADED


@cache
def build_version() -> str:
    """Of the binding this process runs: one installed later is another."""
    return metadata.version("yara-x")


def engine_version() -> str:
    """Upstream engine release, shared with the translator and file records."""
    return build_version().partition("+mquery.")[0]


@cache
def _engine_build_hash(version: str) -> str:
    binding = importlib.import_module("yara_x.yara_x")
    path = binding.__file__
    if path is None:
        raise RuntimeError("YARA-X binding has no on-disk build")
    with open(path, "rb") as native:
        digest = hashlib.file_digest(native, "sha256")
    digest.update(b"\0" + version.encode("utf-8"))
    return digest.hexdigest()


def engine_build_hash() -> str:
    """Fingerprint the native binding and its full distribution version."""
    return _engine_build_hash(build_version())


class Options(NamedTuple):
    """Everything besides the source that changes what a compile means."""

    legacy_regex: bool = False
    externals: Tuple[str, ...] = ()

    def key(self) -> str:
        """Stable text form, stored next to the artifact."""
        return json.dumps(
            {
                "legacy_regex": self.legacy_regex,
                "externals": sorted(self.externals),
            },
            sort_keys=True,
        )

    @classmethod
    def from_key(cls, key: str) -> "Options":
        raw = json.loads(key)
        return cls(bool(raw["legacy_regex"]), tuple(raw["externals"]))


def parse_externals(spec: str) -> Tuple[str, ...]:
    """Parse the comma separated config value into known external names."""
    names = tuple(sorted({n.strip() for n in spec.split(",") if n.strip()}))
    unknown = [name for name in names if name not in SUPPORTED_EXTERNALS]
    if unknown:
        raise ValueError(f"Unsupported YARA-X externals: {unknown}")
    return names


def externals_for(name: str, options: Options) -> Dict[str, bytes]:
    """Values of every declared external for one file."""
    return {
        key: encode_path(SUPPORTED_EXTERNALS[key](name))
        for key in options.externals
    }


class RuleRejected(Exception):
    """YARA-X refused the rule source."""

    def __init__(
        self, message: str, errors: List[Dict[str, Any]], error_count: int = 0
    ) -> None:
        super().__init__(message)
        self.errors = errors
        self.error_count = error_count

    def diagnostics(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {"errors": self.errors}
        if self.error_count > len(self.errors):
            result["error_count"] = self.error_count
        return result


def _span(item: Dict[str, Any]) -> Dict[str, int]:
    labels = item.get("labels") or []
    return (labels[0].get("span") if labels else None) or {
        "start": 0,
        "end": 0,
    }


# The editor gets at most this many diagnostics, each with its reason.
MAX_DIAGNOSTICS = 100
# Longest reason added to a refusal's message, which shows one error.
MAX_REASON = 1024


def _speed(raw: bytes, item: Dict[str, Any]) -> Optional[str]:
    """Why YARA-X found a pattern or loop slow, if that is what it says.
    A reason only helps: when working it out fails, there is none, and
    the compile's verdict stays what YARA-X said."""
    try:
        return rulespeed.explain(raw, item.get("code") or "", **_span(item))
    except Exception:
        logging.debug("no reason for %s", item.get("code"), exc_info=True)
        return None


def _explained(
    raw: bytes, items: List[Dict[str, Any]]
) -> List[Tuple[Dict[str, Any], Optional[str]]]:
    """The items the editor is shown, each with its reason, worked out
    once."""
    return [(item, _speed(raw, item)) for item in items[:MAX_DIAGNOSTICS]]


def _costly_xor(source: str) -> List[Tuple[Dict[str, Any], str]]:
    """Warnings, in the form of YARA-X's, for the patterns that search
    for many xor keys. Like the other reasons, they only help: when
    finding them fails there are none."""
    try:
        found = rulespeed.costly_xor(source)
    except Exception:
        logging.debug("no xor warnings", exc_info=True)
        return []
    return [
        (
            {
                "code": rulespeed.COSTLY_XOR,
                "title": "pattern with a wide xor range",
                "labels": [
                    {
                        "span": {"start": start, "end": end},
                        "text": "xor with many keys",
                    }
                ],
            },
            reason,
        )
        for start, end, reason in found[:MAX_DIAGNOSTICS]
    ]


def _with_reason(
    message: str, errors: List[Dict[str, Any]], first: Optional[str]
) -> str:
    """YARA-X's message, which shows its first error, with that error's
    reason, and how many other slow patterns the editor explains."""
    if first is None:
        return message
    if len(first) > MAX_REASON:
        first = first[: MAX_REASON - 3] + "..."
    message += f"\n= why: {first}"
    others = sum(e.get("code") in rulespeed.SLOW_PATTERN for e in errors) - 1
    if others > 0:
        message += (
            f"\n= and {others} more slow pattern{'s' if others > 1 else ''}"
            ", each explained in the editor"
        )
    return message


def _editor_errors(
    source: str,
    message: str,
    explained: Sequence[Tuple[Dict[str, Any], Optional[str]]],
) -> List[Dict[str, Any]]:
    """Limit the reply and convert byte spans to UTF-16 offsets."""
    diagnostics: List[Dict[str, Any]] = []
    for error, speed in explained[:MAX_DIAGNOSTICS]:
        labels = error.get("labels") or []
        lines = [error["title"], *(label["text"] for label in labels)]
        diagnostics.append(
            {
                "code": error.get("code"),
                # The reason is kept whole: it is the point of the message.
                "message": "\n".join(lines)[:512]
                + (f"\n{speed}" if speed else ""),
                **_span(error),
            }
        )
    if not diagnostics:
        return [{"code": None, "message": message[:512], "start": 0, "end": 0}]

    raw = source.encode("utf-8")
    offsets = {}
    previous = units = 0
    # Measure disjoint slices, even when spans overlap or arrive out of order.
    for end in sorted(
        {d[key] for d in diagnostics for key in ("start", "end")}
    ):
        units += len(raw[previous:end].decode().encode("utf-16-le")) // 2
        offsets[end] = units
        previous = end
    for diagnostic in diagnostics:
        diagnostic["start"] = offsets[diagnostic["start"]]
        diagnostic["end"] = offsets[diagnostic["end"]]
    return diagnostics


class CompileUnavailable(Exception):
    """The compile child did not give an answer (timeout, crash, damaged
    reply). Says nothing about the rule, so it must not be remembered as
    a verdict on it."""


class CompileTimeout(CompileUnavailable):
    """The rule did not compile within the time allowed. Trying again
    with the same settings ends the same way."""


class TranslationUnavailable(Exception):
    """The translator gave no query that can be trusted. Says why."""


class TranslateRequest(NamedTuple):
    """What the translator is asked for, next to the rule source."""

    relaxed_re: bool = False
    # Size bounds (`filesize < N` and the like) as query leaves.
    filesize: bool = True
    # Longest combined query, in bytes, worth keeping.
    max_query: int = 1 << 20
    # The yx2ursa build the caller expects to answer (its BUILD_ID).
    build: Optional[str] = None
    # Longest match, in bytes, of a string put in a near node (None: off).
    near: Optional[int] = None


class Translation(NamedTuple):
    """Outcome of one translation: the queries, or why there are none."""

    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    elapsed_ns: int = 0


class Compiled(NamedTuple):
    rules: Any  # None from compile_isolated
    blob: bytes
    # Of the blob, compiled without the rules' meta sections: what the
    # verdicts depend on, so a metadata-only edit keeps it (see without_meta).
    sha256: str
    warnings: int
    seconds: float
    # Set when a translation was asked for with the compile.
    translation: Optional[Translation] = None
    # The modules the rules import.
    imports: Tuple[str, ...] = ()
    # YARA-X's warnings about slow loops, as editor diagnostics with the
    # reason. Never a reason to refuse the rule.
    slow: Tuple[Dict[str, Any], ...] = ()


def source_sha256(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


# Comments, text strings and regular expressions: no keyword is in them.
# YARA divides with a backslash, so a slash outside these starts one.
_OPAQUE = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|/(?:\\.|[^/\\\n])+/'
    r"|[$#@!]?[A-Za-z0-9_.]+"
    # The start of a literal or a comment that has no end.
    r'|["/]',
    re.S,
)


_KEYWORDS = (
    "all and any ascii at base64 base64wide condition contains defined"
    " endswith entrypoint false filesize for fullword global icontains"
    " iendswith iequals import in include istartswith matches meta nocase"
    " none not of or private rule startswith strings them true wide xor with"
)
# The space YARA-X takes. \s has more.
_WS = r"[ \t\r\n]*"
# A meta section that is surely valid, from what comes before it: it opens
# a rule, and has no escapes, comments or odd numbers.
_SIMPLE_META = re.compile(
    rf"{_WS}\{{{_WS}meta{_WS}:{_WS}"
    rf"(?:(?!(?:{_KEYWORDS.replace(' ', '|')})\b)"
    rf"[A-Za-z_][A-Za-z0-9_]{{0,100}}{_WS}={_WS}"
    r'(?:"[^"\\\x00-\x1f]*"|(?:true|false|-?(?:0|[1-9][0-9]{0,17}))\b)'
    rf"{_WS})+"
)


def without_meta(source: str, simple: bool = False) -> Optional[str]:
    """The source without its meta sections, or None when it has none.

    Metadata never changes which rules match a file, and mquery's results
    carry rule names but no metadata. `meta`, `strings` and `condition`
    are reserved words, so outside comments and literals a `meta` is a
    section header, and the section runs to the next header. Tags stay:
    nothing was measured to gain from dropping them.

    None as well if `simple` is asked for and a section is not simple:
    the source may then be wrong where the rest is not."""
    cut, start, before, end = [], None, 0, 0
    for found in _OPAQUE.finditer(source):
        word = found.group()
        if word == "meta":
            start, before = found.start(), end
        elif word in ("strings", "condition") and start is not None:
            if simple and not _SIMPLE_META.fullmatch(
                source, before, found.start()
            ):
                return None
            cut.append((start, found.start()))
            start = None
        elif simple and word in ('"', "/"):
            return None
        end = found.end()
    if not cut or start is not None:
        return None
    kept, last = [], 0
    for begin, end in cut:
        kept.append(source[last:begin])
        last = end
    return "".join(kept) + source[last:]


# The values of a whole file that a scan can tell, by yx2ursa's names for
# them: the module and the call.
TOLD = {
    "imphash": ("pe", "imphash()"),
    "md5": ("hash", "md5(0, filesize)"),
    "sha1": ("hash", "sha1(0, filesize)"),
    "sha256": ("hash", "sha256(0, filesize)"),
}
# Starts the lines that tell one. Rules can log too, but not guess this.
_TOLD_BY = os.urandom(8).hex()


def teller(names: Sequence[str]) -> str:
    """Rules that log the value a file has for each of `names`, or nothing
    after its name when it has none (no file but a PE has an imphash).
    They are private, so no scan reports them. YARA-X computes a hash once
    per scan, whoever asks."""
    source = 'import "console"'
    for module in sorted({TOLD[name][0] for name in names}):
        source += f' import "{module}"'
    for name in names:
        log = f'console.log("{_TOLD_BY}{name}="'
        source += f"""
            private rule {name} {{
                condition: {log}, {".".join(TOLD[name])}) or {log})
            }}"""
    return source


# The codes of the warnings that compile_rules explains.
SPEED = (rulespeed.SLOW_LOOP, *rulespeed.SLOW_PATTERN)


def compile_rules(
    source: str,
    options: Options = Options(),
    serialize: bool = True,
    learns: Sequence[str] = (),
) -> Compiled:
    """Strict compile: no includes, slow patterns are errors.

    The source is passed through untouched. Raises RuleRejected with
    YARA-X's own message, which already points at the line and column,
    and says why each slow pattern is slow. The rules that tell what it
    `learns` come in a namespace of their own, out of reach of the
    source's names and global rules.
    """
    started = time.perf_counter()
    # Unless there is something to show in the source, one compile is enough.
    stripped = without_meta(source, simple=True) if serialize else None
    quick, warnings = _quietly(stripped, options) if stripped else (None, [])
    shown = any(w.get("code") in SPEED for w in warnings)
    rules = None if shown else quick
    compiler = _compiler(options)
    try:
        if rules is None:
            compiler.add_source(source)
            # build() leaves the compiler empty, warnings included.
            warnings = compiler.warnings()
            if learns:
                compiler.new_namespace("teller")
                compiler.add_source(teller(learns))
            rules = compiler.build()
    except yara_x.CompileError as exc:
        errors = compiler.errors()
        explained = _explained(source.encode("utf-8"), errors)
        first = explained[0][1] if explained else None
        message = _with_reason(str(exc), errors, first)
        raise RuleRejected(
            message, _editor_errors(source, message, explained), len(errors)
        ) from exc
    loops = [w for w in warnings if w.get("code") in SPEED]
    slow = [(w, r) for w, r in _explained(source.encode("utf-8"), loops) if r]
    slow += _costly_xor(source)
    blob = b""
    if serialize:
        # Identity only: nothing loads the blob.
        stripped = without_meta(source) if quick is None else None
        try:
            plain = rules if quick is None else quick
            if stripped is not None:
                plain = _plain(stripped, options)
        except yara_x.CompileError:
            plain = rules
        buffer = io.BytesIO()
        plain.serialize_into(buffer)
        blob = buffer.getvalue()
    return Compiled(
        rules,
        blob,
        hashlib.sha256(blob).hexdigest(),
        len(warnings),
        time.perf_counter() - started,
        None,
        tuple(rules.imports()),
        tuple(_editor_errors(source, "", slow) if slow else ()),
    )


def _compiler(options: Options, strict: bool = True) -> Any:
    compiler = yara_x.Compiler(
        relaxed_re_syntax=options.legacy_regex,
        error_on_slow_pattern=strict,
        includes_enabled=False,
    )
    for name in options.externals:
        compiler.define_global(name, "")
    return compiler


def _quietly(source: str, options: Options) -> Tuple[Any, List[Any]]:
    """The compiled rules and the warnings, or None and none if it has
    an error."""
    compiler = _compiler(options)
    try:
        compiler.add_source(source)
        warnings = compiler.warnings()
        return compiler.build(), warnings
    except yara_x.CompileError:
        return None, []


def _plain(source: str, options: Options) -> Any:
    compiler = _compiler(options, strict=False)
    compiler.add_source(source)
    return compiler.build()


# What the yx2ursa binding raises, as far as it is known. A panic comes
# out as RuntimeError; the rest are argument conversions (a source with
# lone surrogates, a wrong limit).
TRANSLATE_ERRORS = (
    RuntimeError,
    TypeError,
    UnicodeEncodeError,
    ValueError,
    OverflowError,
    MemoryError,
)


_translator_build: Optional[Tuple[Optional[str]]] = None


def translator_build() -> Optional[str]:
    """Identity of the installed yx2ursa build, None without one.

    This is not the package version: that stays the same from one fix
    of the translator to the next. Translations are remembered, and the
    build that made them is how a stale one is told from a current one.
    Loading the module doesn't translate anything, and it is done once
    per process.
    """
    global _translator_build
    if _translator_build is None:
        try:
            build = getattr(_load_translator(), "BUILD_ID", None)
        except TranslationUnavailable:
            build = None
        _translator_build = (build if isinstance(build, str) else None,)
    return _translator_build[0]


def _load_translator() -> Any:
    # Optional at import time on purpose: mquery runs without the wheel,
    # every search is then a full scan.
    try:
        return importlib.import_module("yx2ursa")
    except ImportError as exc:
        raise TranslationUnavailable(
            f"yx2ursa is not installed ({exc})"
        ) from None


def parser_mismatch(module: Any) -> Optional[str]:
    """Why the translator's queries can't be trusted with this YARA-X:
    they were proven against the release its parser comes from."""
    parser = getattr(module, "PARSER_VERSION", None)
    if parser == engine_version():
        return None
    return (
        f"yx2ursa is built on the YARA-X {parser} parser, "
        f"the scanner is YARA-X {engine_version()}"
    )


# Size bounds alone do not narrow the candidates by content.
_LITERAL = re.compile(r"\{[0-9a-f]")


def has_literal(query: object) -> bool:
    return isinstance(query, str) and bool(_LITERAL.search(query))


def _slim_rule(rule: Dict[str, Any], patterns: bool) -> Dict[str, Any]:
    slim = {
        key: rule.get(key)
        for key in ("rule", "query", "all", "global", "private", "lits")
    }
    slim["fallbacks"] = list(rule.get("fallbacks") or [])
    if patterns:
        slim["patterns"] = [
            {key: pattern.get(key) for key in ("id", "src", "query", "all")}
            for pattern in rule.get("patterns") or []
        ]
    return slim


def slim_translation(result: Dict[str, Any], max_query: int) -> Dict[str, Any]:
    """Cut yx2ursa's answer down to what is kept with a job.

    The combined query is all or nothing: over `max_query` bytes it is
    dropped, never shortened, because a shortened query is a different
    and possibly narrower one. So are the `facts`. The per-rule queries
    and the explain lines are for people to read, so they are kept while
    they fit in a few times that and left out (and marked as such) after.
    """
    combined = result["combined"]
    rules = result["rules"]
    if not isinstance(combined, str) or not isinstance(rules, list):
        raise TranslationUnavailable("yx2ursa gave an answer of another shape")
    kept: Dict[str, Any] = {
        "combined": combined,
        "includes": int(result.get("includes") or 0),
        "rules": [],
    }
    if "combined_ir" in result:
        kept["combined_ir"] = result["combined_ir"]
    size = len(combined.encode("utf-8"))
    facts = result.get("facts")
    if size > max_query:
        kept["combined"] = None
        if "combined_ir" in kept:
            kept["combined_ir"] = None
        kept["combined_dropped"] = (
            f"the combined query is {size} bytes, "
            f"over the limit of {max_query}"
        )
    elif facts and len(json.dumps(facts)) <= max_query:
        kept["facts"] = facts
    budget = max(4 * max_query, 1 << 16)
    for rule in rules:
        for entry in (_slim_rule(rule, True), _slim_rule(rule, False)):
            size = len(json.dumps(entry))
            if size <= budget:
                budget -= size
                break
        else:
            entry = {
                "rule": rule.get("rule"),
                "all": rule.get("all"),
                "private": rule.get("private"),
                "has_literal": has_literal(rule.get("query")),
                "omitted": True,
            }
        kept["rules"].append(entry)
    return kept


def translate_rules(
    source: str,
    request: TranslateRequest = TranslateRequest(),
    module: Any = None,
) -> Dict[str, Any]:
    """Translate a rule source to ursadb queries with yx2ursa.

    Raises TranslationUnavailable whenever the answer can't be trusted,
    and never anything else for something the translator did. The check
    that matters most is the version one: the translator's queries were
    proven against one YARA-X release, the one its parser comes from.
    With any other scanner they prove nothing, so there is no query.

    Runs in the compile child. It parses the whole source while holding
    on to the caller's thread, so don't call it from a request handler.
    """
    if module is None:
        module = _load_translator()
    mismatch = parser_mismatch(module)
    if mismatch:
        raise TranslationUnavailable(mismatch)
    build = getattr(module, "BUILD_ID", None)
    if request.build is not None and build != request.build:
        # The package was replaced under a running server. What comes
        # back would be remembered under the old build's name.
        raise TranslationUnavailable(
            f"yx2ursa build {build} is installed, {request.build} was "
            "expected (restart the server after upgrading it)"
        )
    try:
        result = module.translate(
            source,
            relaxed_re=request.relaxed_re,
            filesize=request.filesize,
            near=request.near,
        )
        return slim_translation(result, request.max_query)
    except TranslationUnavailable:
        raise
    except (*TRANSLATE_ERRORS, KeyError, AttributeError) as exc:
        raise TranslationUnavailable(
            f"yx2ursa failed: {type(exc).__name__}: {exc}"[:500]
        ) from None
    except BaseException as exc:
        if not _is_binding_panic(exc):
            raise
        raise TranslationUnavailable("yx2ursa panicked") from None


_forker_lock = threading.Lock()
# The process that compile children are forked from, and the socket that
# requests are handed to it over.
_forker: Optional[Tuple["subprocess.Popen[bytes]", socket.socket]] = None


def _start_forker() -> Tuple["subprocess.Popen[bytes]", socket.socket]:
    global _forker
    ours, theirs = socket.socketpair()
    with theirs:
        process = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), json.dumps(_LOADED)],
            stdin=theirs.fileno(),
            stdout=subprocess.DEVNULL,
            process_group=0,  # Ctrl-C in a terminal is for the server.
        )
    _forker = process, ours
    return process, ours


@contextmanager
def warm_compiler() -> Generator[None, None, None]:
    """Have the forker up before the first rule comes. It and its children
    end with this block, and with this process however that ends."""
    global _forker
    with _forker_lock, suppress(OSError):  # The first rule tries again.
        _start_forker()
    try:
        yield
    finally:
        with _forker_lock:
            forker, _forker = _forker, None
        if forker:
            forker[1].close()
            forker[0].wait()


def _same_engine() -> None:
    if engine_replaced():
        raise CompileUnavailable("YARA-X was replaced: restart mquery")


def _run_child(
    request: Dict[str, Any], timeout: float
) -> Tuple[bytes, Optional[int]]:
    """Have a child of its own answer one request: what it wrote, and its
    exit code (None when it had to be killed at the deadline)."""
    data = json.dumps(request).encode("utf-8")
    deadline = time.monotonic() + timeout
    output = bytearray()
    ours, theirs = socket.socketpair()
    with ours:
        try:
            with theirs, _forker_lock:
                forker = _forker
                if forker is None or forker[0].poll() is not None:
                    forker = _start_forker()
                socket.send_fds(forker[1], [b"x"], [theirs.fileno()])
        except OSError as exc:
            raise CompileUnavailable(
                f"could not start the YARA-X compiler: {exc}"
            ) from None
        try:
            ours.settimeout(timeout)
            ours.sendall(data)
            ours.shutdown(socket.SHUT_WR)
            while True:
                ours.settimeout(max(deadline - time.monotonic(), 0.001))
                if not (more := ours.recv(1 << 20)):
                    break
                output += more
        except TimeoutError:
            return bytes(output), None  # Closing the socket has it killed.
        except ConnectionError:
            pass  # It ended before it had read the request.
    _same_engine()
    answer, _, code = bytes(output).rpartition(b"\n")
    try:
        return answer, int(code)
    except ValueError:
        raise CompileUnavailable(
            "the YARA-X compiler ended without an answer"
        ) from None


def _serve(control: socket.socket) -> NoReturn:
    """Fork the children, from a process that has done one compile and so
    has the engine's setup behind it. It has one thread, and reads no rule:
    a request comes as a socket and goes on to a child that was forked
    ahead for it. That one says when its answer is complete. The exit code
    of one that dies before is put after what it wrote.

    A child is killed when the server hangs up on it, which it does at the
    deadline, and all of them are when the server is gone."""
    poll = select.poll()
    poll.register(control, select.POLLIN)
    running: Dict[int, Tuple[int, socket.socket, socket.socket]] = {}
    while True:
        pid, line = _fork()
        waiting = True
        while waiting:
            for fd, _ in poll.poll():
                if fd == control.fileno():
                    fds = socket.recv_fds(control, 1, 1)[1]
                    if not fds:
                        os.killpg(os.getpid(), signal.SIGKILL)
                    try:
                        socket.send_fds(line, [b"x"], fds)
                    except OSError:  # It was killed while it waited.
                        os.waitpid(pid, 0)
                        line.close()
                        pid, line = _fork()
                        socket.send_fds(line, [b"x"], fds)
                    request = socket.socket(fileno=fds[0])
                    for side in line, request:
                        running[side.fileno()] = pid, line, request
                        poll.register(side, 0)  # Only says that it closed.
                    waiting = False
                elif fd in running:
                    child, end, asked = running.pop(fd)
                    poll.unregister(fd)
                    os.kill(child, signal.SIGKILL)
                    if fd != end.fileno():
                        continue
                    _, status = os.waitpid(child, 0)
                    if running.pop(asked.fileno(), None):
                        poll.unregister(asked)
                    code = os.waitstatus_to_exitcode(status)
                    with suppress(OSError):
                        asked.send(b"\n%d" % code, socket.MSG_DONTWAIT)
                    asked.close()
                    end.close()


def _fork() -> Tuple[int, socket.socket]:
    line, theirs = socket.socketpair()
    pid = os.fork()
    if not pid:
        _child(theirs)
    theirs.close()
    return pid, line


def _warm_if_idle(line: socket.socket) -> None:
    # A first compile dirties many pages shared with the forker. Pay
    # that cost while waiting, but skip the extra work during a burst.
    ready = select.poll()
    ready.register(line, select.POLLIN)
    if not ready.poll(35):
        compile_rules("rule warm { condition: true }", serialize=False)


def _child(line: socket.socket) -> NoReturn:
    """Wait for one request, answer it and end. Nothing else of the forker
    stays open, least of all the requests of other children, but `line`:
    that it closes tells the forker that this one ended."""
    code = 1
    try:
        os.dup2(line.fileno(), 0)
        os.dup2(1, 2)
        os.closerange(3, line.fileno())
        os.closerange(line.fileno() + 1, 1 << 12)
        _warm_if_idle(line)
        fds = socket.recv_fds(line, 1, 1)[1]
        if fds:
            os.dup2(fds[0], 0)
            os.dup2(fds[0], 1)
            os.close(fds[0])
            _compile_child()
            sys.stdout.buffer.write(b"\n0")
            sys.stdout.flush()
            # The server need not wait for the process to be taken down.
            socket.socket(fileno=1).shutdown(socket.SHUT_WR)
        code = 0
    finally:
        os._exit(code)


def _child_request(
    source: str,
    options: Options,
    timeout: float,
    memory: int,
    translate: Optional[TranslateRequest],
    compile: bool = True,
) -> Dict[str, Any]:
    request: Dict[str, Any] = {
        "source": source,
        "options": options.key(),
        "memory": memory,
        # Reached only after the wall clock deadline (a child has used
        # some milliseconds before its request comes), so this matters
        # when the parent is gone and nobody kills us.
        "cpu": math.ceil(timeout) + 1,
    }
    if not compile:
        request["compile"] = False
    if translate is not None:
        request["translate"] = translate._asdict()
    return request


def _read_translation(
    tail: bytes, code: Optional[int], timeout: float
) -> Translation:
    """The translator's part of the child's output, whatever state the
    child ended in. Never raises: no translation is an answer too."""
    if code is None:
        return Translation(
            error=f"the rule did not translate within {timeout:g} seconds"
        )
    if code != 0:
        return Translation(error=f"the translator crashed (exit {code})")
    try:
        reply = json.loads(tail)
        if reply["ok"]:
            if not isinstance(reply["result"], dict):
                raise ValueError("not a translation")
            return Translation(
                result=reply["result"], elapsed_ns=reply.get("elapsed_ns", 0)
            )
        return Translation(
            error=str(reply["reason"]), elapsed_ns=reply.get("elapsed_ns", 0)
        )
    except (ValueError, KeyError, TypeError):
        return Translation(error="the translator gave a damaged result")


def compile_isolated(
    source: str,
    options: Options = Options(),
    timeout: float = 30,
    memory: int = 0,
    translate: Optional[TranslateRequest] = None,
    keep_blob: bool = True,
) -> Compiled:
    """compile_rules, but in a child process with a deadline.

    The binding holds the GIL while it compiles and nothing bounds how
    long or how much memory a hostile rule takes, so the compile runs in
    a child that can be killed. A rule that doesn't compile within the
    budget, or that crashes the compiler, raises CompileUnavailable: that
    is not a verdict on the rule. Only the compiler's own errors raise
    RuleRejected.

    With `translate` the same child also translates the rule for ursadb,
    after the artifact is written out. Whatever goes wrong from there on
    (the translator is missing, slow, or takes the child down) leaves the
    compile standing and comes back as a Translation without a result.
    """
    request = _child_request(source, options, timeout, memory, translate)
    if not keep_blob:
        # Only the verdict is wanted: the artifact stays in the child.
        request["blob"] = False
    stdout, code = _run_child(request, timeout)
    late = CompileTimeout(f"rule did not compile within {timeout:g} seconds")
    head, _, rest = stdout.partition(b"\n")
    try:
        reply = json.loads(head)
        if not isinstance(reply, dict) or "ok" not in reply:
            raise ValueError("not a reply")
    except ValueError:
        if code is None:
            raise late from None
        raise CompileUnavailable(
            f"the YARA-X compiler failed (exit {code})"
        ) from None
    if not reply["ok"]:
        raise RuleRejected(reply["error"], **reply["diagnostics"])
    blob, tail = rest[: reply["size"]], rest[reply["size"] :]
    if len(blob) != reply["size"]:
        if code is None:
            raise late
        raise CompileUnavailable("the YARA-X compiler gave a damaged result")
    translation = None
    if translate is None:
        if code is None:
            raise late
        if code != 0 or tail:
            raise CompileUnavailable(
                "the YARA-X compiler gave a damaged result"
            )
    else:
        # The whole artifact is here, and the child only writes it once
        # the compile is done. What happened after is the translator's.
        translation = _read_translation(tail, code, timeout)
    return Compiled(
        None,
        blob,
        hashlib.sha256(blob).hexdigest(),
        reply["warnings"],
        reply["seconds"],
        translation,
        tuple(reply.get("imports", ())),
        tuple(reply.get("slow", ())),
    )


def translate_isolated(
    source: str,
    translate: TranslateRequest,
    options: Options = Options(),
    timeout: float = 30,
    memory: int = 0,
) -> Translation:
    """Translate a rule in the bounded child, without compiling it.

    For a rule YARA-X has already compiled. Never raises for something
    the translator did.
    """
    request = _child_request(
        source, options, timeout, memory, translate, compile=False
    )
    try:
        stdout, code = _run_child(request, timeout)
    except CompileUnavailable as exc:
        return Translation(error=str(exc))
    return _read_translation(stdout, code, timeout)


def measure_isolated(
    source: str,
    sample: List[Tuple[str, str, bool]],
    options: Options = Options(),
    timeout: float = 90,
    memory: int = 0,
    max_size: int = 0,
) -> Tuple[Optional[str], Optional[float]]:
    """A fingerprint of the files of `sample` ((path, name, stored) each)
    that the bounded child read ("" for none), and the CPU seconds per GB
    the rules of `source` add to a scan of them over a fixed pack of 40
    rules that match nothing, the way they add to a shared sweep.
    Running out of time is infinitely slow; a failure costs None."""
    request = _child_request(source, options, timeout, memory, None, False)
    request["cpu"] += 5  # The deadline comes first: out of time is slow.
    request["measure"] = dict(
        sample=sample, max_size=max_size, timeout=timeout
    )
    try:
        stdout, code = _run_child(request, timeout)
    except CompileUnavailable:
        return None, None
    head, _, tail = stdout.partition(b"\n")
    try:
        fingerprint = json.loads(head)
    except ValueError:
        return None, None
    try:
        return fingerprint, float(json.loads(tail))
    except (TypeError, ValueError):
        return fingerprint, math.inf if code is None else None


def _ballast() -> str:
    """Fixed rules that match nothing: enough atoms (80) that the search
    is the automaton a shared sweep uses and not the faster one YARA-X
    keeps for 64 atoms or fewer. A rule timed over one rule would pay
    for that step, which it does not cost in a sweep."""
    names = (
        hashlib.sha256(str(n).encode()).hexdigest()[:10] for n in range(40)
    )
    return "".join(
        f'rule _mquery_ballast{n} {{ strings: $a = "{name}" ascii wide '
        "condition: $a }\n"
        for n, name in enumerate(names)
    )


BALLAST = _ballast()


def _measure_child(source: str, options: Options, raw: Dict[str, Any]) -> None:
    """Write the fingerprint of the sample once read, then the cost."""
    digest = hashlib.sha256()
    files = []
    for path, name, stored in raw["sample"]:
        try:
            data = read_file(path, raw["max_size"], stored=stored)
        except ReadFailed:
            continue  # The fingerprint says which files were timed.
        digest.update(
            json.dumps([name, hashlib.sha256(data).hexdigest()]).encode()
        )
        files.append((data, externals_for(name, options)))
    size = sum(len(data) for data, _ in files)

    def cpu_ns(rules: Any) -> float:
        scanner = FileScanner(rules, options, raw["timeout"])
        started = time.process_time_ns()
        for data, externals in files:
            if scanner.scan(data, externals).kind == TIMEOUT:
                return math.inf
        return time.process_time_ns() - started

    rules = compile_rules(BALLAST + source, options, False).rules
    # What a sweep costs without these rules: the pattern search over the
    # atoms of a pack, and the modules the rules import.
    floor = BALLAST + "".join(f'import "{name}"\n' for name in rules.imports())
    baseline = cpu_ns(compile_rules(floor, options, False).rules)
    out = sys.stdout.buffer
    out.write(json.dumps(digest.hexdigest() if size else "").encode() + b"\n")
    out.flush()
    # Nanoseconds per byte are seconds per GB.
    cost = max(0, cpu_ns(rules) - baseline) / size if size else None
    out.write(json.dumps(cost).encode() + b"\n")


def _translate_child(source: str, raw: Dict[str, Any]) -> bytes:
    """The translation part of the child's output: one line of JSON."""
    started = time.monotonic_ns()
    try:
        result = translate_rules(source, TranslateRequest(**raw))
        reply: Dict[str, Any] = {"ok": True, "result": result}
    except TranslationUnavailable as exc:
        reply = {"ok": False, "reason": str(exc)}
    reply["elapsed_ns"] = time.monotonic_ns() - started
    return json.dumps(reply).encode("utf-8") + b"\n"


def _compile_child() -> None:
    """Body of the child process started by compile_isolated."""
    request = json.loads(sys.stdin.buffer.read())
    if request["memory"]:
        import resource

        limit = int(request["memory"])
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    if request.get("cpu"):
        import resource

        cpu = int(request["cpu"])
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
    out = sys.stdout.buffer
    if request.get("compile", True):
        keep_blob = request.get("blob", True)
        try:
            done = compile_rules(
                request["source"],
                Options.from_key(request["options"]),
                keep_blob,
            )
        except RuleRejected as exc:
            reply = {
                "ok": False,
                "error": str(exc) if keep_blob else exc.errors[0]["message"],
                "diagnostics": exc.diagnostics(),
            }
            out.write(json.dumps(reply).encode("utf-8") + b"\n")
            return
        reply = {
            "ok": True,
            "warnings": done.warnings,
            "seconds": done.seconds,
            "size": len(done.blob),
            "imports": list(done.imports),
            "slow": list(done.slow),
        }
        out.write(json.dumps(reply).encode("utf-8") + b"\n" + done.blob)
    if request.get("measure"):
        options = Options.from_key(request["options"])
        _measure_child(request["source"], options, request["measure"])
    if request.get("explain"):
        options = Options.from_key(request["options"])
        answer = _explain_child(
            request["sources"], options, request["explain"]
        )
        out.write(json.dumps(answer).encode("utf-8"))
    if request.get("translate"):
        # The compile's answer leaves before the translator starts, so
        # that it survives a translator that takes the process down.
        out.flush()
        out.write(_translate_child(request["source"], request["translate"]))


class Outcome(NamedTuple):
    """The one final result of one file in one attempt."""

    kind: str
    reason: str = ""
    rules: Tuple[str, ...] = ()
    context: Optional[Dict[str, Dict[str, Dict[str, str]]]] = None
    size: int = -1
    """Bytes of the file's content, as scanned (a stored sample decoded)."""
    disk: int = 0
    """Bytes read from disk for the file: a stored sample's compressed
    size. 0 for a file answered from its record, which is not read."""
    file_type: str = ""
    """Of a matched file, by its first bytes (see `file_type`)."""

    @property
    def is_verdict(self) -> bool:
        return self.kind in VERDICTS


class ReadFailed(Exception):
    """Reading did not produce the file's bytes. Carries the outcome."""

    def __init__(self, outcome: Outcome) -> None:
        super().__init__(outcome.reason)
        self.outcome = outcome


def _read_all(fd: int) -> bytes:
    """Read from fd to end of file. Separate so tests can cut it short."""
    with io.FileIO(fd, "rb", closefd=False) as raw:
        return raw.readall()


def read_file(
    path: str,
    max_size: int = 0,
    expected_size: Optional[int] = None,
    stored: bool = False,
) -> bytes:
    """Return the complete content of a file, or raise ReadFailed.

    See read_file_stat, which also says which file the bytes came from.
    """
    return read_file_stat(path, max_size, expected_size, stored)[0]


def read_file_stat(
    path: str,
    max_size: int = 0,
    expected_size: Optional[int] = None,
    stored: bool = False,
) -> Tuple[bytes, os.stat_result]:
    """The complete content of a file and the fstat of the descriptor it
    was read from, or ReadFailed.

    One open, one pass. The length is checked against what the file said
    before and after the read (and against `expected_size` when the
    caller has one pinned), because a short read handed to the engine
    looks exactly like a small file that matches nothing. An empty file
    is a perfectly good file and comes back as b"".

    A `stored` file is a sample of the store (see samples.py): its
    content is the bytes its frames hold, and damaged frames are an
    error, never a shorter file. `max_size` then bounds the decoded
    length, and `expected_size` the file itself.
    """
    with _open_read(path, stored) as (fd, before):
        return read_open(fd, before, max_size, expected_size, stored)


def read_open(
    fd: int,
    before: os.stat_result,
    max_size: int = 0,
    expected_size: Optional[int] = None,
    stored: bool = False,
) -> Tuple[bytes, os.stat_result]:
    """read_file_stat for the file open at `fd`, whose fstat is `before`."""
    _check_open(before, max_size, expected_size, stored)
    data, after = _read_checked(fd, before)
    if stored:
        try:
            data = samples.decode(data, max_size)
        except samples.TooLarge:
            raise ReadFailed(Outcome(INCOMPLETE, "size_budget")) from None
        except samples.Damaged:
            raise ReadFailed(Outcome(ERROR, "damaged_sample")) from None
        except MemoryError:
            raise ReadFailed(Outcome(ERROR, "memory_limit")) from None
    return data, after


@contextmanager
def _open_read(
    path: str, stored: bool = False
) -> Generator[Tuple[int, os.stat_result], None, None]:
    try:
        # O_NONBLOCK so that a FIFO at this path can't hang the open. It
        # makes no difference for a regular file.
        fd = (
            samples.open_stored(path)
            if stored
            else os.open(
                fs_path(path), os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
            )
        )
    except FileNotFoundError:
        raise ReadFailed(Outcome(ERROR, "missing_file")) from None
    except OSError as exc:
        raise ReadFailed(Outcome(ERROR, f"open_failed:{exc.errno}")) from None
    try:
        yield fd, os.fstat(fd)
    finally:
        os.close(fd)


def _check_open(
    before: os.stat_result,
    max_size: int,
    expected_size: Optional[int] = None,
    stored: bool = False,
) -> None:
    if not stat.S_ISREG(before.st_mode):
        raise ReadFailed(Outcome(ERROR, "not_a_regular_file"))
    size = before.st_size
    if expected_size is not None and size != expected_size:
        raise ReadFailed(Outcome(ERROR, "size_mismatch", size=size))
    if max_size and size > max_size and not stored:
        raise ReadFailed(Outcome(INCOMPLETE, "size_budget", size=size))


def _read_checked(
    fd: int, before: os.stat_result
) -> Tuple[bytes, os.stat_result]:
    size = before.st_size
    if hasattr(os, "posix_fadvise"):
        try:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_SEQUENTIAL)
        except OSError:
            pass
    try:
        data = _read_all(fd)
    except MemoryError:
        raise ReadFailed(Outcome(ERROR, "memory_limit", size=size)) from None
    except OSError as exc:
        raise ReadFailed(
            Outcome(ERROR, f"read_failed:{exc.errno}", size=size)
        ) from None
    after = os.fstat(fd)
    if len(data) < size:
        raise ReadFailed(Outcome(ERROR, "short_read", size=size))
    if len(data) != size:
        raise ReadFailed(Outcome(ERROR, "changed_while_reading", size=size))
    _check_read_stat(before, after)
    return data, after


def _check_read_stat(before: os.stat_result, after: os.stat_result) -> None:
    if (after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_ino) != (
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
        before.st_ino,
    ):
        raise ReadFailed(
            Outcome(ERROR, "changed_while_reading", size=before.st_size)
        )


# File types by their first bytes, for sorting matches.
MAGIC = (
    (b"\x7fELF", "elf"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xfe\xed\xfa", "macho"),
    (b"dex\n", "dex"),
    (b"PK\x03\x04", "zip"),
    (b"\xd0\xcf\x11\xe0", "ole"),
    (b"%PDF", "pdf"),
    (b"\x1f\x8b", "gzip"),
    (b"Rar!", "rar"),
    (b"7z\xbc\xaf", "7z"),
)


def file_type(data: bytes | memoryview) -> str:
    head = bytes(data[:8])
    if head[:2] == b"MZ":  # A PE file has its header where e_lfanew says,
        at = int.from_bytes(bytes(data[0x3C:0x40]), "little")
        if at + 4 > len(data):  # maybe past the part of it there is.
            return "unknown"
        return "pe" if bytes(data[at : at + 4]) == b"PE\0\0" else "other"
    if head[:4] == b"\xca\xfe\xba\xbe":
        # A fat Mach-O counts its few architectures where a Java class
        # has its version, 45 or more.
        return "macho" if int.from_bytes(head[4:8], "big") < 45 else "java"
    return next(
        (kind for magic, kind in MAGIC if head.startswith(magic)), "other"
    )


def digest(fd: int, before: os.stat_result, data: bytes | memoryview) -> str:
    """The sha256 of a buffer of the file open at `fd`, whose fstat is
    `before`. The file is checked first: hashing a mapping of a file
    truncated since would raise SIGBUS."""
    _check_read_stat(before, os.fstat(fd))
    return hashlib.sha256(data).hexdigest()


# Up to this size a read costs less than a mapping (measured on files in
# the page cache).
SMALL_FILE = 1 << 16


@contextmanager
def scan_open(
    fd: int, before: os.stat_result, max_size: int = 0, stored: bool = False
) -> Generator[Union[bytes, memoryview], None, None]:
    """Borrow a read-only buffer of the file open at `fd`, whose fstat is
    `before`, for one scan in the supervised process."""
    if stored:
        yield read_open(fd, before, max_size, stored=True)[0]
        return
    _check_open(before, max_size)
    size = before.st_size
    if size <= SMALL_FILE:
        # One pread, one byte past the end to see a file that grew.
        try:
            data: Optional[bytes] = os.pread(fd, size + 1, 0)
        except OSError:
            data = None  # The checked read below reports why.
        if data is not None and len(data) == size:
            _check_read_stat(before, os.fstat(fd))
        else:
            data = _read_checked(fd, before)[0]
        yield data
        return
    try:
        mapping = mmap(fd, size, access=ACCESS_READ)
    except (OSError, ValueError, OverflowError, MemoryError):
        # Some filesystems can't map every regular file.
        yield _read_checked(fd, before)[0]
        return
    with mapping, memoryview(mapping) as view:
        _check_read_stat(before, os.fstat(fd))
        # A truncate while the engine reads the mapping raises SIGBUS and
        # kills the scan process: see ScanProcess._wait.
        yield view
        _check_read_stat(before, os.fstat(fd))


def _is_binding_panic(exc: BaseException) -> bool:
    # A Rust panic crosses into Python as pyo3's PanicException, which
    # derives from BaseException so that `except Exception` can't eat it.
    return type(exc).__name__ == "PanicException"


def format_rule(source: str) -> Optional[str]:
    """The rule in YARA-X's layout, or None if the formatter can't lay it
    out without changing more than white space."""
    out = io.BytesIO()
    try:
        # Binary streams, though the stubs say text ones.
        yara_x.Formatter().format(
            io.BytesIO(source.encode()),  # type: ignore
            out,  # type: ignore
        )
    except BaseException as exc:  # A panic is no Exception.
        if not (isinstance(exc, Exception) or _is_binding_panic(exc)):
            raise
        return None
    tidy = out.getvalue().decode()
    return tidy if "".join(tidy.split()) == "".join(source.split()) else None


def rule_name(rule: Any, namespaced: bool = False) -> str:
    """A rule's name, with its namespace for a ruleset that puts the
    rules of several sources side by side."""
    if namespaced:
        return f"{rule.namespace}:{rule.identifier}"
    return rule.identifier


def match_context(
    data: Union[bytes, memoryview],
    matching_rules: Any,
    namespaced: bool = False,
) -> Dict[str, Dict[str, Dict[str, str]]]:
    """Bytes around the first hit of each pattern, as the UI expects."""
    context: Dict[str, Dict[str, Dict[str, str]]] = {}
    for rule in matching_rules:
        patterns = {}
        for pattern in rule.patterns:
            if not pattern.matches:
                continue
            first = pattern.matches[0]
            start, end = first.offset, first.offset + first.length
            parts = {
                "before": data[max(0, start - CONTEXT_BYTES) : start],
                "matching": data[start:end],
                "after": data[end : end + CONTEXT_BYTES],
            }
            patterns[pattern.identifier] = {
                key: base64.b64encode(value).decode("utf-8")
                for key, value in parts.items()
            }
            patterns[pattern.identifier]["offset"] = str(start)
        context[rule_name(rule, namespaced)] = patterns
    return context


# Seconds of small files between two looks at the time.
STRETCH = 0.05


class FileScanner:
    """One compiled ruleset and its reusable scanner.

    A YARA-X scanner keeps its timeout, its match cap and its globals
    from one scan to the next. So every scan sets all of them again, and
    a scanner that ended a scan in any way other than a clean result is
    thrown away instead of being trusted with the next file.
    """

    def __init__(
        self,
        rules: Any,
        options: Options = Options(),
        timeout: int = 60,
        cap_limit: int = 0,
        scanner_factory: Callable[[Any], Any] = yara_x.Scanner,
        clock: Callable[[], float] = time.monotonic,
        namespaced: bool = False,
        learns: bool = False,
    ) -> None:
        # `namespaced` reports rules as "namespace:identifier".
        self._namespaced = namespaced
        # What the last scan told, of rules compiled to tell (see teller).
        self._learns = learns
        self.told: Dict[str, Optional[str]] = {}
        self.rules = rules
        self.options = options
        self.timeout = max(1, int(timeout))
        self.cap_limit = cap_limit
        self._factory = scanner_factory
        self._clock = clock
        self._scanner: Optional[Any] = None
        self.scanners_built = 0

    def _take_scanner(self) -> Any:
        scanner, self._scanner = self._scanner, None
        if scanner is None:
            scanner = self._factory(self.rules)
            self.scanners_built += 1
            # A context shows the first match only (see match_context).
            scanner.fast_scan_keep_first(True)
            # Nobody reads the outputs of modules here: they make only what
            # the rules read of them.
            scanner.keep_module_outputs(False)
            if self._learns:
                scanner.console_log(self._hear)
        return scanner

    def _hear(self, line: str) -> None:
        if line.startswith(_TOLD_BY):
            name, _, value = line.removeprefix(_TOLD_BY).partition("=")
            self.told[name] = value or None

    def _ready(self, externals: Mapping[str, Union[str, bytes]]) -> Any:
        """The scanner, with all that it keeps from one scan to the next."""
        scanner = self._take_scanner()
        scanner.set_timeout(self.timeout)
        for name in self.options.externals:
            value = externals[name]
            if isinstance(value, str) and any(
                0xD800 <= ord(ch) <= 0xDFFF for ch in value
            ):
                value = encode_path(value)
            scanner.set_global(name, value)
        return scanner

    def scan_files(
        self,
        files: List[str],
        stamps: List[Optional[str]],
        at: int,
        largest: int,
        limit: float,
        slot: "memoryview[float]",
    ) -> Tuple[int, Any, Any]:
        """Scan files[at] and those after it in one go, for as long as each
        has its stamp and no match: the place of the file it ended at (see
        yara_x.Scanner.scan_files), the bytes or mapping of a match,
        and its scan results or error. What was `told` is of the first."""
        self.told = {}
        if self.cap_limit:
            largest = min(largest, self.cap_limit - 2)
        one = self._learns or self.options.externals
        try:
            scanner = self._ready(externals_for(files[at], self.options))
            ended = scanner.scan_files(
                files,
                stamps,
                at,
                largest,
                0 if one else STRETCH,
                self._clock(),
                limit,
                slot,
                mapped=True,
            )
        except BaseException as exc:
            if not (isinstance(exc, Exception) or _is_binding_panic(exc)):
                raise
            return max(at, int(slot[0])), None, exc
        self._scanner = scanner
        return ended

    def scan(
        self,
        data: Union[bytes, memoryview],
        externals: Optional[Mapping[str, Union[str, bytes]]] = None,
        deadline: Optional[float] = None,
        outputs: Optional[Dict[str, bytes]] = None,
        given: Any = None,
    ) -> Outcome:
        """Scan one verified buffer and say what happened.

        `outputs` are serialized module outputs to use instead of what
        the modules would make of the buffer. `given` are the results of a
        scan that was made already, or the error it ended with.
        """
        size = len(data)
        externals = externals or {}
        if given is None:
            self.told = {}

        # Each pattern keeps at most one match per start offset, and a
        # buffer of N bytes has N + 1 of those. A cap above that can't be
        # reached, so nothing is dropped silently. If we aren't allowed a
        # cap that large, no verdict from this scan could be trusted.
        cap = size + 2
        if self.cap_limit and cap > self.cap_limit:
            return Outcome(INCOMPLETE, "match_cap_unverifiable", size=size)

        if set(externals) != set(self.options.externals):
            return Outcome(ERROR, "externals_incomplete", size=size)

        # From here the scanner is ours. It goes back on the shelf only
        # at the very end, after a clean scan.
        try:
            scanner = self._ready(externals)
            scanner.max_matches_per_pattern(cap)
            for module, output in (outputs or {}).items():
                scanner.set_module_output(module, output)
        except (ValueError, TypeError, OverflowError, yara_x.ScanError) as exc:
            return Outcome(
                ERROR, f"scanner_setup:{type(exc).__name__}", size=size
            )

        try:
            if isinstance(given, BaseException):
                raise given
            matching = (given or scanner.scan(data)).matching_rules
            result = self.result(data, matching, deadline)
        except yara_x.TimeoutError:
            return Outcome(TIMEOUT, "engine", size=size)
        except yara_x.ScanError as exc:
            return Outcome(ERROR, f"scan_error:{exc}"[:200], size=size)
        except MemoryError:
            return Outcome(ERROR, "memory_limit", size=size)
        except Exception as exc:
            return Outcome(
                ERROR, f"unexpected:{type(exc).__name__}", size=size
            )
        except BaseException as exc:
            if _is_binding_panic(exc):
                return Outcome(ERROR, "engine_panic", size=size)
            raise

        if result.is_verdict:
            self._scanner = scanner
        return result

    def result(
        self,
        data: Union[bytes, memoryview],
        matching: Any,
        deadline: Optional[float],
        *,
        raw: bool = False,
    ) -> Outcome:
        """The verdict on a scanned buffer. A raw hit in scan_files also
        has all the bytes needed for match metadata."""
        size = len(data)
        names = matching and tuple(
            sorted(rule_name(rule, self._namespaced) for rule in matching)
        )
        # A result that shows up after the attempt's deadline is late,
        # however good it looks.
        if deadline is not None and self._clock() > deadline:
            self._scanner = None
            return Outcome(
                TIMEOUT, "deadline:scan", size=size, disk=size if raw else 0
            )

        if not names:
            return Outcome(NO_MATCH, size=size)
        try:
            context = match_context(data, matching, self._namespaced)
        except Exception:
            # The verdict stands even if the nice-to-have part fails.
            context = {}
        return Outcome(
            MATCH,
            rules=names,
            context=context,
            size=size,
            disk=size if raw else 0,
            file_type=file_type(data) if raw else "",
        )


# What an explanation shows of a pattern: its first few hits, each with
# some bytes on either side when it may show the file's bytes.
EXPLAIN_HITS = 3
EXPLAIN_SPAN = 16


def _explain_child(
    sources: List[str], options: Options, raw: Dict[str, Any]
) -> Dict[str, Any]:
    """Scan one file with the rules of `sources`: the first hits of each
    pattern of each matching rule, with the bytes around them when
    `raw["windows"]`. A `raw["cap"]` of
    matches per pattern stands for every match."""
    try:
        data = read_file(raw["path"], raw["max_size"], stored=raw["stored"])
    except ReadFailed as failed:
        return dict(error=f"the file can't be read: {failed.outcome.reason}")
    compiler = yara_x.Compiler(
        relaxed_re_syntax=options.legacy_regex, includes_enabled=False
    )
    for name in options.externals:
        compiler.define_global(name, "")
    for source in sources:
        try:
            compiler.add_source(source)
        except yara_x.CompileError as exc:
            return dict(error=f"a rule did not compile: {exc}")
    scanner = yara_x.Scanner(compiler.build())
    scanner.set_timeout(raw["timeout"])
    scanner.max_matches_per_pattern(raw["cap"] or len(data) + 2)
    for name, value in externals_for(raw["name"], options).items():
        scanner.set_global(name, value)
    try:
        matching = scanner.scan(data).matching_rules
    except (yara_x.TimeoutError, yara_x.ScanError) as exc:
        return dict(error=f"the scan ended early: {exc}")
    rules: Dict[str, Any] = {}
    for rule in matching:
        rules[rule.identifier] = found = {}
        for pattern in rule.patterns:
            hits = found.setdefault(pattern.identifier, [])
            for match in pattern.matches[:EXPLAIN_HITS]:
                hits.append(dict(offset=match.offset, length=match.length))
                if raw["windows"]:
                    start = max(0, match.offset - EXPLAIN_SPAN)
                    window = data[
                        start : match.offset
                        + EXPLAIN_SPAN
                        + min(match.length, 64)
                    ]
                    hits[-1].update(
                        at=start,
                        hex=window.hex(" "),
                        ascii="".join(
                            chr(c) if 0x20 <= c < 0x7F else "." for c in window
                        ),
                    )
    return dict(size=len(data), rules=rules)


def explain_isolated(
    sources: List[str],
    options: Options,
    explain: Dict[str, Any],
    timeout: float,
    memory: int = 0,
) -> Dict[str, Any]:
    """_explain_child in the bounded child: the binding holds the GIL
    while it compiles and scans."""
    request = _child_request("", options, timeout, memory, None, False)
    request.update(explain=explain, sources=sources)
    stdout, code = _run_child(request, timeout)
    if code is None:
        raise CompileTimeout(f"no explanation within {timeout:g} seconds")
    try:
        return json.loads(stdout)
    except ValueError:
        raise CompileUnavailable(
            f"the explanation failed (exit {code})"
        ) from None


if __name__ == "__main__":
    # Pay the first import's setup cost once for all children.
    compile_rules('import "pe" rule warm { condition: pe.is_pe }')
    # The translator is only loaded: one that hangs on a rule must not cost
    # the compile.
    translator_build()
    engine_version()  # The first look at the package takes 3 ms.
    if json.loads(sys.argv[1]) == list(_LOADED):
        try:
            _serve(socket.socket(fileno=0))
        finally:  # Its children don't outlive it.
            os.killpg(os.getpid(), signal.SIGKILL)
