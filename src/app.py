from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
import os
import re

import uvicorn  # type: ignore
from pathlib import Path
from time import monotonic, monotonic_ns
from fastapi import (
    FastAPI,
    Body,
    Query,
    HTTPException,
    Depends,
    Header,
)  # type: ignore
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.datastructures import MutableHeaders
from starlette.requests import Request  # type: ignore
from starlette.responses import Response, FileResponse, StreamingResponse  # type: ignore
from starlette.concurrency import run_in_threadpool  # type: ignore
from starlette.staticfiles import StaticFiles  # type: ignore
from sqlalchemy.exc import (
    IntegrityError,
    NoResultFound,
    TimeoutError as PoolFull,
)
from typing import (
    Annotated,
    Any,
    Dict,
    Iterable,
    List,
    Literal,
    Optional,
    Tuple,
    Union,
    cast,
)
import tempfile
import urllib.parse
import zipfile
import jwt
import logging
import base64
from cryptography.hazmat.primitives import serialization

from .config import app_config
from . import quality
from .util import mquery_version
from .db import QUALITY_CHECK, Database, SearchTopologyError, UserRole
from .plugins import PluginManager
from .lib import filerecord, indexbackend, learned, yarax
from .lib.paths import display_path, fs_path
from . import (
    admission,
    corpus,
    costestimate,
    explain,
    library,
    livehunt,
    metrics,
    quick,
    translator,
    webhooks,
    workbench,
)
from .workbench import MatchFilter, TagRequest
from .models.job import Job
from .schema import (
    JobDetail,
    JobsSchema,
    RequestConfigEdit,
    RequestQueryMethod,
    QueryRequestSchema,
    QueryResponseSchema,
    ParseResponseSchema,
    MatchesSchema,
    StatusSchema,
    ConfigSchema,
    BackendStatusSchema,
    BackendStatusDatasetsSchema,
    AgentSchema,
    ServerSchema,
    LivehuntRuleSchema,
    LibraryImportSchema,
    LibrarySourceSchema,
    RuleCheckSchema,
    QuickRequestSchema,
    QuickResponseSchema,
    RuleQualitySchema,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # A server on a schema it doesn't know would fail in odd ways later,
    # so a failed migration stops it here.
    db.alembic_upgrade()
    db.config.validate()
    problem = translator.unavailable()
    if problem:
        logging.warning(
            "The yx2ursa translator can't be used (%s): every search "
            "will need a full scan",
            problem,
        )
    with yarax.warm_compiler():
        yield


db = Database()
# Certifies the searches a submission finished itself, after its answer.
# Not a BackgroundTask: those hold up the connection's next request. Python
# finishes what is queued here before it exits.
certifier = ThreadPoolExecutor(1)
app = FastAPI(lifespan=lifespan)


@app.exception_handler(RequestValidationError)
async def invalid_request(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """What was wrong with the request, without the input FastAPI echoes
    by default: a rule can be a megabyte, or text JSON can't encode."""
    errors = [
        {key: value for key, value in error.items() if key != "input"}
        for error in exc.errors()
    ]
    return JSONResponse(
        status_code=422, content={"detail": jsonable_encoder(errors)}
    )


def with_plugins() -> Iterable[PluginManager]:
    """Cleans up plugins after processing."""

    plugins = PluginManager(app_config.mquery.plugins, db)
    try:
        yield plugins
    finally:
        plugins.cleanup()


class User:
    def __init__(
        self, token: Optional[Dict], auth_enabled: Optional[bool] = None
    ) -> None:
        self.__token = token
        # As the request began, for its role check. None: not looked up.
        self.auth_enabled = auth_enabled

    @property
    def is_anonymous(self) -> bool:
        return self.__token is None

    @property
    def name(self) -> str:
        if self.__token is None:
            return "anonymous"
        return self.__token.get("preferred_username", "unknown")

    def roles(self, client_id: Optional[str]) -> List[UserRole]:
        if self.__token is None:
            return []
        try:
            role_names = self.__token["resource_access"][client_id]["roles"]
            return [UserRole[name] for name in role_names]
        except KeyError:
            return []


# Plain `def` on purpose, here and in download_files: FastAPI runs those in a
# thread pool. As `async def` the database calls below ran on the event loop
# and froze every other request until they returned.
def current_user(authorization: Optional[str] = Header(None)) -> User:
    auth_enabled = db.config.auth_enabled
    if not auth_enabled or not authorization:
        return User(None, auth_enabled)

    # 401 error object, that will force the user to re-authenticate.
    unauthorized = HTTPException(
        status_code=401,
        detail="Invalid token, please re-authenticate.",
    )

    # Be nice for the user, even when they send us an invalid header.
    token_parts = authorization.split()
    if len(token_parts) != 2 or token_parts[0] != "Bearer":
        raise unauthorized

    _bearer, token = token_parts

    secret = db.config.openid_secret
    if secret is None:
        raise RuntimeError("Invalid configuration - missing_openid_secret.")

    public_key = serialization.load_der_public_key(base64.b64decode(secret))  # type: ignore
    try:
        token_json = jwt.decode(
            token,
            public_key,  # type: ignore
            algorithms=["RS256"],
            audience="account",
        )
    except jwt.InvalidTokenError:
        # Invalid token means invalid signature, issuer, or just expired.
        raise unauthorized

    return User(token_json, auth_enabled)


def content_security_policy() -> str:
    """The CSP for the web app's pages.

    The login flow posts to the OpenID server from the browser, so its
    origin is allowed too. Monaco injects its own styles.
    """
    connect = "'self'"
    openid_url = db.config.openid_url
    if openid_url:
        url = urllib.parse.urlsplit(openid_url)
        if url.scheme in ("http", "https") and url.netloc:
            connect += f" {url.scheme}://{url.netloc}"
    return (
        "default-src 'self'; "
        f"connect-src {connect}; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "worker-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )


class SecurityHeaders:
    """Pure ASGI, so that a streamed response that fails ends without
    its last chunk, and clients see it fail."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        async def with_headers(message: Dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "same-origin"
                headers["Cross-Origin-Opener-Policy"] = "same-origin"
                # The API docs pages load their scripts from a CDN, so
                # only the app's own pages get the policy.
                page = headers.get("content-type", "").startswith("text/html")
                if page and not scope["path"].startswith(("/docs", "/redoc")):
                    # Reading the OpenID setting is a blocking database call.
                    csp = await run_in_threadpool(content_security_policy)
                    headers["Content-Security-Policy"] = csp
            await send(message)

        http = scope["type"] == "http"
        await self.app(scope, receive, with_headers if http else send)


app.add_middleware(SecurityHeaders)


class RoleChecker:
    def __init__(self, need_permissions: List[UserRole]) -> None:
        self.need_permissions = need_permissions

    # By keyword only: a plain call, not awaited, would check nothing.
    async def __call__(self, *, user: User = Depends(current_user)) -> None:
        if user.auth_enabled is not False:  # Else there is nothing to ask.
            await run_in_threadpool(self.check, user)

    def check(self, user: User) -> None:
        auth_enabled = user.auth_enabled
        if auth_enabled is None:
            auth_enabled = db.config.auth_enabled
        if not auth_enabled:
            return

        all_roles = get_user_roles(user)
        if not any(role in self.need_permissions for role in all_roles):
            message = (
                f"Operation not allowed for user {user.name} "
                f"(user effective roles: {all_roles}) "
                f"(required roles: any of {self.need_permissions})"
            )
            error_code = 401 if user.is_anonymous else 403
            raise HTTPException(
                status_code=error_code,
                detail=message,
            )


is_admin = RoleChecker([UserRole.admin])
is_user = RoleChecker([UserRole.user])
can_view_queries = RoleChecker([UserRole.can_view_queries])
can_manage_queries = RoleChecker([UserRole.can_manage_queries])
can_list_queries = RoleChecker([UserRole.can_list_queries])
can_download_files = RoleChecker([UserRole.can_download_files])


def get_user_roles(user: User) -> List[UserRole]:
    """Get all roles assigned to user, taking into account the
    system configuration (like default configured roles)"""
    if user.is_anonymous and db.config.auth_enabled:
        return []

    client_id = db.config.openid_client_id
    user_roles = user.roles(client_id)
    auth_default_roles = db.config.auth_default_roles
    all_roles = set(user_roles + auth_default_roles)
    return sum((expand_role(role) for role in all_roles), [])


def expand_role(role: UserRole) -> List[UserRole]:
    """Some roles imply other roles or permissions. For example, admin role
    also gives permissions for all user permissions.
    """
    role_implications: Dict[UserRole, List[UserRole]] = {
        UserRole.nobody: [],
        UserRole.admin: [
            UserRole.user,
            UserRole.can_list_all_queries,
            UserRole.can_manage_all_queries,
            UserRole.can_manage_queues,
        ],
        UserRole.user: [
            UserRole.can_view_queries,
            UserRole.can_manage_queries,
            UserRole.can_list_queries,
            UserRole.can_download_files,
            UserRole.can_view_queues,
        ],
        UserRole.can_manage_all_queries: [UserRole.can_manage_queries],
        UserRole.can_list_all_queries: [UserRole.can_list_queries],
    }
    implied_roles = [role]
    for subrole in role_implications.get(role, []):
        implied_roles += expand_role(subrole)
    return implied_roles


# Admin-only routes (when user permissions are configured).
# Non-admins can't use them, and shouldn't see them in the UI.


@app.get(
    "/api/config",
    response_model=List[ConfigSchema],
    tags=["internal"],
    dependencies=[Depends(is_admin)],
)
def config_list() -> List[ConfigSchema]:
    """Returns the current database configuration.

    This endpoint is not stable and may be subject to change in the future.
    """
    return db.get_config()


@app.post(
    "/api/config/edit",
    response_model=StatusSchema,
    tags=["internal"],
    dependencies=[Depends(is_admin)],
)
def config_edit(data: RequestConfigEdit = Body(...)) -> StatusSchema:
    """Change a given configuration key to a specified value.

    This endpoint is not stable and may be subject to change in the future.
    """
    try:
        db.set_config_key(data.plugin, data.key, data.value)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return StatusSchema(status="ok")


def metrics_access(authorization: Optional[str] = Header(None)) -> None:
    if not app_config.mquery.metrics_public:
        is_admin.check(current_user(authorization))


HEALTH_CACHE_SECONDS = 30.0
_scrub_health: Optional[Tuple[float, indexbackend.ScrubReport]] = None


def _cached_scrub_report() -> indexbackend.ScrubReport:
    """The scrub report, at most HEALTH_CACHE_SECONDS old, so that a
    healthcheck loop costs a lookup, not a stat per segment."""
    global _scrub_health
    now = monotonic()
    cached = _scrub_health
    if cached is not None and now - cached[0] < HEALTH_CACHE_SECONDS:
        return cached[1]
    try:
        report = indexbackend.scrub_report(db, app_config.mquery.scrub_days)
    except Exception as exc:
        logging.warning("Scrub status unavailable: %s", exc)
        report = indexbackend.ScrubReport(segments=0, failed=[], overdue=0)
    _scrub_health = (now, report)
    return report


@app.get("/api/health", include_in_schema=False)
def health() -> Response:
    """For container healthchecks and load balancers, without a login:
    200 while the database answers, 503 when it doesn't or when a segment
    of a current index generation failed its scrub. Counts only: which
    segments and why is for `indexer scrub --status`."""
    try:
        db.ping()
    except Exception as exc:
        logging.warning("Health check failed: %s", exc)
        return Response("database unreachable\n", status_code=503)
    report = _cached_scrub_report()
    if report["failed"]:
        # Searches of this group fail too, until it is rolled back.
        return Response(
            f"{len(report['failed'])} index segments failed their scrub\n",
            status_code=503,
            media_type="text/plain",
        )
    body = "ok\n"
    if report["overdue"]:
        body += f"warning: {report['overdue']} segments overdue for a scrub\n"
    return Response(body, media_type="text/plain")


@app.get(
    "/metrics", dependencies=[Depends(metrics_access)], include_in_schema=False
)
def prometheus_metrics() -> Response:
    return Response(metrics.cached(db), media_type="text/plain; version=0.0.4")


@app.get(
    "/api/backend",
    response_model=BackendStatusSchema,
    tags=["internal"],
    dependencies=[Depends(is_admin)],
)
def backend_status() -> BackendStatusSchema:
    """Gets the current status of backend services, and returns it. Intended to
    be used by the webpage.

    This endpoint is not stable and may be subject to change in the future.
    """
    # A group is alive when a search would pin something on it.
    agents = []
    with db.session() as session:
        for name, agent_spec in db.get_active_agents().items():
            alive = bool(indexbackend.pin(session, name).datasets)
            agents.append(AgentSchema(name=name, alive=alive, spec=agent_spec))
    return BackendStatusSchema(
        agents=agents,
        components={
            "mquery": mquery_version(),
            "index_backend": indexbackend.URSADB,
        },
    )


@app.get(
    "/api/corpus",
    tags=["internal"],
    dependencies=[Depends(is_admin)],
)
def corpus_status() -> Dict[str, Any]:
    """Each group's index generations and their health, the files added
    in the last day by hour, the unindexed tail, the retired files, and
    disk use. Kept for corpus.CACHE_SECONDS.

    This endpoint is not stable and may be subject to change in the future.
    """
    return corpus.cached(db)


@app.get(
    "/api/backend/datasets",
    response_model=BackendStatusDatasetsSchema,
    tags=["internal"],
    dependencies=[Depends(can_view_queries)],
)
def backend_status_datasets() -> BackendStatusDatasetsSchema:
    """The files of each group's current ursadb generation.

    This endpoint is not stable and may be subject to change in the future.
    """
    return BackendStatusDatasetsSchema(datasets=db.generation_files())


# Standard authenticated routes (when user permissions are configured).
# Accessible for every logged in user (permission: "reader")


@app.get(
    "/api/download",
    tags=["stable"],
    dependencies=[Depends(can_download_files)],
)
def download(
    job_id: str,
    ordinal: int = 0,
    file_path: Optional[str] = None,
    match_id: Optional[int] = None,
    plugins: PluginManager = Depends(with_plugins),
) -> Response:
    """Sends a file from given `match_id` or `file_path`.
    The match must belong to `job_id`, so users cannot download arbitrary
    files (for example "/etc/passwd").
    """
    if match_id is None:
        if file_path is None:
            return Response("Specify match_id or file_path.", status_code=400)
        if "\ufffd" in file_path:
            return Response(
                "Ambiguous file_path containing U+FFFD; use match_id.",
                status_code=400,
            )
    real_path = db.get_match_file(
        job_id, match_id=match_id, file_path=file_path
    )
    if real_path is None:
        return Response("No such file in result set.", status_code=404)

    source = db.stored_sources([real_path]).get(real_path)
    filename = os.path.basename(display_path(source or real_path)) + "_"
    final_path = plugins.filter(real_path)
    if final_path is None:
        raise RuntimeError(
            "Unexpected: trying to download a file excluded by filters"
        )
    if source is not None:
        # A stored sample: the bytes it holds, under its original name.
        try:
            data = yarax.read_file(
                final_path, app_config.yarax.max_file_size, stored=True
            )
        except yarax.ReadFailed as failed:
            reason = failed.outcome.reason
            return Response(f"Cannot read the sample: {reason}", 422)
        quoted = urllib.parse.quote(filename)
        return Response(
            data,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f"attachment; filename*=utf-8''{quoted}"
            },
        )

    # FileResponse accepts POSIX bytes paths at runtime; stubs only list str.
    return FileResponse(cast(str, fs_path(final_path)), filename=filename)


@app.get(
    "/api/download/hashes/{job_id}", dependencies=[Depends(can_view_queries)]
)
def download_hashes(job_id: str) -> Response:
    """Return one SHA-256 per match, separated by newlines."""
    try:
        return Response("\n".join(db.get_job_hashes(job_id)) + "\n")
    except NoResultFound as exc:
        raise HTTPException(404, "Job not found") from exc


def zip_files(entries: Iterable[Tuple[str, str]]) -> Iterable[bytes]:
    """Adds all the samples to a zip archive (replacing original filename
    with sha256) and returns it as a stream of bytes. The samples it can't
    read are listed in a MISSING.txt member instead.
    """
    plugins = PluginManager(app_config.mquery.plugins, db)
    entries = list(entries)
    stored = db.stored_sources([path for _, path in entries])

    with tempfile.NamedTemporaryFile() as writer:
        with open(writer.name, "rb") as reader:
            with zipfile.ZipFile(writer, mode="w") as zipwriter:
                missing = []
                sent = 0
                for sha256, raw_path in entries:
                    file_path = plugins.filter(raw_path)
                    if file_path is None:
                        raise RuntimeError("Zipped file excluded by filters")
                    try:
                        if raw_path in stored:
                            data = yarax.read_file(
                                file_path,
                                app_config.yarax.max_file_size,
                                stored=True,
                            )
                            zipwriter.writestr(sha256, data)
                        else:
                            zipwriter.write(
                                cast(str, fs_path(file_path)), sha256
                            )
                    except (yarax.ReadFailed, OSError) as exc:
                        # E.g. a retired sample whose pack was compacted.
                        logging.warning("Not zipping %s: %s", raw_path, exc)
                        missing.append(f"{sha256}\t{exc}\n")
                    # Send the first file promptly, then share a write across
                    # small entries instead of a thread-pool trip per file.
                    end = writer.tell()
                    if (not sent and end) or end - sent >= 64 * 1024:
                        writer.flush()
                        yield reader.read()
                        sent = end
                if missing:
                    zipwriter.writestr("MISSING.txt", "".join(missing))
            writer.flush()
            yield reader.read()


@app.get(
    "/api/download/files/{job_id}",
    dependencies=[Depends(is_user), Depends(can_download_files)],
)
def download_files(
    job_id: str, plugins: PluginManager = Depends(with_plugins)
) -> StreamingResponse:
    try:
        entries = db.get_job_download_targets(job_id)
    except NoResultFound as exc:
        raise HTTPException(404, "Job not found") from exc
    return StreamingResponse(zip_files(entries))


# Rule names, for a rule the translator could not take apart. They only
# label the search.
RULE_NAME = re.compile(r"\brule\s+([A-Za-z_]\w*)")


@app.post(
    "/api/query",
    response_model=Union[QueryResponseSchema, List[ParseResponseSchema]],  # type: ignore
    tags=["stable"],
    dependencies=[Depends(can_manage_queries)],
)
def query(
    data: QueryRequestSchema = Body(...), user: User = Depends(current_user)
) -> Union[QueryResponseSchema, List[ParseResponseSchema]]:
    """Starts a new search. Response will contain a new job ID that can be used
    to check the job status and download matched files.
    """
    if data.reference == QUALITY_CHECK:  # Hidden from job lists, pruned.
        raise HTTPException(400, f"The reference {QUALITY_CHECK} is reserved.")
    # YARA-X compiles the rule once, here, in a bounded child process, and
    # yx2ursa (on YARA-X's parser) plans its ursadb query.
    started = monotonic_ns()
    parse = data.method == RequestQueryMethod.parse
    admitted = _admitted(data.raw_yara, store=parse)
    planning = monotonic_ns()
    plan = translator.plan(admitted)
    translate_ns = monotonic_ns() - planning
    if admitted.translation is not None:
        translate_ns += admitted.translation.elapsed_ns
    names = _rule_names(plan, data.raw_yara)

    if parse:
        return [
            ParseResponseSchema(
                rule_name=rule["rule"],
                rule_author=user.name,
                is_global=bool(rule.get("global")),
                is_private=bool(rule.get("private")),
                is_degenerate=bool(rule.get("all")),
                parsed=str(rule.get("query") or translator.EVERY_FILE),
            )
            for rule in plan.rules
        ]

    if plan.slow_rules():  # If it is refused, it may come back with force.
        admitted = admission.stored(db, admitted)
    _refuse_slow(plan, data.force_slow_queries, data.full_run)

    active_agents = db.get_active_agents() if data.required_plugins else None

    for agent, agent_spec in (active_agents or {}).items():
        missing = set(data.required_plugins).difference(
            agent_spec.active_plugins
        )
        if missing:
            raise HTTPException(
                status_code=409,
                detail=f"Agent {agent} doesn't support "
                f"required plugins: {', '.join(missing)}",
            )

    try:
        job = db.create_search_task(
            names[-1],
            user.name,
            data.raw_yara,
            data.files_limit or 0,
            data.reference or "",
            active_agents,
            plan.query,
            data.required_plugins,
            yarax_ruleset=admitted.new or admitted.ruleset_id,
            yarax_translator=plan.columns,
            lane=None,
            reuse_results=not data.full_run,
            started_ns=started,
            translate_ns=translate_ns,
            later=certifier.submit,
        )
    except SearchTopologyError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return QueryResponseSchema(
        query_hash=job,
        warnings=[*admission.unused_imports(data.raw_yara), *admitted.slow],
    )


def _admitted(raw_yara: str, store: bool = True) -> admission.Admission:
    """YARA-X's compile of a rule to search for, or why there is none."""
    admitted = admission.admit_quietly(db, raw_yara, store)
    if admitted.too_slow:
        raise HTTPException(
            status_code=422,
            detail=(
                "The rule takes too long to compile "
                f"({admitted.too_slow}, see yarax.compile_timeout)."
            ),
        )
    if admitted.unavailable:
        raise HTTPException(
            status_code=503,
            detail=(
                "YARA-X could not check the rule right now "
                f"({admitted.unavailable}). Try again."
            ),
            headers={"Retry-After": "30"},
        )
    if admitted.error:
        raise HTTPException(
            status_code=400,
            detail=f"YARA-X rejected the rule: {admitted.error}",
        )
    return admitted


def _rule_names(plan: translator.Plan, raw_yara: str) -> List[str]:
    names = [str(rule["rule"]) for rule in plan.rules]
    names = names or RULE_NAME.findall(raw_yara)
    if not names:
        raise HTTPException(status_code=400, detail="No rule was specified.")
    return names


def _refuse_slow(
    plan: translator.Plan, force: bool, full_run: bool = True
) -> None:
    slow_rules = plan.slow_rules()
    if (
        slow_rules
        and not ((allow_slow := db.config.query_allow_slow) and force)
        and (full_run or not db.told(plan.columns["translation"]))
    ):
        if allow_slow:
            # Warning: "You can force a slow query" literal is used to
            # pattern match on the error message in the frontend.
            help_message = "You can force a slow query if you want."
        else:
            help_message = "This is not allowed by this server."
        raise HTTPException(
            status_code=400,
            detail=(
                "Invalid query. Some of the rules require a full Yara scan of "
                "every indexed file. "
                f"{help_message} "
                f"Slow rules: {', '.join(slow_rules)}. "
                + (
                    plan.advice()
                    or "Require a fixed byte sequence (such as a literal "
                    "string) in each matching condition to help the index "
                    "narrow the search."
                )
            ),
        )


@app.post(
    "/api/yara/check",
    tags=["yara"],
    dependencies=[Depends(can_manage_queries)],
)
def yara_check(data: RuleCheckSchema = Body(...)) -> Dict[str, Any]:
    """YARA-X's errors for a rule, the ones a search or a livehunt save
    of it is refused with, and its warnings about slow loops. Each slow
    pattern or loop says why it is slow, with a faster rewrite where
    one keeps the same files matching. It may refresh the stored
    explanation of an existing verdict; the verdict itself never changes.
    A rule that compiles gets `cost`: what a search of it would scan and
    take now, and its lane (see costestimate.preview). It gets `weak`, a
    sentence on why and what to change, when the index can't narrow it."""
    try:
        answer, translation = admission.check(db, data.raw_yara)
    except yarax.CompileTimeout as exc:
        raise HTTPException(422, "Compiling the rule took too long") from exc
    except yarax.CompileUnavailable as exc:
        raise HTTPException(
            503, "YARA-X could not check the rule right now, try again"
        ) from exc
    if translation is not None and not answer.get("errors"):
        query = translator.usable_query(translation) or translator.EVERY_FILE
        learns = learned.names(translation.result)
        ir = indexbackend.query_ir(query, translation.result, learns)
        try:
            cost = costestimate.preview(db, data.raw_yara, query, ir)
        except Exception:
            logging.exception("No cost preview for the editor")
            cost = None
        if cost is not None:
            answer["cost"] = cost
        rules = (translation.result or {}).get("rules") or []
        columns = {"translation": translation.result}
        if weak := translator.Plan(query, rules, columns).advice():
            answer["weak"] = weak
    return answer


# The formatter runs in this process and holds the interpreter lock while
# it does: about half a second at this size.
MAX_FORMAT_BYTES = 128 * 1024


@app.post(
    "/api/yara/format",
    tags=["yara"],
    dependencies=[Depends(can_manage_queries)],
)
def yara_format(data: RuleCheckSchema = Body(...)) -> Dict[str, str]:
    """The rule in YARA-X's layout. Only its white space changes."""
    if len(data.raw_yara.encode()) > MAX_FORMAT_BYTES:
        raise HTTPException(422, "The rule is too large to format")
    tidy = yarax.format_rule(data.raw_yara)
    if tidy is None:
        raise HTTPException(422, "YARA-X could not format this rule")
    return {"raw_yara": tidy}


@app.post(
    "/api/quick",
    response_model=QuickResponseSchema,
    tags=["yara"],
    dependencies=[Depends(can_manage_queries)],
)
def quick_rule(data: QuickRequestSchema = Body(...)) -> QuickResponseSchema:
    """The rule a quick search for a hex string, a text or a file hash
    runs, to edit and submit as any other. The first search for each kind
    of hash scans every file, which needs the slow-query approval."""
    try:
        rule = quick.rule(
            data.kind, data.value, data.ascii, data.wide, data.nocase
        )
    except quick.QuickError as exc:
        raise HTTPException(400, str(exc)) from exc
    return QuickResponseSchema(rule=rule)


@app.get(
    "/api/yara/modules",
    tags=["yara"],
    dependencies=[Depends(can_manage_queries)],
)
def yara_modules() -> Dict[str, Any]:
    """Modules a rule can import, with the fields the editor completes."""
    return filerecord.module_fields()


@app.post(
    "/api/yara/quality",
    tags=["yara"],
    dependencies=[Depends(can_manage_queries), Depends(can_view_queries)],
)
def yara_quality(
    data: RuleQualitySchema = Body(...), user: User = Depends(current_user)
) -> Dict[str, Any]:
    """Search a goodware set (quality.goodware_group) and a known family
    (quality.family_group, or those of its groups named) for the rule,
    the way a search does, and say how many files of each it matches,
    with the first few goodware hits and family misses. Waits up to
    quality.timeout; a search not done by then gives what it found.
    `index` says why the index can't narrow the rule, if it can't."""
    admitted = _admitted(data.raw_yara)
    plan = translator.plan(admitted)
    _rule_names(plan, data.raw_yara)
    # The groups are few and configured: a slow rule is fine where the
    # server allows slow searches at all.
    _refuse_slow(plan, True)
    try:
        can_download_files.check(user)
        explained = True
    except HTTPException:
        explained = False
    answer = quality.run(
        db,
        user.name,
        data.raw_yara,
        plan,
        admitted.ruleset_id,
        data.family_group,
        keep=explained,
    )
    if weak := plan.advice():
        answer["index"] = {"text": weak}
    return answer


@app.get(
    "/api/matches/{job_id}",
    response_model=MatchesSchema,
    tags=["stable"],
    dependencies=[Depends(can_view_queries)],
)
def matches(
    job_id: str,
    offset: int = Query(0),
    limit: int = Query(...),
    after: Optional[int] = Query(None),
    keep: Annotated[MatchFilter, Query()] = MatchFilter(),
) -> MatchesSchema:
    """Returns a list of matched files, along with metadata tags and other
    useful information. Results from this query can be used to download files
    using the `/download` endpoint.

    Matches are ordered by id. Page with `after` (the `next_cursor` of the
    previous page) or with the older `offset`. `size`, `type`, `rule` and
    `tag` keep the matches with that facet value (see `/api/facets`).
    """
    try:
        return db.get_job_matches(job_id, offset, limit, after, keep)
    except NoResultFound as exc:
        raise HTTPException(404, "Job not found") from exc


def _job_or_404(job_id: str) -> Job:
    try:
        return db.get_job(job_id)
    except NoResultFound as exc:
        raise HTTPException(404, "Job not found") from exc


@app.get(
    "/api/facets/{job_id}",
    tags=["stable"],
    dependencies=[Depends(can_view_queries)],
)
def match_facets(
    job_id: str, keep: Annotated[MatchFilter, Query()]
) -> Dict[str, Any]:
    """How many of the job's matches (those the filter keeps, as in
    `/api/matches`) have each file size range, file type, rule and tag:
    the 50 most common of each."""
    job = _job_or_404(job_id)
    with db.session() as session:
        return workbench.facets(session, job, keep)


@app.post(
    "/api/tags/{job_id}",
    tags=["stable"],
    dependencies=[Depends(can_manage_queries)],
)
def tag_matches(
    job_id: str,
    data: TagRequest = Body(...),
    user: User = Depends(current_user),
) -> Dict[str, int]:
    """Tag the files of the matches `ids` names, or of all the matches
    the filter keeps; with `remove`, take the tag off them. Tags are on
    catalog files, so other searches' matches of them show them too; only
    the user who set a tag takes it off. Matches with no catalog file
    (those a live search adds) are left alone. Returns how many changed."""
    _may_manage(job_id, user, "tag the matches of")
    job = _job_or_404(job_id)
    with db.session() as session:
        return {"changed": workbench.set_tag(session, job, data, user.name)}


@app.get(
    "/api/export/{job_id}",
    tags=["stable"],
    dependencies=[Depends(can_download_files)],
)
def export(
    job_id: str,
    keep: Annotated[MatchFilter, Query()],
    format: Literal["csv", "jsonl", "stix", "misp"] = "csv",
) -> StreamingResponse:
    """The matches the filter keeps (as in `/api/matches`), streamed as
    CSV, JSON lines, a STIX 2.1 bundle or a MISP event: those there were
    when it started. Like downloads, it leaves out what the filter
    plugins hide. A response cut short by an error ends without its last
    chunk, so clients see it fail. Two exports run at a time."""
    job = _job_or_404(job_id)
    try:
        connection = db.exports.connect()
    except PoolFull as exc:
        raise HTTPException(429, "Two exports are running, try later") from exc
    write, media_type = workbench.FORMATS[format]
    plugins = PluginManager(app_config.mquery.plugins, db)
    name = f"{job.id}.{'json' if format in ('stix', 'misp') else format}"
    return StreamingResponse(
        write(job, workbench.batches(connection, job, keep, plugins)),
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@app.get(
    "/api/job/{job_id}",
    response_model=JobDetail,
    tags=["stable"],
    dependencies=[Depends(can_view_queries)],
)
def job_info(job_id: str) -> JobDetail:
    """Returns a metadata for a single job. May be useful for monitoring
    a job progress.
    """
    try:
        return db.get_job_detail(job_id)
    except NoResultFound as exc:
        raise HTTPException(404, "Job not found") from exc


@app.get(
    "/api/job/{job_id}/translation",
    dependencies=[Depends(can_view_queries)],
)
def job_translation(job_id: str) -> Dict[str, Any]:
    """The ursadb query the YARA-X based translator made for this job,
    rule by rule, and the query the search ran on.
    """
    try:
        return translator.report(db, job_id)
    except NoResultFound as exc:
        raise HTTPException(404, "Job not found") from exc


@app.get(
    "/api/job/{job_id}/explain",
    dependencies=[Depends(can_view_queries), Depends(can_download_files)],
)
def job_explain(
    job_id: str,
    file: str = Query(..., max_length=4096),
    plugins: PluginManager = Depends(with_plugins),
) -> Dict[str, Any]:
    """Why the search matched a file (a catalog id, the sha256 of a match
    or a path), with the hits of each pattern, or the first step that
    left the file out: `stage` and `reason`. Scans the file in a child
    process; only a match shows the file's bytes."""
    try:
        return explain.explain(db, job_id, file, plugins)
    except NoResultFound as exc:
        raise HTTPException(404, "Job not found") from exc
    except (yarax.CompileUnavailable, indexbackend.BackendError) as exc:
        logging.warning("No explanation: %s", exc)
        raise HTTPException(
            503, "No explanation right now, try later"
        ) from exc


@app.delete(
    "/api/job/{job_id}",
    response_model=StatusSchema,
    tags=["stable"],
    dependencies=[Depends(can_manage_queries)],
)
def job_cancel(
    job_id: str, user: User = Depends(current_user)
) -> StatusSchema:
    """Cancels the job with a provided `job_id`."""
    _may_manage(job_id, user, "cancel")
    db.cancel_job(job_id)
    return StatusSchema(status="ok")


@app.post(
    "/api/job/{job_id}/live",
    response_model=StatusSchema,
    tags=["stable"],
    dependencies=[Depends(can_manage_queries)],
)
def job_keep_live(
    job_id: str,
    live: bool = Body(True, embed=True),
    user: User = Depends(current_user),
    webhook: Optional[str] = Body(None, embed=True),
) -> StatusSchema:
    """Keep a done search live (`live` true), or stop (`live` false).
    Live, it searches the files added since it ran, now and each time
    the index publishes a generation, adds their matches and drops those
    of files retired since. It is done between these passes. The new
    matches of each pass are POSTed as JSON to `webhook` ("" for the
    configured default), which only an admin may set: see webhooks.py
    for the POST, its Idempotency-Key and its X-Mquery-Signature."""
    _may_manage(job_id, user, "change")
    _check_webhook(webhook, user)
    try:
        db.keep_live(job_id, live, webhook)
    except NoResultFound as exc:
        raise HTTPException(404, "Job not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return StatusSchema(status="ok")


def _check_webhook(url: Optional[str], user: User) -> None:
    """A webhook URL may be set by an admin only: the daemon sends to
    it, which is all a user could otherwise reach."""
    if url and UserRole.can_manage_all_queries not in get_user_roles(user):
        raise HTTPException(403, "Only an admin may set a webhook")
    try:
        webhooks.check_url(url)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get(
    "/api/job/{job_id}/diff",
    tags=["stable"],
    dependencies=[Depends(can_view_queries)],
)
def job_diff(
    job_id: str,
    limit: int = Query(100, ge=1, le=1000),
    after: Optional[int] = Query(None),
    user: User = Depends(current_user),
) -> Dict[str, Any]:
    """The last pass of a search kept live: the matches new in it (pass
    next_cursor as `after` for the next page), the files whose matches
    went as they were retired, and, for its owner, its latest webhook
    POSTs. Match ids are taken as matches are found, not as they are
    committed: page through a pass that is still running again from the
    start once its status is no longer processing."""
    try:
        diff = db.get_job_diff(job_id, limit, after)
    except NoResultFound as exc:
        raise HTTPException(404, "Job not found") from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    try:
        _may_manage(job_id, user, "see the webhooks of")
    except HTTPException:
        del diff["webhooks"]
    return diff


@app.get(
    "/api/job",
    response_model=JobsSchema,
    tags=["stable"],
    dependencies=[Depends(can_list_queries)],
)
def job_statuses(
    limit: Optional[int] = Query(None, ge=1, le=1000),
    offset: int = Query(0, ge=0, lt=2**63),
    rule_name: Optional[str] = Query(None),
    rule_author: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    user: User = Depends(current_user),
) -> JobsSchema:
    """Returns statuses of all the jobs in the system, newest first. May take
    some time (> 1s) when there are a lot of them. With a `limit`, returns a
    page of them, from `offset` on: those with the other parameters' values.
    """
    username_filter: Optional[str] = user.name
    if UserRole.can_list_all_queries in get_user_roles(user):
        username_filter = None
    if limit is None:
        return JobsSchema(jobs=db.get_valid_jobs(username_filter))
    jobs, total, values = db.get_jobs_page(
        username_filter,
        limit,
        offset,
        dict(rule_name=rule_name, rule_author=rule_author, status=status),
    )
    return JobsSchema(jobs=jobs, total=total, values=values)


@app.delete(
    "/api/query/{job_id}",
    response_model=StatusSchema,
    dependencies=[Depends(can_manage_queries)],
)
def query_remove(
    job_id: str, user: User = Depends(current_user)
) -> StatusSchema:
    _may_manage(job_id, user, "remove")
    db.remove_query(job_id)
    return StatusSchema(status="ok")


def _may_manage(job_id: str, user: User, action: str) -> None:
    if UserRole.can_manage_all_queries not in get_user_roles(user):
        try:
            author = db.get_job(job_id).rule_author
        except NoResultFound as exc:
            raise HTTPException(404, "Job not found") from exc
        if author != user.name:
            raise HTTPException(
                status_code=400,
                detail=f"You don't have enough permissions to {action} this job.",
            )


def _lh_owner(user: User) -> Optional[str]:
    """Whose livehunt rule sets `user` sees: everyone's with
    can_list_all_queries, as for /api/job, else their own."""
    if UserRole.can_list_all_queries in get_user_roles(user):
        return None
    return user.name


def _save_livehunt(
    user: User,
    data: Optional[LivehuntRuleSchema] = None,
    rule_id: Optional[int] = None,
) -> Dict[str, Any]:
    delete, data = data is None, data or LivehuntRuleSchema()
    _check_webhook(data.webhook, user)
    name = (data.name or "").strip()
    # A rule set may keep the name it has.
    kept = (
        name
        and rule_id is not None
        and any(
            r["id"] == rule_id and r["name"] == name
            for r in livehunt.list_rules(db)["rules"]
        )
    )
    if name and not kept and (why := library.reserved(db, [name])):
        raise HTTPException(400, why[name])
    admin = UserRole.can_manage_all_queries in get_user_roles(user)
    if rule_id is not None and not admin:
        owned = livehunt.list_rules(db, user.name)["rules"]
        if all(r["id"] != rule_id for r in owned):
            raise HTTPException(404, "Livehunt rule not found")
    try:
        rule, version = livehunt.save_rule(
            db,
            rule_id,
            name=data.name,
            raw_yara=data.raw_yara,
            enabled=data.enabled,
            webhook=data.webhook,
            actor=user.name,
            delete=delete,
        )
    except yarax.RuleRejected as exc:
        raise HTTPException(400, f"YARA-X rejected the rule: {exc}") from exc
    except yarax.CompileTimeout as exc:
        raise HTTPException(
            400, f"The rule compiles too slowly: {exc}"
        ) from exc
    except yarax.CompileUnavailable as exc:
        raise HTTPException(503, f"Try again shortly: {exc}") from exc
    except livehunt.DuplicateRuleError as exc:
        raise HTTPException(409, str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(404, "Livehunt rule not found") from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"rule": livehunt.public(rule), "ruleset_version": version}


@app.post(
    "/api/livehunt/rules",
    tags=["livehunt"],
    dependencies=[Depends(can_manage_queries)],
)
def livehunt_create_rule(
    data: LivehuntRuleSchema = Body(...), user: User = Depends(current_user)
) -> Dict[str, Any]:
    """Add a livehunt rule set. It sees files added from now on; POST
    /api/query to search the ones already indexed. Its new matches are
    POSTed as JSON to its `webhook` (set by an admin only), or the
    configured default."""
    return _save_livehunt(user, data)


@app.get(
    "/api/livehunt/rules",
    tags=["livehunt"],
    dependencies=[Depends(can_list_queries)],
)
def livehunt_list_rules(
    user: User = Depends(current_user),
) -> Dict[str, Any]:
    """The livehunt rule sets, the ruleset version and each group's
    progress."""
    return livehunt.list_rules(db, _lh_owner(user))


@app.put(
    "/api/livehunt/rules/{rule_id}",
    tags=["livehunt"],
    dependencies=[Depends(can_manage_queries)],
)
def livehunt_update_rule(
    rule_id: int,
    data: LivehuntRuleSchema = Body(...),
    user: User = Depends(current_user),
) -> Dict[str, Any]:
    """Change a livehunt rule set: its name, rules, webhook or whether it
    is on."""
    return _save_livehunt(user, data, rule_id)


@app.delete(
    "/api/livehunt/rules/{rule_id}",
    response_model=StatusSchema,
    tags=["livehunt"],
    dependencies=[Depends(can_manage_queries)],
)
def livehunt_delete_rule(
    rule_id: int, user: User = Depends(current_user)
) -> StatusSchema:
    _save_livehunt(user, rule_id=rule_id)
    return StatusSchema(status="ok")


@app.get(
    "/api/livehunt/matches",
    tags=["livehunt"],
    dependencies=[Depends(can_list_queries)],
)
def livehunt_matches(
    version: Optional[int] = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    after: Optional[int] = Query(None),
    user: User = Depends(current_user),
) -> Dict[str, Any]:
    """Livehunt matches in id order; pass next_cursor as `after` for the
    next page."""
    return livehunt.get_matches(db, _lh_owner(user), version, limit, after)


def _is_admin(user: User) -> bool:
    return not db.config.auth_enabled or UserRole.admin in get_user_roles(user)


@app.get(
    "/api/library",
    tags=["library"],
    dependencies=[Depends(can_list_queries)],
)
def library_list(user: User = Depends(current_user)) -> Dict[str, Any]:
    """The library's rule sets (without their sources), and for an admin
    the git sources with their last sync."""
    return library.listing(db, _lh_owner(user), _is_admin(user))


@app.get(
    "/api/library/{rule_id}/log",
    tags=["library"],
    dependencies=[Depends(can_list_queries)],
)
def library_log(
    rule_id: int, user: User = Depends(current_user)
) -> List[Dict[str, Any]]:
    """Each version that changed a rule set, with the diff of its source."""
    events = library.log(db, rule_id)
    owner = _lh_owner(user)
    if not events or owner and events[0]["rule"]["owner"] != owner:
        raise HTTPException(404, "Library rule not found")
    return events


@app.post(
    "/api/library/import",
    tags=["library"],
    dependencies=[Depends(can_manage_queries)],
)
def library_import(
    data: LibraryImportSchema = Body(...), user: User = Depends(current_user)
) -> Dict[str, Any]:
    """Add or update rule sets by name, as one version. One that is
    empty, that YARA-X rejects or that has another user's name is listed
    under "failed". The daemon then
    searches the corpus for each new or changed one."""
    admin = UserRole.can_manage_all_queries in get_user_roles(user)
    owner = None if admin else user.name
    # Refused whole while it can be told now; save() checks again under
    # the import's lock, for a rule set saved in between.
    taken = {r["name"]: r["owner"] for r in livehunt.list_rules(db)["rules"]}
    if owner is not None and any(
        taken.get(name, owner) != owner for name in data.rules
    ):
        raise HTTPException(409, "A rule set of another user has this name")
    try:
        report = library.import_rules(
            db, data.rules, user.name, data.tags, owner
        )
    except yarax.CompileUnavailable as exc:
        raise HTTPException(503, f"Try again shortly: {exc}") from exc
    if report is None:
        raise HTTPException(409, "Another import is running")
    return report


@app.post(
    "/api/library/sources",
    tags=["library"],
    dependencies=[Depends(is_admin)],
)
def library_add_source(
    data: LibrarySourceSchema = Body(...), user: User = Depends(current_user)
) -> Dict[str, Any]:
    """Add a git source: an https URL of a public host. The daemon syncs
    it now and then every `interval` seconds."""
    try:
        return {"id": library.add_source(db, user.name, **data.model_dump())}
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except IntegrityError as exc:
        raise HTTPException(409, "A source has this name") from exc


def _edit_source(source_id: int, **change: Any) -> StatusSchema:
    try:
        library.edit_source(db, source_id, **change)
    except KeyError as exc:
        raise HTTPException(404, "Library source not found") from exc
    except library.SourceError as exc:
        raise HTTPException(409, str(exc)) from exc
    return StatusSchema(status="ok")


@app.delete(
    "/api/library/sources/{source_id}",
    response_model=StatusSchema,
    tags=["library"],
    dependencies=[Depends(is_admin)],
)
def library_delete_source(source_id: int) -> StatusSchema:
    """Delete a git source and its rule sets."""
    return _edit_source(source_id, delete=True)


@app.post(
    "/api/library/sources/{source_id}/sync",
    response_model=StatusSchema,
    tags=["library"],
    dependencies=[Depends(is_admin)],
)
def library_sync(source_id: int) -> StatusSchema:
    """Have the daemon sync a source soon."""
    return _edit_source(source_id)


# Permissionless routes.
# 1. Static routes are always publicly accessible without authorisation.
# 2. /api/server is a special route always accessible for everyone.


@app.get("/api/server", response_model=ServerSchema, tags=["stable"])
def server() -> ServerSchema:
    return ServerSchema(
        version=mquery_version(),
        auth_enabled="true" if db.config.auth_enabled else "false",
        openid_url=db.config.openid_url,
        openid_client_id=db.config.openid_client_id,
        about=app_config.mquery.about,
    )


@app.get("/query/{path}", include_in_schema=False)
def serve_index(path: str) -> FileResponse:
    return FileResponse(Path(__file__).parent / "mqueryfront/dist/index.html")


@app.get("/recent", include_in_schema=False)
@app.get("/status", include_in_schema=False)
@app.get("/corpus", include_in_schema=False)
@app.get("/library", include_in_schema=False)
@app.get("/query", include_in_schema=False)
@app.get("/config", include_in_schema=False)
@app.get("/auth", include_in_schema=False)
@app.get("/about", include_in_schema=False)
def serve_index_sub() -> FileResponse:
    # Static routes are always publicly accessible without authorisation.
    return FileResponse(Path(__file__).parent / "mqueryfront/dist/index.html")


app.mount(
    "/",
    StaticFiles(
        directory=os.path.join(
            os.path.dirname(__file__), "mqueryfront", "dist"
        ),
        check_dir=False,
        html=True,
    ),
)


if __name__ == "__main__":
    uvicorn.run(app)
