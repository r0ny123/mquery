"""Synchronous and asynchronous clients for the mquery REST API."""

from asyncio import sleep as async_sleep
from collections.abc import AsyncIterator, Callable, Iterator
from itertools import chain, repeat
from math import isfinite
from time import monotonic, sleep
from typing import Any
from types import TracebackType
from urllib.parse import quote

import httpx

from .models import (
    HuntOptions,
    Job,
    LivehuntListing,
    LiveRule,
    Match,
    MatchPage,
)

_LIVE_RULES = "api/livehunt/rules"
# Facet values to keep matches by: size, type, rule and tag.
Facets = dict[str, str]
_LIBRARY = "api/library"


class WaitTimeout(TimeoutError):
    """The job was still running or scheduled to retry at the polling deadline.

    `job` is the last status seen, if any.
    """

    def __init__(self, message: str, job: Job | None = None) -> None:
        super().__init__(message)
        self.job = job


def _checked(response: httpx.Response) -> httpx.Response:
    if response.is_error:
        try:
            body = response.json()
        except ValueError:
            body = None
        detail = body.get("detail") if isinstance(body, dict) else None
        if isinstance(detail, str):
            raise httpx.HTTPStatusError(
                f"HTTP {response.status_code}: {detail}",
                request=response.request,
                response=response,
            )
    return response.raise_for_status()


def _healthy(response: httpx.Response) -> bool:
    if response.status_code == 503:
        return False
    _checked(response)
    return True


def _query_body(rule: str, options: HuntOptions | None) -> dict[str, object]:
    return {
        **(options or {}),
        "method": "query",
        "raw_yara": rule,
    }


def _job_path(job_id: str, resource: str = "job") -> str:
    if job_id in ("", ".", ".."):
        raise ValueError("Invalid job ID")
    return f"api/{resource}/{quote(job_id, safe='')}"


def _page_params(limit: int, after: int | None) -> dict[str, int]:
    if limit <= 0:
        raise ValueError("Page size must be positive")
    params = {"limit": limit}
    if after is not None:
        params["after"] = after
    return params


def _page_sizes(page_size: int | None) -> Iterator[int]:
    if page_size is not None:
        return repeat(page_size)
    # No larger: a match can carry many kilobytes of strings and metadata.
    return chain((100,), repeat(1000))


def _next_cursor(page: MatchPage, after: int | None) -> int | None:
    cursor = page["next_cursor"]
    if cursor is not None and after is not None and cursor <= after:
        raise ValueError("The match cursor did not advance")
    return cursor


def is_finished(job: Job) -> bool:
    """Whether the job reached a final status (no retry is scheduled)."""
    return job["status"] in ("done", "cancelled") or (
        job["status"] == "incomplete" and job["retry_at"] is None
    )


def _deadline(timeout: float | None) -> float | None:
    if timeout is not None and (not isfinite(timeout) or timeout < 0):
        raise ValueError("Wait timeout must be finite and nonnegative")
    return None if timeout is None else monotonic() + timeout


def _poll_delays(deadline: float | None, job: Job) -> Iterator[float]:
    # A few batches often finish in tens of milliseconds. Split the
    # first wait for these searches, then resume the usual backoff.
    small = (
        job["status"] == "processing" and 0 < job.get("total_files", 0) <= 1000
    )
    first = (0.025, 0.05, 0.075, 0.1) if small else (0.25,)
    for delay in chain(first, (0.5, 1.0, 2.0, 4.0), repeat(5.0)):
        if deadline is not None:
            delay = min(delay, deadline - monotonic())
            if delay <= 0:
                return
        yield delay


# Each operation is (method, path, request options, parse). Both clients
# share them and differ only in how the request is sent.
_Op = tuple[str, str, dict[str, Any], Callable[[httpx.Response], Any]]


def _json(response: httpx.Response) -> Any:
    return _checked(response).json()


def _ok(response: httpx.Response) -> None:
    _checked(response)


def _submit(rule: str, options: HuntOptions | None) -> _Op:
    return (
        "POST",
        "api/query",
        {"json": _query_body(rule, options)},
        lambda r: _json(r)["query_hash"],
    )


def _check(rule: str, family_group: str | None, timeout: float | None) -> _Op:
    body = {"raw_yara": rule, "family_group": family_group}
    options = {"json": body, "timeout": httpx.Timeout(30.0, read=timeout)}
    return "POST", "api/yara/quality", options, _json


def _job(job_id: str) -> _Op:
    return "GET", _job_path(job_id), {}, _json


def _match_page(job_id: str, limit: int, after: int | None) -> _Op:
    params = _page_params(limit, after)
    return "GET", _job_path(job_id, "matches"), {"params": params}, _json


def _explain(job_id: str, file: str) -> _Op:
    path = _job_path(job_id) + "/explain"
    return "GET", path, {"params": {"file": file}}, _json


def _cancel(job_id: str) -> _Op:
    return "DELETE", _job_path(job_id), {}, _ok


def _webhook(url: str | None) -> dict[str, str]:
    return {} if url is None else {"webhook": url}


def _keep_live(job_id: str, live: bool, webhook: str | None) -> _Op:
    path = _job_path(job_id) + "/live"
    body = {"live": live} | _webhook(webhook)
    return "POST", path, {"json": body}, _ok


def _diff(job_id: str, limit: int, after: int | None) -> _Op:
    params = _page_params(limit, after)
    return "GET", _job_path(job_id) + "/diff", {"params": params}, _json


def _download(job_id: str, match_id: int) -> _Op:
    params = {"job_id": job_id, "match_id": match_id}
    return (
        "GET",
        "api/download",
        {"params": params},
        lambda r: _checked(r).content,
    )


def _facets(job_id: str, keep: Facets | None) -> _Op:
    return "GET", _job_path(job_id, "facets"), {"params": keep or {}}, _json


def _tag(
    job_id: str,
    name: str,
    ids: list[int] | None,
    remove: bool,
    keep: Facets | None,
) -> _Op:
    body = {**(keep or {}), "name": name, "ids": ids, "remove": remove}
    path = _job_path(job_id, "tags")
    return "POST", path, {"json": body}, _json


def _export(
    job_id: str, format: str, keep: Facets | None
) -> tuple[str, dict[str, str]]:
    return _job_path(job_id, "export"), {**(keep or {}), "format": format}


def _live_add(rule: str, name: str, enabled: bool, webhook: str | None) -> _Op:
    body = {"name": name, "raw_yara": rule, "enabled": enabled}
    body |= _webhook(webhook)
    return "POST", _LIVE_RULES, {"json": body}, lambda r: _json(r)["rule"]


def _live_list() -> _Op:
    return "GET", _LIVE_RULES, {}, _json


def _live_remove(rule_id: int) -> _Op:
    return "DELETE", f"{_LIVE_RULES}/{rule_id}", {}, _ok


def _library(path: str = "", body: Any = None) -> _Op:
    if body is None:
        return "GET", _LIBRARY + path, {}, _json
    return "POST", _LIBRARY + path, {"json": body}, _json


def _quick(kind: str, value: str, flags: dict[str, bool]) -> _Op:
    body = {"kind": kind, "value": value, **flags}
    return "POST", "api/quick", {"json": body}, _json


def _health() -> _Op:
    return "GET", "api/health", {}, _healthy


def _headers(token: str | None) -> dict[str, str] | None:
    return {"Authorization": f"Bearer {token}"} if token else None


class Client:
    """Synchronous client. Use as a context manager or call `close()`."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        timeout: float | httpx.Timeout | None = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._http = httpx.Client(
            base_url=base_url,
            headers=_headers(token),
            timeout=timeout,
            transport=transport,
        )

    def __enter__(self) -> "Client":
        self._http.__enter__()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._http.__exit__(exc_type, exc, traceback)

    def close(self) -> None:
        self._http.close()

    def _run(self, op: _Op) -> Any:
        method, path, options, parse = op
        return parse(self._http.request(method, path, **options))

    def submit(
        self,
        rule: str,
        *,
        options: HuntOptions | None = None,
    ) -> str:
        """Submit YARA source and return the public job ID."""
        return self._run(_submit(rule, options))

    def check(
        self,
        rule: str,
        *,
        family_group: str | None = None,
        timeout: float | None = None,
    ) -> Any:
        """Run the rule quality check: hits on the server's goodware set,
        and matches and misses on its family set (or the family groups
        named). `timeout`: seconds to wait for the answer, by default as
        long as the server takes: it stops the check after its
        quality.timeout."""
        return self._run(_check(rule, family_group, timeout))

    def job(self, job_id: str) -> Job:
        """Fetch the job status and counters."""
        return self._run(_job(job_id))

    def wait(self, job_id: str, *, timeout: float | None = None) -> Job:
        """Poll until done, cancelled, or incomplete with no retry scheduled.

        A timeout in seconds limits further polling. An in-flight request
        uses the client's HTTP timeout. Even a zero timeout checks once.
        """
        deadline = _deadline(timeout)
        job = self.job(job_id)
        if is_finished(job):
            return job
        for delay in _poll_delays(deadline, job):
            sleep(delay)
            if deadline is not None and monotonic() >= deadline:
                break
            job = self.job(job_id)
            if is_finished(job):
                return job
        raise WaitTimeout(f"Timed out waiting for job {job_id}", job)

    def match_page(
        self, job_id: str, *, limit: int = 100, after: int | None = None
    ) -> MatchPage:
        """Fetch one page. Pass its next_cursor as after to continue."""
        return self._run(_match_page(job_id, limit, after))

    def matches(
        self, job_id: str, *, page_size: int | None = None
    ) -> Iterator[Match]:
        """Iterate available matches in ID order. Wait first for full results.
        Pages grow from 100 to 1000 unless you specify a fixed page_size.
        """
        after = None
        for limit in _page_sizes(page_size):
            page = self.match_page(job_id, limit=limit, after=after)
            yield from page["matches"]
            after = _next_cursor(page, after)
            del page
            if after is None:
                return

    def explain(self, job_id: str, file: str) -> dict[str, Any]:
        """Why the job matched a file (catalog id, sha256 or path), or the
        first step that left it out: `stage`, `reason` and details."""
        return self._run(_explain(job_id, file))

    def cancel(self, job_id: str) -> None:
        self._run(_cancel(job_id))

    def keep_live(
        self, job_id: str, live: bool = True, webhook: str | None = None
    ) -> None:
        """Keep a done hunt searching new files as they are indexed, or
        stop (`live=False`). It is done between its passes. The new
        matches of each pass are POSTed to `webhook` ("" for the server's
        default)."""
        self._run(_keep_live(job_id, live, webhook))

    def diff(
        self, job_id: str, limit: int = 100, after: int | None = None
    ) -> dict[str, Any]:
        """The last pass of a hunt kept live: its new matches, the files
        whose matches went as they were retired, and its webhook POSTs."""
        return self._run(_diff(job_id, limit, after))

    def download(self, job_id: str, match_id: int) -> bytes:
        """Download the bytes for a match by its numeric ID."""
        return self._run(_download(job_id, match_id))

    def facets(
        self, job_id: str, keep: Facets | None = None
    ) -> dict[str, Any]:
        """Count the matches the filter keeps by size, type, rule and tag."""
        return self._run(_facets(job_id, keep))

    def tag(
        self,
        job_id: str,
        name: str,
        *,
        ids: list[int] | None = None,
        remove: bool = False,
        keep: Facets | None = None,
    ) -> dict[str, int]:
        """Tag the files of matches `ids` names, or of all those the filter
        keeps (`remove` takes the tag off). Returns how many `changed`."""
        return self._run(_tag(job_id, name, ids, remove, keep))

    def export(
        self, job_id: str, format: str = "csv", keep: Facets | None = None
    ) -> Iterator[bytes]:
        """Stream the matches the filter keeps as csv, jsonl, stix or misp."""
        path, params = _export(job_id, format, keep)
        with self._http.stream("GET", path, params=params) as response:
            if response.is_error:
                response.read()
                _checked(response)
            yield from response.iter_bytes()

    def live_add(
        self,
        rule: str,
        *,
        name: str,
        enabled: bool = True,
        webhook: str | None = None,
    ) -> LiveRule:
        return self._run(_live_add(rule, name, enabled, webhook))

    def live_list(self) -> LivehuntListing:
        return self._run(_live_list())

    def live_remove(self, rule_id: int) -> None:
        self._run(_live_remove(rule_id))

    def library(self) -> dict[str, Any]:
        """The library's rule sets (without sources), and git sources for
        an admin."""
        return self._run(_library())

    def library_log(self, rule_id: int) -> list[dict[str, Any]]:
        """Each version that changed a rule set, with its source's diff."""
        return self._run(_library(f"/{rule_id}/log"))

    def library_import(
        self, rules: dict[str, str], tags: list[str] | None = None
    ) -> dict[str, Any]:
        """Add or update rule sets by name (sources), as one version. It
        takes as long as compiling them does."""
        body = {"json": {"rules": rules, "tags": tags}, "timeout": None}
        return self._run(("POST", f"{_LIBRARY}/import", body, _json))

    def library_add_source(self, **source: Any) -> int:
        """Add a git source (name, url, branch, glob, interval); admin."""
        return self._run(_library("/sources", source))["id"]

    def library_sync(self, source_id: int) -> None:
        """Have the server sync a git source soon; admin."""
        self._run(_library(f"/sources/{source_id}/sync", {}))

    def library_remove_source(self, source_id: int) -> None:
        """Delete a git source and its rule sets; admin."""
        path = f"{_LIBRARY}/sources/{source_id}"
        self._run(("DELETE", path, {}, _ok))

    def quick(self, kind: str, value: str, **flags: bool) -> dict[str, Any]:
        """The rule a quick search runs: `kind` is hex, text or hash, and
        `flags` the text modifiers ascii, wide and nocase."""
        return self._run(_quick(kind, value, flags))

    def health(self) -> bool:
        """Return whether the health endpoint reports a reachable database."""
        return self._run(_health())


class AsyncClient:
    """Asynchronous client. Use as an async context manager or call `aclose()`."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        timeout: float | httpx.Timeout | None = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._http = httpx.AsyncClient(
            base_url=base_url,
            headers=_headers(token),
            timeout=timeout,
            transport=transport,
        )

    async def __aenter__(self) -> "AsyncClient":
        await self._http.__aenter__()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self._http.__aexit__(exc_type, exc, traceback)

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _run(self, op: _Op) -> Any:
        method, path, options, parse = op
        return parse(await self._http.request(method, path, **options))

    async def submit(
        self,
        rule: str,
        *,
        options: HuntOptions | None = None,
    ) -> str:
        return await self._run(_submit(rule, options))

    async def check(
        self,
        rule: str,
        *,
        family_group: str | None = None,
        timeout: float | None = None,
    ) -> Any:
        return await self._run(_check(rule, family_group, timeout))

    async def job(self, job_id: str) -> Job:
        return await self._run(_job(job_id))

    async def wait(self, job_id: str, *, timeout: float | None = None) -> Job:
        """Poll to a terminal status, with the same timeout as Client.wait."""
        deadline = _deadline(timeout)
        job = await self.job(job_id)
        if is_finished(job):
            return job
        for delay in _poll_delays(deadline, job):
            await async_sleep(delay)
            if deadline is not None and monotonic() >= deadline:
                break
            job = await self.job(job_id)
            if is_finished(job):
                return job
        raise WaitTimeout(f"Timed out waiting for job {job_id}", job)

    async def match_page(
        self, job_id: str, *, limit: int = 100, after: int | None = None
    ) -> MatchPage:
        return await self._run(_match_page(job_id, limit, after))

    async def matches(
        self, job_id: str, *, page_size: int | None = None
    ) -> AsyncIterator[Match]:
        """Pages grow from 100 to 1000 unless you specify a fixed page_size."""
        after = None
        for limit in _page_sizes(page_size):
            page = await self.match_page(job_id, limit=limit, after=after)
            for match in page["matches"]:
                yield match
            after = _next_cursor(page, after)
            del page
            if after is None:
                return

    async def explain(self, job_id: str, file: str) -> dict[str, Any]:
        return await self._run(_explain(job_id, file))

    async def cancel(self, job_id: str) -> None:
        await self._run(_cancel(job_id))

    async def keep_live(
        self, job_id: str, live: bool = True, webhook: str | None = None
    ) -> None:
        await self._run(_keep_live(job_id, live, webhook))

    async def diff(
        self, job_id: str, limit: int = 100, after: int | None = None
    ) -> dict[str, Any]:
        return await self._run(_diff(job_id, limit, after))

    async def download(self, job_id: str, match_id: int) -> bytes:
        return await self._run(_download(job_id, match_id))

    async def live_add(
        self,
        rule: str,
        *,
        name: str,
        enabled: bool = True,
        webhook: str | None = None,
    ) -> LiveRule:
        return await self._run(_live_add(rule, name, enabled, webhook))

    async def live_list(self) -> LivehuntListing:
        return await self._run(_live_list())

    async def live_remove(self, rule_id: int) -> None:
        await self._run(_live_remove(rule_id))

    async def quick(
        self, kind: str, value: str, **flags: bool
    ) -> dict[str, Any]:
        return await self._run(_quick(kind, value, flags))

    async def health(self) -> bool:
        return await self._run(_health())
