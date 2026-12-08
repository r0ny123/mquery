"""Search an mquery server with a YARA rule.

Given the server URL and the rule source as a string:

    from mquery_client import Client
    with Client(url) as client:
        job = client.wait(client.submit(rule))

Use `client.matches(job["id"])` inside the context to iterate over results.
`AsyncClient` supports the same calls with `async with` and `await`, and
its `matches` method uses `async for`. Pass `token=` for Bearer auth.

Install from a checkout with `pip install ./sdk`. The `mquery` command uses
`MQUERY_URL` (default http://localhost) and optionally `MQUERY_TOKEN`.
"""

from .client import AsyncClient, Client, WaitTimeout
from .models import (
    HuntOptions,
    Job,
    LivehuntListing,
    LiveRule,
    Match,
    MatchPage,
)

__all__ = [
    "AsyncClient",
    "Client",
    "HuntOptions",
    "Job",
    "LivehuntListing",
    "LiveRule",
    "Match",
    "MatchPage",
    "WaitTimeout",
]
