#!/usr/bin/env python
import argparse
from multiprocessing import Process
import logging
from time import sleep

from .util import setup_logging
from . import tasks, shadow, scanworker, lanes
from .config import app_config
from .db import Database, lease_seconds


def start_worker(args: argparse.Namespace, process_index: int) -> None:
    setup_logging()
    reserved = process_index < lanes.reserved_workers(args.scale)
    last_lane = (
        lanes.PRIORITY[lanes.INTERACTIVE] if reserved else lanes.LAST_LANE
    )
    logging.info(
        "Agent [%s] running (process %s%s)...",
        args.group_id,
        process_index,
        ", interactive only" if reserved else "",
    )
    tasks.serve(args.group_id, last_lane=last_lane)


def main() -> None:
    """Spawns a new agent process. Use argv if you want to use a different
    group_id (it's `default` by default).
    """

    parser = argparse.ArgumentParser(description="Start mquery daemon.")
    parser.add_argument(
        "group_id",
        help="Name of the agent group to join to",
        nargs="?",
        default="default",
    )
    parser.add_argument(
        "--scale",
        type=int,
        help="Specifies the number of concurrent workers to use for yara matching.",
        default=1,
    )

    args = parser.parse_args()

    # Initial registration of the worker group.
    # The goal is to make the web UI aware of this worker and its configuration.
    tasks.make_agent(args.group_id).register()

    children = [
        Process(target=start_worker, args=(args, i)) for i in range(args.scale)
    ]

    if shadow.enabled() and app_config.yarax.workers > 0:
        # The YARA-X scan processes live under their own supervisor.
        children.append(
            Process(
                target=scanworker.supervise,
                args=(args.group_id, app_config.yarax.workers),
            )
        )

    for child in children:
        child.start()
    try:
        db = Database()
        # The reaper: leases of dead workers go back to the queue.
        interval = min(5.0, lease_seconds() / 3)
        while all(child.is_alive() for child in children):
            try:
                db.watch_searches(db.now())
            except Exception:
                logging.exception("Search watchdog failed")
            sleep(interval)
        # Let the service supervisor restart the daemon and workers together.
        raise SystemExit("An mquery worker exited")
    finally:
        for child in children:
            if child.is_alive():
                child.terminate()
            child.join()


if __name__ == "__main__":
    main()
