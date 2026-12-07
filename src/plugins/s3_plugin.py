import re
from typing import Any, Dict, Optional
from pathlib import Path
from tempfile import TemporaryDirectory, mkstemp
import os
import shutil
from stat import S_IMODE
import fcntl
import logging
import time
from email.utils import parsedate_to_datetime
from minio import Minio, S3Error  # type: ignore

from ..db import Database
from ..metadata import (
    CandidateChanged,
    MetadataPlugin,
    MetadataPluginConfig,
    changed_since,
)


# Staging folders older than this (and not locked by a live instance) are
# removed when a plugin starts. Settable with `s3_stale_staging_hours`.
STALE_STAGING_SECONDS = 24 * 3600
LOCK_NAME = ".mquery-lock"
_swept_roots = set()
# Staging folder that holds one version of an object, named by its ETag.
ETAG_DIR = ".etag-"
ETAG = re.compile(r"[0-9A-Za-z-]{1,128}")


class S3Plugin(MetadataPlugin):
    """Stage S3 objects under the shared target directory for indexing or scanning.

    The path under the source directory is the object key. Each plugin
    instance owns its staged files: it downloads into a private directory,
    through a temporary file that is only renamed into place once its
    length matches what S3 said the object has. So a file found there is
    one this instance finished downloading, never somebody else's
    half-written one. The key can also be recovered from a staging path
    returned by ursadb after indexing.
    """

    is_filter = True
    config_fields = {
        "s3_host": "Host of the S3 server (for example, `127.0.0.1:9000`).",
        "s3_access_key": "S3 access key.",
        "s3_secret_key": "S3 secret key.",
        "s3_secure": "Use https? Set to 'true' or 'false'. Default is true.",
        "s3_bucket": "Bucket where the samples are stored.",
        "s3_source_dir": "Path prefix for S3 files. Indexing files from this directory will instead pull them from S3. This directory doesn't have to exist.",
        "s3_target_dir": "Download s3 files here before indexing. Ursadb must see this directory. This directory must exist!",
        "s3_stale_staging_hours": "Staging folders left by killed processes are removed at start when they are older than this many hours. Default is 24.",
    }
    config_defaults = {
        "s3_secure": "true",
        "s3_stale_staging_hours": "24",
    }

    def __init__(self, db: Database, config: MetadataPluginConfig) -> None:
        super().__init__(db, config)
        self.staging_dir: Optional[TemporaryDirectory] = None
        self._lock_fd: Optional[int] = None
        self._staged: Dict[str, str] = {}

        assert config["s3_secure"] in ["true", "false"]
        self.minio = Minio(
            config["s3_host"],
            config["s3_access_key"],
            config["s3_secret_key"],
            secure=config["s3_secure"] == "true",
        )
        self.bucket = config["s3_bucket"]
        self.source_prefix = config["s3_source_dir"]
        self.source_dir = Path(os.path.abspath(config["s3_source_dir"]))
        self.staging_root = (
            Path(os.path.abspath(config["s3_target_dir"])) / ".mquery-s3"
        )
        self.stale_seconds = (
            int(config.get("s3_stale_staging_hours", "24")) * 3600
        )
        self.sweep_stale_staging()

    def sweep_stale_staging(self) -> None:
        """Remove staging folders left by instances that were killed.

        Once per process and staging root. Every live instance holds a
        flock on a lock file inside its folder, so a folder is removed
        only when it is old and its lock can be taken right now. If the
        lock can't be tested (no flock support, any error) the folder is
        left alone.
        """
        if self.staging_root in _swept_roots:
            return
        _swept_roots.add(self.staging_root)
        try:
            candidates = list(self.staging_root.iterdir())
        except OSError:
            return
        cutoff = time.time() - self.stale_seconds
        for folder in candidates:
            try:
                if folder.is_symlink() or not folder.is_dir():
                    continue
                if folder.stat().st_mtime >= cutoff:
                    continue
                self._remove_if_unlocked(folder)
            except OSError:
                logging.exception("Cannot check staging folder %s", folder)

    @staticmethod
    def _remove_if_unlocked(folder: Path) -> None:
        try:
            fd = os.open(folder / LOCK_NAME, os.O_RDWR | os.O_NOFOLLOW)
        except FileNotFoundError:
            # Nobody ever locked it: an instance that died right at the
            # start (this folder is old, so it is not one starting now).
            fd = None
        except OSError:
            return
        try:
            if fd is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    # Held by a live instance, or flock not supported.
                    return
            shutil.rmtree(folder, ignore_errors=True)
            logging.info("Removed stale S3 staging folder %s", folder)
        finally:
            if fd is not None:
                os.close(fd)

    def object_size(self, response: Any, object_name: str) -> int:
        """How many bytes S3 says the object has."""
        header = None
        headers = getattr(response, "headers", None)
        if headers is not None:
            header = headers.get("Content-Length")
        if header is None:
            size = self.minio.stat_object(self.bucket, object_name).size
            if size is None:
                raise RuntimeError(f"S3 reports no size for {object_name}")
            return size
        return int(header)

    @staticmethod
    def etag_of(response: Any) -> Optional[str]:
        """The object's ETag, if S3 sent one that can be part of a path."""
        headers = getattr(response, "headers", None)
        etag = headers.get("ETag") if headers is not None else None
        if not isinstance(etag, str):
            return None
        etag = etag.removeprefix("W/").strip('"')
        return etag if ETAG.fullmatch(etag) else None

    def check_not_replaced(
        self, response: Any, object_name: str, indexed_etag: Optional[str]
    ) -> None:
        """Refuse an object that is not the one that was indexed.

        Entries indexed by this version carry the object's ETag in their
        name, which settles it. For older entries all there is to go by is
        the time: an object written after the search was pinned (or so
        close before that the rounded timestamp can't tell) is refused.
        """
        if indexed_etag is not None:
            if self.etag_of(response) != indexed_etag:
                raise CandidateChanged(
                    f"{self.bucket}/{object_name} was replaced after it "
                    "was indexed"
                )
            return
        if self.pinned_ns is None:
            return
        headers = getattr(response, "headers", None)
        stamp = headers.get("Last-Modified") if headers is not None else None
        if stamp is None:
            return
        try:
            modified = parsedate_to_datetime(stamp).timestamp()
        except (TypeError, ValueError):
            return
        if changed_since(int(modified * 10**9), self.pinned_ns):
            raise CandidateChanged(
                f"{self.bucket}/{object_name} was replaced after the "
                "search was submitted"
            )

    def filter(self, matched_fname: str, file_path: str) -> Optional[str]:
        requested = Path(os.path.abspath(matched_fname))
        indexed_etag: Optional[str] = None
        for_index = False
        if requested.is_relative_to(self.staging_root):
            # Indexing stores the physical path. Skip the staging instance
            # component to recover the original key on a later scan.
            parts = requested.relative_to(self.staging_root).parts[1:]
            if parts and parts[0].startswith(ETAG_DIR):
                # The entry says which version of the object it is.
                indexed_etag = parts[0][len(ETAG_DIR) :]
                parts = parts[1:]
            if not parts:
                return file_path
            key = Path(*parts)
        elif matched_fname.startswith(self.source_prefix) or (
            requested.is_relative_to(self.source_dir)
        ):
            # The path comes from the index, so it may contain "..". Don't
            # let it name anything outside of the source directory.
            if (
                not requested.is_relative_to(self.source_dir)
                or requested == self.source_dir
            ):
                raise RuntimeError(
                    f"Refusing to use {file_path}: it escapes "
                    f"{self.source_dir}"
                )
            key = requested.relative_to(self.source_dir)
            for_index = True
        else:
            return file_path

        if matched_fname != file_path:
            raise RuntimeError("S3 plugin should be the first filter")

        if self.staging_dir is None:
            self.staging_root.mkdir(parents=True, exist_ok=True)
            self.staging_dir = TemporaryDirectory(dir=self.staging_root)
            # The indexer and ursadb may have different UIDs on a shared mount.
            mode = S_IMODE(self.staging_root.stat().st_mode)
            os.chmod(self.staging_dir.name, mode)
            # Tell other processes' sweeps that this folder is in use for
            # as long as we live (the lock goes away if we are killed).
            self._lock_fd = os.open(
                Path(self.staging_dir.name) / LOCK_NAME,
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                0o600,
            )
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX)
            except OSError:
                # No flock here: sweeps can't test it either, so they
                # leave this folder alone.
                logging.warning("Cannot lock %s", self.staging_dir.name)
        if key.name == LOCK_NAME and len(key.parts) == 1:
            raise RuntimeError(f"Refusing to use {key}: reserved name")
        if matched_fname in self._staged:
            return self._staged[matched_fname]

        object_name = key.as_posix()
        logging.debug("Downloading %s/%s", self.bucket, object_name)
        try:
            response = self.minio.get_object(self.bucket, object_name)
        except S3Error as exc:
            raise RuntimeError(
                f"Failed to download {self.bucket}/{object_name}"
            ) from exc

        try:
            self.check_not_replaced(response, object_name, indexed_etag)
            folder = Path(self.staging_dir.name)
            etag = self.etag_of(response)
            if for_index and etag is not None:
                # ursadb indexes the file under this path, so the version
                # that was indexed can be recognised when it is fetched
                # again for a scan.
                folder = folder / (ETAG_DIR + etag)
            target_file = folder / key
            expected = self.object_size(response, object_name)
            target_file.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary_path = mkstemp(dir=target_file.parent)
            try:
                with os.fdopen(fd, "wb") as output:
                    shutil.copyfileobj(response, output)
                    written = output.tell()
                    os.fchmod(
                        fd, S_IMODE(target_file.parent.stat().st_mode) & 0o666
                    )
                if written != expected:
                    raise OSError(f"got {written} of {expected} bytes from S3")
                os.replace(temporary_path, target_file)
            finally:
                Path(temporary_path).unlink(missing_ok=True)
        except CandidateChanged:
            raise
        except Exception as exc:
            raise RuntimeError(
                f"Connection or file write problem when downloading {self.bucket}/{object_name}"
            ) from exc
        finally:
            try:
                response.close()
            finally:
                response.release_conn()
        self._staged[matched_fname] = str(target_file)
        return str(target_file)

    def cleanup(self) -> None:
        if self._lock_fd is not None:
            os.close(self._lock_fd)
            self._lock_fd = None
        self._staged = {}
        if self.staging_dir is not None:
            self.staging_dir.cleanup()
            self.staging_dir = None
