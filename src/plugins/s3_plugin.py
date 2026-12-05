from typing import Any, Optional
from pathlib import Path
from tempfile import TemporaryDirectory, mkstemp
import os
import shutil
from stat import S_IMODE
import logging
from minio import Minio, S3Error  # type: ignore

from ..db import Database
from ..metadata import MetadataPlugin, MetadataPluginConfig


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
    }
    config_defaults = {
        "s3_secure": "true",
    }

    def __init__(self, db: Database, config: MetadataPluginConfig) -> None:
        super().__init__(db, config)
        self.staging_dir: Optional[TemporaryDirectory] = None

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

    def object_size(self, response: Any, object_name: str) -> int:
        """How many bytes S3 says the object has."""
        header = None
        headers = getattr(response, "headers", None)
        if headers is not None:
            header = headers.get("Content-Length")
        if header is None:
            return self.minio.stat_object(self.bucket, object_name).size
        return int(header)

    def filter(self, matched_fname: str, file_path: str) -> Optional[str]:
        requested = Path(os.path.abspath(matched_fname))
        if requested.is_relative_to(self.staging_root):
            # Indexing stores the physical path. Skip the staging instance
            # component to recover the original key on a later scan.
            parts = requested.relative_to(self.staging_root).parts
            if len(parts) < 2:
                return file_path
            key = Path(*parts[1:])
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
        target_file = Path(self.staging_dir.name) / key
        if target_file.is_file():
            return str(target_file)

        object_name = key.as_posix()
        logging.debug(
            "Downloading %s/%s to %s", self.bucket, object_name, target_file
        )
        try:
            response = self.minio.get_object(self.bucket, object_name)
        except S3Error as exc:
            raise RuntimeError(
                f"Failed to download {self.bucket}/{object_name}"
            ) from exc

        try:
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
        except Exception as exc:
            raise RuntimeError(
                f"Connection or file write problem when downloading {self.bucket}/{object_name}"
            ) from exc
        finally:
            try:
                response.close()
            finally:
                response.release_conn()
        return str(target_file)

    def cleanup(self) -> None:
        if self.staging_dir is not None:
            self.staging_dir.cleanup()
            self.staging_dir = None
