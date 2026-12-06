"""A per-file record that lets YARA-X answer some rules without the file.

At ingest YARA-X parses each file once. Its pe, elf, dotnet and macho
module output, the first HEADER_BYTES of the file and the true length
are kept, under the file's sha256 and the YARA-X release that made them.

A rule that reads nothing else (yx2ursa.metadata_only decides that from
YARA-X's own parser) gets the same answer from the record as from the
file: the stored output is handed back to YARA-X instead of being parsed
again, and the data scanned is the header followed by zeros up to the
true length.
"""

import datetime
import importlib
import os
import stat
import struct
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, NamedTuple, Optional

import yara_x
import zstandard
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from google.protobuf.descriptor import FieldDescriptor

from .ursadb import fs_path
from .yarax import engine_version

HEADER_BYTES = 4096
MODULES = {
    "pe": "pe.PE",
    "elf": "elf.ELF",
    "dotnet": "dotnet.Dotnet",
    "macho": "macho.Macho",
}

# yarax_modules.binpb holds YARA-X's own module protos of this release,
# from src/modules/protos in the yara-x crate. Rebuild it when YARA-X
# moves on, from that directory:
#   protoc -I. --descriptor_set_out=yarax_modules.binpb \
#       yara.proto pe.proto elf.proto dotnet.proto macho.proto
# The protobuf JSON the binding hands out only has declared fields, so a
# module output with unknown fields would not survive; the 1.25 modules
# build their output in code and never set any.
PROTOS_FROM = "1.25.0"

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


class Record(NamedTuple):
    sha256: str
    size: int
    header: bytes
    outputs: Dict[str, bytes]


def usable() -> bool:
    """Records can only be made and read by the YARA-X the protos are from."""
    return engine_version() == PROTOS_FROM


def eligible(source: str) -> bool:
    """Can every rule of the source be answered from records alone?

    False whenever that is not certain: no yx2ursa, one built on another
    YARA-X parser, a source it can't read, a single rule that may look
    at anything outside the record.
    """
    try:
        module: Any = importlib.import_module("yx2ursa")
        if module.PARSER_VERSION != engine_version():
            return False
        result = module.metadata_only(source, HEADER_BYTES)
        rules = result["rules"]
        return (
            not result["error"]
            and bool(rules)
            and all(r["reason"] is None for r in rules)
        )
    except Exception:
        return False


def stamp(info: os.stat_result) -> str:
    """Which file, and which version of it, without reading it.

    Device, inode, size, mtime and ctime. Records assume files that are
    written once: a write through a shared memory mapping can change the
    bytes and leave all of these as they were.
    """
    return ":".join(
        str(v)
        for v in (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )
    )


def current_stamp(path: str) -> Optional[str]:
    """The stamp of the regular file `path` opens now, None for anything
    else."""
    try:
        fd = os.open(
            fs_path(path),
            os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK,
        )
    except OSError:
        return None
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    return stamp(info) if stat.S_ISREG(info.st_mode) else None


@lru_cache(maxsize=None)
def _messages() -> Dict[str, Any]:
    pool = descriptor_pool.DescriptorPool()
    pool.AddSerializedFile(descriptor_pb2.DESCRIPTOR.serialized_pb)
    blob = (Path(__file__).parent / "yarax_modules.binpb").read_bytes()
    protos = descriptor_pb2.FileDescriptorSet  # type: ignore
    for proto in protos.FromString(blob).file:
        pool.Add(proto)
    return {
        module: message_factory.GetMessageClass(
            pool.FindMessageTypeByName(name)
        )
        for module, name in MODULES.items()
    }


@lru_cache(maxsize=None)
def _probe() -> Any:
    source = "".join(f'import "{m}"\n' for m in MODULES)
    return yara_x.Scanner(
        yara_x.compile(source + "rule probe { condition: false }")
    )


def reset() -> None:
    """Clear what the modules cache per thread between two files.

    pe.imphash() and friends keep their result in a thread-local cache
    that only the module's own parse clears, and a scan with injected
    output skips that parse. Parsing an empty buffer on this thread
    clears it.
    """
    _probe().scan(b"")


class _UnknownEnum(Exception):
    pass


def _varint(value: int) -> bytes:
    value &= (1 << 64) - 1
    out = bytearray()
    while True:
        byte, value = value & 0x7F, value >> 7
        out.append(byte | 0x80 if value else byte)
        if not value:
            return bytes(out)


def _scalar(field: FieldDescriptor, value: Any) -> Any:
    """Undo what the binding's JSON did to one value."""
    if isinstance(value, datetime.datetime):
        value = (value - _EPOCH) // datetime.timedelta(seconds=1)
    if field.type == FieldDescriptor.TYPE_ENUM:
        if isinstance(value, str):
            return field.enum_type.values_by_name[value].number
        if value not in field.enum_type.values_by_number:
            raise _UnknownEnum
    if field.type in (
        FieldDescriptor.TYPE_UINT64,
        FieldDescriptor.TYPE_FIXED64,
    ):
        return value % (1 << 64)  # printed as a signed 64-bit number
    return value


def _fill(message: Any, values: Dict[str, Any]) -> Any:
    """Build a module's protobuf message from the binding's dict of it.

    The binding only hands out the output as JSON turned into Python.
    That keeps every set field, so this gives back the same message.
    """
    for name, value in values.items():
        field = message.DESCRIPTOR.fields_by_name[name]
        current = getattr(message, name)
        entry = field.message_type
        if entry is not None and entry.GetOptions().map_entry:
            key_field, value_field = (
                entry.fields_by_name["key"],
                entry.fields_by_name["value"],
            )
            for key, item in value.items():
                if key_field.type != FieldDescriptor.TYPE_STRING:
                    key = int(key)
                if value_field.message_type is not None:
                    _fill(current[key], item)
                else:
                    current[key] = _scalar(value_field, item)
        elif field.is_repeated:
            for item in value:
                if entry is not None:
                    _fill(current.add(), item)
                else:
                    current.append(_scalar(field, item))
        elif entry is not None:
            current.SetInParent()
            _fill(current, value)
        else:
            try:
                setattr(message, name, _scalar(field, value))
            except _UnknownEnum:
                # A value the proto doesn't name: put it on the wire as is,
                # the way YARA-X itself keeps it.
                message.MergeFromString(
                    _varint(field.number << 3) + _varint(value)
                )
    return message


def extract(data: bytes) -> bytes:
    """The stored part of a file's record: header and module output."""
    outputs = _probe().scan(data).module_outputs
    messages = _messages()
    parts = [data[:HEADER_BYTES]] + [
        _fill(messages[m](), outputs[m]).SerializePartialToString()
        for m in MODULES
    ]
    packed = b"".join(struct.pack("<I", len(p)) + p for p in parts)
    return zstandard.ZstdCompressor(level=3).compress(packed)


def unpack(sha256: str, size: int, blob: bytes) -> Record:
    """A record as stored by `extract`."""
    packed = zstandard.ZstdDecompressor().decompress(blob)
    parts, at = [], 0
    while at < len(packed):
        (length,) = struct.unpack_from("<I", packed, at)
        parts.append(packed[at + 4 : at + 4 + length])
        at += 4 + length
    if (
        at != len(packed)
        or len(parts) != len(MODULES) + 1
        or len(parts[0]) != min(size, HEADER_BYTES)
    ):
        raise ValueError("damaged file record")
    return Record(
        sha256, size, parts[0], dict(zip(MODULES, parts[1:], strict=True))
    )


def replica(record: Record) -> bytes:
    """What YARA-X scans in place of the file."""
    return record.header.ljust(record.size, b"\0")
