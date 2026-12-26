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
import hashlib
import importlib
import logging
import os
import re
import struct
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Sequence

import yara_x
import zstandard
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from google.protobuf.descriptor import FieldDescriptor

from .. import metadata
from . import yarax
from .paths import decode_path, fs_path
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


def build() -> str:
    """What records are kept under: a build of the same release can have
    other module outputs, and older records would hide matches then."""
    return yarax.build_version()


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
    return (
        f"{info.st_dev}:{info.st_ino}:{info.st_size}"
        f":{info.st_mtime_ns}:{info.st_ctime_ns}"
    )


def changed(
    files: List[str], stamps: List[Optional[str]], pin: int = 1 << 62
) -> Iterator[int]:
    """The places in `files` of those that don't have the stamp at the same
    place in `stamps`, or may have got it since `pin`."""
    before = pin - metadata.COARSE_SLACK_NS
    possible = yara_x.changed_files(files, stamps, before)
    yield from _check(files, stamps, possible, pin)


def changed_rows(
    ids: List[int], paths: bytes, stamps: str, pin: int = 1 << 62
) -> List[int]:
    """As changed, from packed catalog columns. Only unpack if in doubt."""
    before = pin - metadata.COARSE_SLACK_NS
    assert hasattr(yara_x, "changed_rows")  # Required at worker startup.
    possible = yara_x.changed_rows(paths, stamps, len(ids), before)
    if not possible:
        return []
    names = decode_path(paths).split("\0")
    return [ids[i] for i in _check(names, stamps.split(" "), possible, pin)]


def _check(
    files: List[str],
    stamps: Sequence[Optional[str]],
    possible: List[int],
    pin: int,
) -> Iterator[int]:
    for at in possible:
        try:  # It leaves every file in doubt to this.
            info = os.stat(fs_path(files[at]))
            if stamp(info) == stamps[at] and not metadata.changed_since(
                info.st_ctime_ns, pin
            ):
                continue
        except OSError:
            pass
        yield at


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


# The functions YARA-X 1.25 modules export, from #[module_export] in the
# yara-x crate's src/modules, with the argument types of each overload.
# A function may go on over several lines. Methods of structures are
# left out.
FUNCTIONS = """\
console log(string | string, string | int, int | string, int, int)
console log(bool | string, bool | int | string, int | float | string, float)
console hex(int | string, int)
crx permhash()
cuckoo network.dns_lookup(regexp) network.http_request(regexp)
cuckoo network.http_get(regexp) network.http_post(regexp)
cuckoo network.http_user_agent(regexp) network.tcp(regexp, int)
cuckoo network.udp(regexp, int) network.host(regexp) sync.mutex(regexp)
cuckoo filesystem.file_access(regexp) registry.key_access(regexp)
dex checksum() signature() has_string(string)
dex has_method(string | regexp | string, string | regexp, regexp)
dex has_class(string | regexp)
dex contains_string(string) contains_class(string | regexp)
dex contains_method(string | regexp | string, string | regexp, regexp)
elf import_md5() telfhash()
hash md5(int, int | string) sha1(int, int | string)
hash sha256(int, int | string) crc32(int, int | string)
hash checksum32(int, int | string)
macho file_index_for_arch(int | int, int)
macho entry_point_for_arch(int | int, int) has_entitlement(string)
macho has_dylib(string) has_rpath(string) has_import(string)
macho has_export(string) dylib_hash() entitlement_hash() export_hash()
macho import_hash() symhash()
math min(int, int) max(int, int) abs(int)
math in_range(float, float, float | int, int, int)
math to_string(int | int, int) to_number(bool) count(int, int, int | int)
math percentage(int | int, int, int) mode( | int, int)
math entropy(int, int | string) deviation(int, int, float | string, float)
math mean(int, int | string) serial_correlation(int, int | string)
math monte_carlo_pi(int, int | string)
pe is_32bit() is_64bit() is_dll() rva_to_offset(int) offset_to_rva(int)
pe calculate_checksum() section_index(string | int) imphash()
pe rich_signature.toolid(int | int, int)
pe rich_signature.version(int | int, int)
pe imports(string | string, string | string, int | regexp, regexp)
pe imports(int, string | int, string, string | int, string, int)
pe imports(int, regexp, regexp)
pe import_rva(string, string | string, int)
pe delayed_import_rva(string, string | string, int)
pe exports(string | int | regexp) exports_index(string | int | regexp)
pe locale(int) language(int)
string to_int(string | string, int) length(string)
time now()
"""


@lru_cache(maxsize=None)
def module_fields() -> Dict[str, Any]:
    """Every module a rule can import, with the fields and constants of
    those with protos here as nested names (None for a leaf) and its
    functions as lists of argument types, one per overload, for the rule
    editor to complete."""

    def fields(message: Any, seen: frozenset) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for field in message.fields:
            sub = field.message_type
            nested = sub and not sub.GetOptions().map_entry
            if nested and sub.full_name not in seen:
                out[field.name] = fields(sub, seen | {sub.full_name})
            else:
                out[field.name] = None
        return out

    names = yara_x.module_names()  # type: ignore  # missing from the stubs
    tree: Dict[str, Any] = dict.fromkeys(names)
    for module, message in _messages().items() if usable() else ():
        root = message.DESCRIPTOR
        tree[module] = fields(root, frozenset([root.full_name]))
        for enum in root.file.enum_types_by_name.values():
            tree[module].update((value.name, None) for value in enum.values)
    for line in FUNCTIONS.splitlines():
        module, _, calls = line.partition(" ")
        if module not in tree:
            continue
        for name, args in re.findall(r"([\w.]+)\(([^)]*)\)", calls):
            *path, leaf = name.split(".")
            tree[module] = node = tree[module] or {}
            for part in path:
                node[part] = node = node.get(part) or {}
            node.setdefault(leaf, []).extend(args.split(" | "))
    return tree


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


def save(db: Any, path: str, max_size: int = 0) -> None:
    """Keep YARA-X's view of the file, so that rules which need nothing
    else can later be answered without reading it again. The stamp comes
    from the descriptor the bytes were read from."""
    try:
        data, info = yarax.read_file_stat(path, max_size)
        db.save_file_record(
            path,
            stamp(info),
            hashlib.sha256(data).hexdigest(),
            build(),
            len(data),
            extract(data),
        )
    except yarax.ReadFailed:
        pass  # Too large, or gone: the scan worker reads it as usual.
    except Exception:
        logging.warning("No YARA-X record for %s", path, exc_info=True)
