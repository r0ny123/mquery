"""A small signed PE file with a value in every field that the translator
looks up by its value."""

import struct

# How YARA-X prints the subject of the certificate. In the file are only the
# values: nothing between the two of one RDN, bytes in place of the hex. After
# "Stra\u00dfe" stand the two characters that are not ASCII and have an ASCII
# letter in lower case.
SUBJECT = (
    "/C=US/O=Foo Bar LtdOU=Stra\u00dfe \u212a\u0130 k9"
    "/1.2.3.4.5=#006800650078OU=cafe/CN=R&D a/b=c #d Tools"
)
SERIAL = "00:91:a2:b3:c4:d5"
# What pe.imphash() is the md5 of. The third is a name YARA-X has for a number.
IMPORTS = (
    b"kernel32.createremotethread,kernel32.orderbook,ws2_32.send,plain.ord7"
)


def u32(*values):
    return struct.pack(f"<{len(values)}I", *values)


# ---- the signature --------------------------------------------------------


def der(tag, *parts):
    body = b"".join(parts)
    size = len(body)
    head = bytes([size]) if size < 128 else b"\x82" + size.to_bytes(2, "big")
    return bytes([tag]) + head + body


def oid(encoded):
    return der(0x06, bytes.fromhex(encoded))


def seq(*parts):
    return der(0x30, *parts)


SIGNED_DATA = oid("2a864886f70d010702")
INDIRECT_DATA = oid("2b060104018237020104")
CONTENT_TYPE = oid("2a864886f70d010903")
MESSAGE_DIGEST = oid("2a864886f70d010904")
SHA256 = seq(oid("608648016503040201"))
SHA256_WITH_RSA = seq(oid("2a864886f70d01010b"), der(0x05))
COUNTRY, ORG, UNIT = oid("550406"), oid("55040a"), oid("55040b")
COMMON_NAME, NO_NAME = oid("550403"), oid("2a030405")
UTF8, PRINTABLE, BMP = 0x0C, 0x13, 0x1E


def name(*rdns):
    """An X.509 name: per RDN its attributes (key, string type, value)."""
    return seq(
        *(
            der(0x31, *(seq(key, der(tag, v)) for key, tag, v in rdn))
            for rdn in rdns
        )
    )


def signature(serial, subject, issuer):
    """The certificate table of a file signed with one certificate. Its
    signatures are not valid, and YARA-X still reports the certificate."""
    certificate = seq(
        der(0xA0, der(0x02, b"\x02")),
        der(0x02, serial),
        SHA256_WITH_RSA,
        issuer,
        seq(der(0x17, b"200101000000Z"), der(0x17, b"300101000000Z")),
        subject,
        seq(SHA256_WITH_RSA, der(0x03, b"\0")),
    )
    certificate = seq(certificate, SHA256_WITH_RSA, der(0x03, b"\0"))
    digest = der(0x04, bytes(32))
    signer = seq(
        der(0x02, b"\1"),
        seq(issuer, der(0x02, serial)),
        SHA256,
        der(
            0xA0,
            seq(CONTENT_TYPE, der(0x31, INDIRECT_DATA)),
            seq(MESSAGE_DIGEST, der(0x31, digest)),
        ),
        SHA256_WITH_RSA,
        der(0x04, b"signed"),
    )
    signed = seq(
        der(0x02, b"\1"),
        der(0x31, SHA256),
        seq(INDIRECT_DATA, der(0xA0, seq(seq(NO_NAME), seq(SHA256, digest)))),
        der(0xA0, certificate),
        der(0x31, signer),
    )
    blob = seq(SIGNED_DATA, der(0xA0, signed))
    blob += bytes(-len(blob) % 8)
    return struct.pack("<IHH", len(blob) + 8, 0x200, 2) + blob


# ---- the file -------------------------------------------------------------


def info(key, value=b"", children=b""):
    """One node of the version information tree."""

    def pad(b):
        return b + bytes(-len(b) % 4)

    body = pad(bytes(6) + key.encode("utf-16le") + b"\0\0") + pad(value)
    body += children
    return struct.pack("<HHH", len(body), len(value), 1) + body[6:]


def folder(named, *entries):
    """A resource directory of (id or name, content) entries."""
    ids = len(entries) // 2 - named
    return bytes(12) + struct.pack("<HH", named, ids) + u32(*entries)


def pe_file():
    base, start = 0x1000, 0x200  # of the one section, in memory and on disk
    body = bytearray()

    def put(data):
        body.extend(bytes(-len(body) % 4) + data)
        return base + len(body) - len(data)

    # By name, by a number YARA-X has a name for, and by one it calls ord7.
    imports = []
    for dll, functions in (
        (b"KERNEL32.dll", [b"CreateRemoteThread", b"OrderBook"]),
        (b"WS2_32.dll", [19]),
        (b"plain.dll", [7]),
    ):
        thunks = [
            1 << 31 | f if isinstance(f, int) else put(b"\0\0" + f + b"\0")
            for f in functions
        ]
        table = put(u32(*thunks, 0))
        imports += [table, 0, 0, put(dll + b"\0"), table]
    imports = put(u32(*imports, 0, 0, 0, 0, 0))

    names = put(u32(put(b"ReflectiveLoader\0")))
    exports = [put(b"Stage-2.dll\0"), 1, 1, 1, put(u32(base)), names]
    exports = put(bytes(12) + u32(*exports, put(b"\0\0")))

    pdb = b"RSDS" + bytes(20) + b"C:\\work\\Kit \xff\\Release\\Kit.pdb\0"
    at = put(pdb)
    debug = put(bytes(12) + u32(2, len(pdb), at, at - base + start))

    strings = b"".join(
        info(key, (value + "\0").encode("utf-16le", "surrogatepass"))
        for key, value in (
            ("CompanyName", "G\u00f6rli\udc00tz Kiosk Ltd"),
            ("FileDescription", "a/b=c#d"),
        )
    )
    version = info("StringFileInfo", b"", info("040904b0", b"", strings))
    version = info("VS_VERSION_INFO", bytes(52), version)
    # A resource with a type and a name of its own, and the version info.
    stage, sub = b"stage two", 1 << 31
    resources = put(
        folder(1, sub | 0xA0, sub | 0x20, 16, sub | 0x50)
        + folder(1, sub | 0xAE, sub | 0x38)
        + folder(0, 1033, 0x80)
        + folder(0, 1, sub | 0x68)
        + folder(0, 1033, 0x90)
        + u32(put(stage), len(stage), 0, 0, put(version), len(version), 0, 0)
        + b"\x06\0L\0O\0A\0D\0E\0R\0"
        + b"\x05\0f\0i\0r\0s\0t\0"
    )

    body.extend(bytes(-len(body) % 0x200))
    table = signature(
        bytes.fromhex(SERIAL.replace(":", "")),
        name(
            [(COUNTRY, PRINTABLE, b"US")],
            [
                (ORG, UTF8, b"Foo Bar Ltd"),
                (UNIT, UTF8, "Stra\u00dfe \u212a\u0130 k9".encode()),
            ],
            [(NO_NAME, BMP, b"\0h\0e\0x"), (UNIT, UTF8, b"cafe")],
            [(COMMON_NAME, UTF8, b"R&D a/b=c #d Tools")],
        ),
        name(
            [(COUNTRY, PRINTABLE, b"DE")],
            [(COMMON_NAME, PRINTABLE, b"Example Root CA")],
        ),
    )
    directories = [exports, 40, imports, 80, resources, 0x200, 0, 0]
    directories += [start + len(body), len(table), 0, 0, debug, 28]
    directories += [0] * (32 - len(directories))
    head = b"MZ" + bytes(58) + u32(64) + b"PE\0\0"
    head += struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x2102)
    head += struct.pack("<H14x", 0x10B) + u32(base, 0, 0, 0x400000, base, 512)
    head += bytes(16) + u32(0x10000, start) + bytes(28) + u32(16, *directories)
    head += b".boxed\0\0" + u32(len(body), base, len(body), start)
    head += bytes(12) + u32(0xE0000020)
    return head + bytes(start - len(head)) + body + table
