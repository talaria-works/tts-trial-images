"""Privacy scan: what may never be in this public repository or in its images.

Each finding names only the pattern's kind and where it was, with every match masked in that location: the logs of a
public repository are public, so no finding prints the text it found.

Patterns: PATTERNS below (tokens, keys, Windows user paths, agent scratch folders), and the private patterns, which a
public file must not spell out. Those are the owner's public-repo-guard rules (homelab keeps the list): one rule a line,
"<kind> <scope> <name> <regex>" (kind text or path; scope * or owner/repo; blank lines and # comments skipped), matched
case-insensitively; this repository takes the rules whose scope is * or REPOSITORY. They come from the env
SCAN_PATTERNS (CI, a repository secret), else the file SCAN_PATTERNS_FILE names, else
$XDG_CONFIG_HOME/hk/public-repo-guard.patterns. A rule's name is private too, so a finding names it "private rule
<id>", the id being the first 8 hex digits of the name's SHA-256 (private_kind).
Model weights (a weights extension over WEIGHTS_MIN_BYTES) are findings too: the images never carry weights.

The credential patterns (CREDENTIALS) have the shape of a real secret, not of code that handles one: a private key needs
KEY_MIN_BASE64 characters of key body after its header however the key is wrapped, quoted, escaped or indented (see
_key_body), and AWS's documented example keys (ending EXAMPLE) are not keys. A compiled file (a valid ELF header, see
is_elf) skips the private key check, as its libraries carry published self-test keys (GnuTLS, libssh). In an image, a
binary file (a NUL byte in its first BINARY_SNIFF bytes, as git decides; ELF is one) skips the private rules that aren't
paths, whose short names and IP shapes occur by chance in compiled code, audio, models and compressed data; the
repository's own files, commits and patches meet every rule whatever their bytes. UTF-16 text (a BOM, or NULs beside
ASCII) is decoded and read by every pattern too, and an image's gzip, bzip2 and xz files are decompressed (a tar inside
opened, anything else read to DECOMPRESSED_MAX_BYTES, past which it is a finding), their own bytes read too. Personal
paths, path rules and tokens read every file, and a file's name is always read. A token that upstream publishes on
purpose (a public CI sandbox's) is listed in KNOWN_PUBLIC by the SHA-256 of the matched text, never the text, with the
upstream file's URL; only a token kind can be listed.

    python -m tools.scan image IMAGE     every layer of a local image (docker save), its config and history included
    python -m tools.scan staged          the staged files (the pre-commit hook)
    python -m tools.scan push            every commit not on a remote yet, messages and patches (the pre-push hook)
    python -m tools.scan tree            every tracked file
    python -m tools.scan history         every commit reachable from any ref, messages and patches

--require-private (the default for staged and push, which run on the owner's machine) fails, exit 2, when there are
no private patterns. Exit 1 when anything is found.
"""

from __future__ import annotations

import argparse
import bz2
import codecs
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import subprocess
import sys
import tarfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import IO, TYPE_CHECKING, Protocol, cast

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence

PATTERNS: dict[str, re.Pattern[bytes]] = {
    # Each starts with a literal, which lets re skip ahead to it (a leading \b or alternation makes it try every byte,
    # 25 times slower over an image); a token's leading boundary is checked in _token_starts. Each is written so that
    # this file does not match itself.
    "personal path": re.compile(rb"/mnt/c/User[s]/"),
    "scratch path": re.compile(rb"claude-scr[a]tch"),
    "GitHub token": re.compile(rb"g(?:h[pousr]_[A-Za-z0-9]{36}\b|ithub_pat_[A-Za-z0-9_]{40,})"),
    "Hugging Face token": re.compile(rb"hf_[A-Za-z0-9]{34}\b"),
    "AWS key": re.compile(rb"AKIA[0-9A-Z]{16}\b(?<!EXAMPLE)"),
    # the header only: _has_private_key decides whether a key body follows it
    "private key": re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
}
# Per private pattern, literals one of which any match holds (lowercased), or None when a branch has none: data whose
# lowercased text holds none of them is not searched (see required_literal).
PREFILTERS: dict[str, list[bytes] | None] = {}
MIN_LITERAL = 3
# Private rules that match a path (a "/" or an escaped "\\" in the regex): they read compiled files too, where a
# workstation's home path can be compiled in; the other private rules skip them (see _kinds).
PATH_RULES: set[str] = set()
CREDENTIALS = frozenset({"GitHub token", "Hugging Face token", "AWS key", "private key"})
# Tokens are specific enough to list one by its hash; a private key's match (header and first body characters) is shared
# by every key of its kind (every unencrypted OpenSSH key begins alike), so a key can never be listed.
LISTABLE = CREDENTIALS - {"private key"}
KNOWN_PUBLIC_FILE = Path(__file__).with_name("known-public.txt")
# A published image's label naming, space-separated, the paths the owner controls (models/<name>/model.hcl)
OWNED_LABEL = "tts-trial-images.owned-paths"
BINARY_SNIFF = 8000  # a file with a NUL byte in this many first bytes is binary (git's own test, buffer_is_binary)
ELF_MAGIC = b"\x7fELF"
ELF_HEADER = 64  # bytes read to check an ELF header (an ELF64 header's size)
ELF_TYPES = 4  # e_type: relocatable, executable, shared object, core
WORD = re.compile(rb"\w")
# Before a token, these end the word before it as a space would: an escaped line break or tab, a URL-encoded byte, a
# JSON-escaped character.
TOKEN_LEAD = re.compile(rb"(?:\\[nrt]|%[0-9A-Fa-f]{2}|\\u00[0-9A-Fa-f]{2})\Z")
KEY_WINDOW = 4096  # how far past a key's header its body is looked for
KEY_MIN_BASE64 = 44  # base64 characters of body that make a header a key (an ed25519 PKCS#8 body is 64)
KEY_RUN = 16  # the shortest base64 run that counts as body (a body wrapped at 16 columns)
KEY_RUN_RE = re.compile(rb"[A-Za-z0-9+/=]{%d,}" % KEY_RUN)
ASCII = 0x80
# every line break in a key's text, real, escaped ("\n", "\r\n" in a string literal or JSON) or HTML
KEY_BREAK = re.compile(rb"\\r\\n|\\n|\\r|\r\n|\r|<br\s*/?>", re.IGNORECASE)
KEY_TAB = re.compile(rb"\\t|\t")
KEY_UNICODE = re.compile(rb"\\u([0-9A-Fa-f]{4})")
# RFC 1421's PEM header lines (an encrypted key's Proc-Type and DEK-Info among them), and SSH2's Comment
KEY_PEM_HEADER = re.compile(
    rb"(?:Proc-Type|Content-Domain|DEK-Info|Originator-ID-Asymmetric|Originator-ID-Symmetric|Originator-Certificate"
    rb"|Issuer-Certificate|MIC-Info|Recipient-ID-Asymmetric|Recipient-ID-Symmetric|Key-Info|Comment):",
    re.IGNORECASE,
)
KEY_MIXED = re.compile(rb"[0-9+/]")
KEY_ALNUM = re.compile(rb"[A-Za-z0-9]")
KEY_ELLIPSIS = re.compile(rb"\.\.\.|\xe2\x80\xa6")  # "..." or a UTF-8 "…"
KEY_WORDS = re.compile(rb"[A-Za-z0-9]{2}")  # a line with words or numbers in it, which a body's end can't be
# a line's log prefix or label: timestamps, "INFO:" or "[WARN]" style words
KEY_LABEL = re.compile(rb"^[\s\"'+>#|-]*(?:(?:\d[\d:.,T/+-]*Z?|[A-Za-z][\w.-]*:|\[?[A-Z]{3,8}\]?)(?:\s+|$))*")
WEIGHTS_SUFFIXES = (".safetensors", ".gguf", ".pt", ".pth", ".ckpt", ".bin", ".h5", ".npz", ".onnx")
WEIGHTS_MIN_BYTES = 50 * 1024 * 1024
ARCHIVE_SUFFIXES = (".whl", ".zip", ".jar", ".tar", ".tar.gz", ".tgz")
ARCHIVE_MAX_BYTES = 1024 * 1024 * 1024  # a zip is read whole into memory to be opened
MAX_DEPTH = 3  # layer tar, then archives inside it
REPOSITORY = "talaria-works/tts-trial-images"
RULE_FIELDS = 4  # <kind> <scope> <name> <regex>
USAGE_EXIT = 2
CHUNK = 1 << 20
OVERLAP = KEY_WINDOW  # longer than any match, so a match split across two chunks is still found whole
TAR_MAGIC_OFFSET = 257
GZIP_MAGIC = b"\x1f\x8b"
GZIP_DEFLATE = GZIP_MAGIC + b"\x08"  # gzip's magic and its one compression method
BZIP2_MAGIC = b"BZh"  # then the block size, a digit, and a block's (or the end of stream's) magic
BZIP2_BLOCKS = (b"\x31\x41\x59\x26\x53\x59", b"\x17\x72\x45\x38\x50\x90")
XZ_MAGIC = b"\xfd7zXZ\x00"
UNREADABLE = "compressed data that would not decompress"  # a finding: what it holds was not read
CUT = "compressed data past the scan's cap"  # a finding: what follows DECOMPRESSED_MAX_BYTES was not read
DECOMPRESSED_MAX_BYTES = 256 * 1024 * 1024  # a compressed file that isn't a tar is read this far (a bomb stops here)
UTF16_BOMS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
UTF16_SNIFF = 512  # bytes looked at to tell UTF-16 without a BOM
UTF16_MIN_UNITS = 4  # code units needed to call a file UTF-16 without a BOM
UTF16_TEXT = frozenset(b"\t\n\r" + bytes(range(0x20, 0x7F)))


class Reader(Protocol):
    """Anything scan_stream reads: read(size) gives at most size bytes, b"" at the end."""

    def read(self, size: int = -1, /) -> bytes:
        """Up to size bytes."""
        ...


@dataclass(frozen=True)
class Scope:
    """Which patterns read a file's bytes.

    private: whether the private rules do. owned: in an image layer, the only paths whose files they read. layers: the
    owned paths to give each tar inside this one (docker save's layers).
    """

    private: bool = True
    owned: tuple[str, ...] | None = None
    layers: tuple[str, ...] | None = None


class ScanError(Exception):
    """A scan that can't be run as asked (exit 2)."""


@dataclass(frozen=True)
class Finding:
    """One match: where it was (every match masked) and which pattern."""

    where: str
    kind: str

    def __str__(self) -> str:
        """One line for a public log."""
        return f"{self.where}: {self.kind}"


def private_patterns() -> str:
    """The private patterns' text: SCAN_PATTERNS, else SCAN_PATTERNS_FILE, else the user's config file, else ""."""
    text = os.environ.get("SCAN_PATTERNS", "")
    if text.strip():
        return text
    named = os.environ.get("SCAN_PATTERNS_FILE", "")
    config = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    path = Path(named) if named else config / "hk" / "public-repo-guard.patterns"
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def load_private(text: str) -> bool:
    """Add this repository's guard rules in text as patterns, each "private rule <id>"; False if there are none."""
    added = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(None, RULE_FIELDS - 1)
        if len(fields) != RULE_FIELDS or fields[0] not in {"text", "path"}:
            msg = "a private rule is not <kind> <scope> <name> <regex>"
            raise ValueError(msg)
        _, scope, name, expr = fields
        if scope in {"*", REPOSITORY}:
            kind = private_kind(name)
            PATTERNS[kind] = re.compile(expr.encode(), re.IGNORECASE)
            if "/" in expr or "\\\\" in expr:
                PATH_RULES.add(kind)
            # a (?#...) comment may hold any character, an alternation's bar too: such a rule is always searched
            literals = [None] if "(?#" in expr else [_branch_literal(branch) for branch in rule_branches(expr)]
            PREFILTERS[kind] = None if None in literals else [lit for lit in literals if lit]
            added = True
    return added


def private_kind(name: str) -> str:
    """A private rule's kind in findings: an id from its name's hash, as the names are private too."""
    return "private rule " + hashlib.sha256(name.encode()).hexdigest()[:8]


def rule_branches(expr: str) -> list[str]:
    """A regex's top-level alternatives (a|b|c), split outside groups, classes and escapes."""
    branches: list[str] = []
    depth, start, i, in_class, class_start = 0, 0, 0, False, -1
    while i < len(expr):
        c = expr[i]
        if c == "\\":
            i += 1
        elif in_class:
            in_class = c != "]" or i == class_start
        elif c == "[":
            in_class = True
            class_start = i + 2 if expr.startswith("[^", i) else i + 1  # a "]" here is a literal
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            branches.append(expr[start:i])
            start = i + 1
        i += 1
    return [*branches, expr[start:]]


def _branch_literal(branch: str) -> bytes | None:
    """required_literal, or None when the split went wrong and the branch is not a regex of its own."""
    try:
        re.compile(branch)
    except re.error:
        return None
    return required_literal(branch)


def required_literal(branch: str) -> bytes | None:
    """The literal every match of a regex branch starts with (lowercased, a leading word boundary skipped), or None.

    A rule matched case-insensitively and starting with a letter makes re try every byte, about 15 times slower than
    a substring search; scanning only data whose lowercased text holds this literal keeps a 30 GB image scan short.
    """
    text = branch.removeprefix("\\b")
    out: list[str] = []
    i = 0
    while i < len(text) and not text.startswith("(?", i):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and not text[i + 1].isalnum():
            char, step = text[i + 1], 2
        elif c == "\\" or c in ".^$*+?{}[]|()":
            break
        else:
            char, step = c, 1
        after = text[i + step : i + step + 1]
        if after and after in "*?{":
            break
        out.append(char)
        if after == "+":
            break
        i += step
    literal = "".join(out)
    # ASCII-only lowercasing, as bytes.lower() lowercases the data
    return literal.encode().lower() if len(literal) >= MIN_LITERAL else None


def known_public(text: str) -> frozenset[str]:
    """The SHA-256 hex digests in a known-public list: "<sha256> <token kind>: <upstream file URL> <what it is>"."""
    digests: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        digest, _, rest = line.partition(" ")
        kind, _, source = rest.partition(": ")
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or kind not in LISTABLE or not source.startswith("https://"):
            msg = "a known-public line is not <sha256> <token kind>: <upstream file URL> <what it is>"
            raise ValueError(msg)
        digests.add(digest)
    return frozenset(digests)


KNOWN_PUBLIC = (
    known_public(KNOWN_PUBLIC_FILE.read_text(encoding="utf-8")) if KNOWN_PUBLIC_FILE.is_file() else frozenset()
)


def _key_text(after: bytes) -> bytes:
    r"""A header's remainder up to its END line or KEY_WINDOW, unescaped.

    JSON's \/ and \uXXXX become their characters, and <br> and every line break and tab, real or escaped, a real line
    break or a space.
    """
    end = after.find(b"-----END", 0, KEY_WINDOW)
    text = after[: end if end >= 0 else KEY_WINDOW].replace(b"\\/", b"/")
    text = KEY_UNICODE.sub(lambda m: bytes([int(m[1], 16)]) if int(m[1], 16) < ASCII else b" ", text)
    return KEY_TAB.sub(b" ", KEY_BREAK.sub(b"\n", text))


def _key_body(after: bytes) -> int:
    """How many base64 characters of key body follow a header (its remainder after the header).

    Line by line: a line's base64 runs of KEY_RUN or more characters with a digit, + or / in them (not an identifier)
    count, whatever surrounds them (indentation, quotes, a label or log prefix, a patch's or a list's mark, string
    concatenation, a key squashed onto one line), when they are two thirds of the line's letters and digits and the line
    has no ellipsis (a documentation example's truncated key).
    Blank, punctuation-only and prefix-only lines ("INFO: ", a timestamp) and PEM header lines (Proc-Type, DEK-Info
    and RFC 1421's others) are passed over; the body ends at the first other line without such a run.
    """
    count = letters = 0
    for line in _key_text(after).split(b"\n"):
        runs = KEY_RUN_RE.findall(line)
        # a line with a run holding a digit, + or / is base64, not identifiers: all its runs count
        body = sum(len(run) for run in runs) if any(KEY_MIXED.search(run) for run in runs) else 0
        if body and body * 3 > len(KEY_ALNUM.findall(line)) * 2 and not KEY_ELLIPSIS.search(line):
            count += body + letters
            letters = 0
        elif runs and KEY_RUN_RE.fullmatch(line.strip(b" \t\"',;+>#|-")):
            # a body line that happens to have no digit, + or /: it counts once a line with one shows this is a body
            letters += sum(len(run) for run in runs)
        elif KEY_PEM_HEADER.search(line) is None and KEY_WORDS.search(KEY_LABEL.sub(b"", line)):
            break
    return count + letters if count else 0


def _has_private_key(data: bytes) -> bool:
    """A private key header followed by at least KEY_MIN_BASE64 characters of key body."""
    return any(
        _key_body(data[m.end() : m.end() + KEY_WINDOW]) >= KEY_MIN_BASE64
        for m in PATTERNS["private key"].finditer(data)
    )


def _token_starts(data: bytes, start: int) -> bool:
    """Whether a token match at start begins a token: not the end of a longer word, unless an escape ends that word."""
    if not start or WORD.fullmatch(data, start - 1, start) is None:
        return True
    return TOKEN_LEAD.search(data, max(0, start - 6), start) is not None


def _kinds(data: bytes, *, elf: bool = False, binary: bool = False, private: bool = True) -> set[str]:
    """The pattern kinds data matches; private=False (content outside an image's owned paths) skips the private rules.

    elf (a compiled file) skips the private key check; binary (see is_binary) skips the private rules that aren't paths.
    Personal paths, path rules and tokens are searched in every file.
    """
    found: set[str] = set()
    lowered = data.lower() if PREFILTERS else b""
    for kind, pattern in PATTERNS.items():
        literals = PREFILTERS.get(kind)
        if literals is not None and not any(literal in lowered for literal in literals):
            continue
        if kind.startswith("private rule ") and (not private or (binary and kind not in PATH_RULES)):
            continue  # the guard's rules are for text: in binary data short names and IP shapes occur by chance
        if kind == "private key":
            hit = not elf and _has_private_key(data)
        elif kind in CREDENTIALS:
            hit = any(
                _token_starts(data, m.start()) and hashlib.sha256(m.group()).hexdigest() not in KNOWN_PUBLIC
                for m in pattern.finditer(data)
            )
        else:
            hit = pattern.search(data) is not None
        if hit:
            found.add(kind)
    return found


def mask(where: str) -> str:
    """Return where with every pattern's matches replaced by [kind]."""
    data = where.encode("utf-8", "surrogateescape")
    for kind, pattern in PATTERNS.items():
        data = pattern.sub(f"[{kind}]".encode(), data)
    return data.decode("utf-8", "replace")


def scan_bytes(where: str, data: bytes) -> list[Finding]:
    """One finding per pattern that matches data."""
    found = _kinds(data)
    return [Finding(mask(where), kind) for kind in PATTERNS if kind in found]


def utf16_encoding(head: bytes) -> str | None:
    """The codec of a file that starts as UTF-16 text (a BOM, or NULs alternating with ASCII text), else None."""
    if head.startswith(UTF16_BOMS):
        return "utf-16"  # the decoder reads the BOM for the byte order
    units = len(head[:UTF16_SNIFF]) // 2
    if units < UTF16_MIN_UNITS:
        return None
    pairs = [(head[2 * i], head[2 * i + 1]) for i in range(units)]
    if sum(low in UTF16_TEXT and high == 0 for low, high in pairs) * 4 >= units * 3:
        return "utf-16-le"
    if sum(high == 0 and low in UTF16_TEXT for high, low in pairs) * 4 >= units * 3:
        return "utf-16-be"
    return None


def is_binary(head: bytes) -> bool:
    """Whether a file starting with head is binary: a NUL byte in its first BINARY_SNIFF bytes, as git decides."""
    return b"\0" in head[:BINARY_SNIFF]


def _read_full(stream: Reader, size: int) -> bytes:
    """Up to size bytes, fewer only at the end of the stream (a gzip stream's read can stop short)."""
    data = stream.read(size)
    while len(data) < size and (more := stream.read(size - len(data))):
        data += more
    return data


def scan_stream(
    where: str, stream: Reader, *, elf: bool = False, private: bool = True, sniff: bool = False
) -> list[Finding]:
    """scan_bytes over a stream, a chunk at a time with the end of the chunk before; each pattern reported once.

    sniff (an image's file, never a repository scan) lets the first chunk tell a binary file (CHUNK is larger than
    BINARY_SNIFF). When the first chunk shows UTF-16 text, the text is also decoded and read by every pattern.
    """
    found: set[str] = set()
    tail = text_tail = b""
    binary: bool | None = None
    decoder: codecs.IncrementalDecoder | None = None
    while chunk := _read_full(stream, CHUNK):
        if binary is None:
            binary = sniff and is_binary(chunk)
            encoding = utf16_encoding(chunk)
            if encoding is not None:
                decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
        window = tail + chunk
        found.update(_kinds(window, elf=elf, binary=binary, private=private))
        tail = window[-OVERLAP:]
        if decoder is not None:
            text = text_tail + decoder.decode(chunk).encode("utf-8", "surrogatepass")
            found.update(_kinds(text, private=private))
            text_tail = text[-OVERLAP:]
    return [Finding(mask(where), kind) for kind in PATTERNS if kind in found]


def _is_tar(head: bytes) -> bool:
    return head[TAR_MAGIC_OFFSET : TAR_MAGIC_OFFSET + 5] == b"ustar"


def _peek(handle: IO[bytes]) -> tuple[bytes, IO[bytes]]:
    """The first 512 bytes of a stream without consuming them, and the stream to read from."""
    if isinstance(handle, (io.BufferedReader, gzip.GzipFile, zipfile.ZipExtFile)):
        return handle.peek(512)[:512], handle
    data = handle.read()
    return data[:512], io.BytesIO(data)


def is_elf(head: bytes) -> bool:
    """Whether a file's first bytes are a valid ELF header, not merely the magic followed by anything."""
    if len(head) < ELF_HEADER or not head.startswith(ELF_MAGIC):
        return False
    elf_class, data, version = head[4], head[5], head[6]
    if elf_class not in {1, 2} or data not in {1, 2} or version != 1:
        return False
    order = "little" if data == 1 else "big"
    e_type = int.from_bytes(head[16:18], order)
    ehsize_at = 40 if elf_class == 1 else 52
    e_ehsize = int.from_bytes(head[ehsize_at : ehsize_at + 2], order)
    return 1 <= e_type <= ELF_TYPES and e_ehsize == (52 if elf_class == 1 else 64)


def scan_member(where: str, size: int, handle: IO[bytes], depth: int, scope: Scope | None = None) -> Iterator[Finding]:
    """A file's bytes; a tar, gzip or zip inside it is opened and scanned too, down to MAX_DEPTH (see Scope)."""
    scope = scope or Scope()
    lower = where.lower()
    if lower.endswith(WEIGHTS_SUFFIXES) and size >= WEIGHTS_MIN_BYTES:
        yield Finding(mask(where), "model weights")
    head, stream = _peek(handle)
    nested = depth < MAX_DEPTH
    opener = _opener(head)
    if nested and opener is not None:
        raw = _Tee(stream, private=scope.private)
        with cast("IO[bytes]", opener(raw, "rb")) as unpacked:
            found = list(_scan_compressed(where, unpacked, depth, scope))
        yield from found
        reported = {f.kind for f in found if f.where == mask(where)}
        raw_kinds = raw.finish() - reported
        yield from (Finding(mask(where), kind) for kind in PATTERNS if kind in raw_kinds)
    elif nested and _is_tar(head):
        yield from scan_tar(stream, f"{where}!", depth + 1, scope)
    elif nested and head.startswith(b"PK") and lower.endswith(ARCHIVE_SUFFIXES) and size <= ARCHIVE_MAX_BYTES:
        with zipfile.ZipFile(io.BytesIO(stream.read())) as archive:
            for info in archive.infolist():
                if not info.is_dir():
                    with archive.open(info) as member:
                        inner = Scope(private=scope.private)
                        yield from scan_member(f"{where}!/{info.filename}", info.file_size, member, depth + 1, inner)
    else:
        yield from scan_stream(where, stream, elf=is_elf(head), private=scope.private, sniff=True)


def _opener(head: bytes) -> Callable[..., object] | None:
    """How to open a gzip, bzip2 or xz file as a decompressed stream, told by its first bytes; else None."""
    if head.startswith(GZIP_DEFLATE):
        return gzip.open
    if head.startswith(BZIP2_MAGIC) and head[3:4].isdigit() and head[4:10] in BZIP2_BLOCKS:
        return bz2.open
    if head.startswith(XZ_MAGIC):
        return lzma.open
    return None


class _Tee:
    """A compressed file's own bytes, read by the patterns as the decompressor reads them (as an image's file).

    A gzip header's name and comment, and data after a bzip2 or xz stream (which their readers skip), are read this way.
    """

    def __init__(self, stream: Reader, *, private: bool) -> None:
        self.stream, self.private = stream, private
        self.buf = self.tail = b""
        self.binary: bool | None = None
        self.found: set[str] = set()

    def read(self, size: int = -1, /) -> bytes:
        data = self.stream.read(size)
        self.buf += data
        if len(self.buf) >= CHUNK:
            self._flush()
        return data

    def _flush(self) -> None:
        if not self.buf:
            return
        if self.binary is None:
            self.binary = is_binary(self.buf)
        window = self.tail + self.buf
        self.found |= _kinds(window, binary=self.binary, private=self.private)
        self.tail, self.buf = window[-OVERLAP:], b""

    def finish(self) -> set[str]:
        """Read whatever the decompressor left (a trailer, or all past the cap) and return the kinds found."""
        while more := self.read(CHUNK):
            del more
        self._flush()
        return self.found


class _Prefixed:
    """head, then the rest of stream: bytes read ahead put back."""

    def __init__(self, head: bytes, stream: Reader) -> None:
        self.head, self.stream = head, stream

    def read(self, size: int = -1, /) -> bytes:
        if not self.head:
            return self.stream.read(size)
        if size < 0:
            data, self.head = self.head + self.stream.read(), b""
            return data
        data, self.head = self.head[:size], self.head[size:]
        return data


class _Capped:
    """A stream read only to limit bytes; cut says there was more."""

    def __init__(self, stream: Reader, limit: int) -> None:
        self.stream, self.left, self.cut = stream, limit, False

    def read(self, size: int = -1, /) -> bytes:
        if self.left <= 0:
            self.cut = self.cut or bool(self.stream.read(1))
            return b""
        data = self.stream.read(self.left if size < 0 else min(size, self.left))
        self.left -= len(data)
        return data


def _scan_compressed(where: str, unpacked: IO[bytes], depth: int, scope: Scope) -> Iterator[Finding]:
    """A gzip, bzip2 or xz file: a tar inside is opened, anything else read to DECOMPRESSED_MAX_BYTES.

    The decompressed bytes are read as an image's file. One cut at the cap (CUT), or that won't decompress (UNREADABLE),
    is a finding, as the rest of it was never read.
    """
    try:
        head = _read_full(unpacked, 512)  # a peek can stop short (at a gzip member's end), so read it whole
        body = _Prefixed(head, unpacked)
        if _is_tar(head):
            yield from scan_tar(cast("IO[bytes]", body), f"{where}!", depth + 1, scope)
            return
        capped = _Capped(body, DECOMPRESSED_MAX_BYTES)
        yield from scan_stream(where, capped, private=scope.private, sniff=True)
    except (OSError, EOFError, zlib.error, lzma.LZMAError, tarfile.TarError):
        yield Finding(mask(where), UNREADABLE)
        return
    if capped.cut:
        yield Finding(mask(where), CUT)


def is_owned(path: str, owned: tuple[str, ...]) -> bool:
    """Whether an absolute path is one of the owned paths or inside one."""
    return any(path.rstrip("/") == root.rstrip("/") or path.startswith(root.rstrip("/") + "/") for root in owned)


def scan_tar(
    stream: IO[bytes] | gzip.GzipFile, prefix: str = "", depth: int = 0, scope: Scope | None = None
) -> Iterator[Finding]:
    """Every member's name, link target and bytes in a tar stream; a member that is itself a tar is opened too.

    Names and link targets meet every pattern. A member's bytes meet the private rules when scope.private, and, in a
    tar with owned paths (an image layer), only when the member is in one.
    """
    scope = scope or Scope()
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for member in archive:
            rel = "/" + member.name.removeprefix("./").lstrip("/")
            where = prefix + rel
            yield from scan_bytes(f"{where} (name)", where.encode("utf-8", "surrogateescape"))
            if member.issym() or member.islnk():
                yield from scan_bytes(f"{where} (link)", member.linkname.encode("utf-8", "surrogateescape"))
            elif member.isfile():
                handle = archive.extractfile(member)
                if handle is not None:
                    private = scope.private and (scope.owned is None or is_owned(rel, scope.owned))
                    yield from scan_member(
                        where, member.size, handle, depth, Scope(private=private, owned=scope.layers)
                    )


def owned_paths(labels: dict[str, str] | None) -> tuple[str, ...]:
    """An image's owned paths, from its OWNED_LABEL: absolute paths, at least one; anything else is an error."""
    paths = tuple((labels or {}).get(OWNED_LABEL, "").split())
    if not paths or not all(path.startswith("/") for path in paths):
        msg = f"the image has no {OWNED_LABEL} label of absolute paths (its model.hcl declares them)"
        raise ScanError(msg)
    return paths


def scan_image(image: str) -> list[Finding]:
    """Every layer of a local image as docker save writes it (lower layers' deleted files too), with its config.

    The private rules read the config, the history, every name, and the files in the image's owned paths
    (OWNED_LABEL): what the owner controls. A third-party package pinned by its digest or hash can't hold the
    owner's data. Every other pattern reads every file.
    """
    inspect = ["docker", "image", "inspect", "--format", "{{json .Config.Labels}}", image]
    labels = cast("dict[str, str] | None", json.loads(subprocess.run(inspect, capture_output=True, check=True).stdout))
    owned = owned_paths(labels)
    with subprocess.Popen(["docker", "image", "save", image], stdout=subprocess.PIPE) as save:
        if save.stdout is None:
            msg = "docker image save gave no stream"
            raise RuntimeError(msg)
        findings = list(scan_tar(save.stdout, image, 0, Scope(layers=owned)))
    if save.returncode != 0:
        msg = f"docker image save {image}: exit {save.returncode}"
        raise RuntimeError(msg)
    return findings


def _git(args: Sequence[str]) -> bytes:
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


def scan_paths(paths: Sequence[str], *, staged: bool) -> list[Finding]:
    """Each path's name and content: the staged content (git's index), or the file in the working tree."""
    findings: list[Finding] = []
    for path in paths:
        findings += scan_bytes(f"{path} (name)", path.encode("utf-8", "surrogateescape"))
        if staged:
            findings += scan_stream(path, io.BytesIO(_git(["show", f":{path}"])))
        elif Path(path).is_file():
            with Path(path).open("rb") as handle:
                findings += scan_stream(path, handle)
    return findings


def _names(output: bytes) -> list[str]:
    return [p.decode("utf-8", "surrogateescape") for p in output.split(b"\0") if p]


def scan_log(args: Sequence[str], where: str) -> list[Finding]:
    """Read git log's messages and patches (never its author lines) for the given revisions."""
    log = _git(["log", "--no-color", "--format=commit %h%n%B", "-p", *args])
    return scan_stream(where, io.BytesIO(log))


def _findings(mode: str, image: str) -> list[Finding]:
    """The findings of one scan mode."""
    if mode == "image":
        return scan_image(image)
    if mode == "staged":
        staged = _git(["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"])
        return scan_paths(_names(staged), staged=True)
    if mode == "push":
        return scan_log(["HEAD", "--not", "--remotes"], "unpushed commits")
    if mode == "tree":
        return scan_paths(_names(_git(["ls-files", "-z"])), staged=False)
    return scan_log(["--all"], "history")


def main(argv: Sequence[str] | None = None) -> int:
    """Run one scan; print each finding, masked; exit 1 on any."""
    parser = argparse.ArgumentParser(prog="python -m tools.scan", description=__doc__.splitlines()[0])
    require_help = "fail when there are no private patterns"
    parser.add_argument("--require-private", action="store_true", help=require_help)
    # the flag after the mode too (image IMAGE --require-private): SUPPRESS keeps the value given before it otherwise
    after = argparse.ArgumentParser(add_help=False)
    after.add_argument("--require-private", action="store_true", default=argparse.SUPPRESS, help=require_help)
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("image", parents=[after]).add_argument("image")
    for mode in ("staged", "push", "tree", "history"):
        sub.add_parser(mode, parents=[after])
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return USAGE_EXIT
    mode: str = args.mode
    require = bool(args.require_private) or mode in {"staged", "push"}
    if not load_private(private_patterns()):
        if require:
            sys.stderr.write("scan: no private patterns (SCAN_PATTERNS, SCAN_PATTERNS_FILE or the config file)\n")
            return USAGE_EXIT
        sys.stderr.write("scan: no private patterns: the public patterns only\n")
    try:
        findings = _findings(mode, getattr(args, "image", ""))
    except ScanError as e:
        sys.stderr.write(f"scan: {e}\n")
        return USAGE_EXIT
    for finding in findings:
        sys.stdout.write(f"{finding}\n")
    sys.stdout.write(f"scan {mode}: {'clean' if not findings else f'{len(findings)} findings'}\n")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
