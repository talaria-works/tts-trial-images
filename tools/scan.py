"""Privacy scan: what may never be in this public repository or in its images.

Each finding names only the pattern's kind and where it was, with every match masked in that location: the logs of a
public repository are public, so no finding prints the text it found.

Patterns: PATTERNS below (tokens, keys, Windows user paths, agent scratch folders), and the private patterns, which a
public file must not spell out. Those are the owner's public-repo-guard rules (homelab keeps the list): one rule a line,
"<kind> <scope> <name> <regex>" (kind text or path; scope * or owner/repo; blank lines and # comments skipped), matched
case-insensitively; this repository takes the rules whose scope is * or REPOSITORY. They come from the env SCAN_PATTERNS
(CI, a repository secret), else the file SCAN_PATTERNS_FILE names, else $XDG_CONFIG_HOME/hk/public-repo-guard.patterns.
Model weights (a weights extension over WEIGHTS_MIN_BYTES) are findings too: the images never carry weights.

The credential patterns (CREDENTIALS) have the shape of a real secret, not of code that handles one: a private key needs
KEY_MIN_BASE64 characters of key body after its header however the key is wrapped, quoted, escaped or indented (see
_key_body), and AWS's documented example keys (ending EXAMPLE) are not keys. They skip compiled ELF files, whose
libraries carry their own published self-test keys (GnuTLS, libssh); every other pattern still reads them. A credential
that upstream publishes on purpose (a public CI sandbox's token) is listed in KNOWN_PUBLIC by the SHA-256 of the matched
text, never the text, with where it comes from; only a credential kind can be listed there.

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
import gzip
import hashlib
import io
import os
import re
import subprocess
import sys
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import IO, TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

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
CREDENTIALS = frozenset({"GitHub token", "Hugging Face token", "AWS key", "private key"})
# Tokens are specific enough to list one by its hash; a private key's match (header and first body characters) is shared
# by every key of its kind (every unencrypted OpenSSH key begins alike), so a key can never be listed.
LISTABLE = CREDENTIALS - {"private key"}
KNOWN_PUBLIC_FILE = Path(__file__).with_name("known-public.txt")
ELF_MAGIC = b"\x7fELF"
WORD = re.compile(rb"\w")
# Before a token, these end the word before it as a space would: an escaped line break or tab, and a URL-encoded "=".
TOKEN_LEADS = (b"\\n", b"\\r", b"\\t", b"%3D", b"%3d")
KEY_WINDOW = 4096  # how far past a key's header its body is looked for
KEY_MIN_BASE64 = 64  # base64 characters of body that make a header a key
# every line break in a key's text, real or escaped ("\n", "\r\n" in a string literal or JSON)
KEY_BREAK = re.compile(rb"\\r\\n|\\n|\\r|\r\n|\r")
KEY_METADATA = re.compile(rb"[A-Za-z][A-Za-z-]*: ")  # an encrypted key's Proc-Type and DEK-Info lines
BASE64 = re.compile(rb"[A-Za-z0-9+/=]+")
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
    """Add this repository's guard rules in text as patterns, each named "private <name>"; False if there are none."""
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
            PATTERNS[f"private {name}"] = re.compile(expr.encode(), re.IGNORECASE)
            added = True
    return added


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


def _key_body(after: bytes) -> int:
    """How many base64 characters of key body begin a header's remainder (up to its END line or KEY_WINDOW).

    Line by line, each line break real or escaped: a line loses its whitespace, quotes (and a bytes literal's b), a
    string's trailing comma or backslash, and a leading "-", ">" or "#" (a list, a quote, a comment; a patch's "+" is
    base64 already); metadata lines and blank lines are passed over. The body ends at the first other line that is not
    all base64.
    """
    end = after.find(b"-----END", 0, KEY_WINDOW)
    text = KEY_BREAK.sub(b"\n", after[: end if end >= 0 else KEY_WINDOW])
    count = 0
    for raw in text.split(b"\n"):
        line = raw.strip()
        if line[:2] in {b"b'", b'b"'}:
            line = line[1:]
        line = line.strip(b"\"' \t").rstrip(b",;\\").strip(b"\"' \t")
        if line[:1] in {b"+", b"-", b">", b"#"} and not BASE64.fullmatch(line):
            line = line[1:].strip(b"\"' \t")
        if not line or KEY_METADATA.match(line):
            continue
        if not BASE64.fullmatch(line):
            break
        count += len(line)
    return count


def _has_private_key(data: bytes) -> bool:
    """A private key header followed by at least KEY_MIN_BASE64 characters of key body."""
    return any(
        _key_body(data[m.end() : m.end() + KEY_WINDOW]) >= KEY_MIN_BASE64
        for m in PATTERNS["private key"].finditer(data)
    )


def _token_starts(data: bytes, start: int) -> bool:
    """Whether a token match at start begins a token: not the end of a longer word, unless an escape ends that word."""
    return not (start and WORD.fullmatch(data, start - 1, start)) or data[:start].endswith(TOKEN_LEADS)


def _kinds(data: bytes, *, binary: bool = False) -> set[str]:
    """The pattern kinds data matches; a private key in a compiled file and a known-public token are skipped."""
    found: set[str] = set()
    for kind, pattern in PATTERNS.items():
        if kind == "private key":
            hit = not binary and _has_private_key(data)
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


def scan_stream(where: str, stream: IO[bytes], *, binary: bool = False) -> list[Finding]:
    """scan_bytes over a stream, a chunk at a time with the end of the chunk before; each pattern reported once."""
    found: set[str] = set()
    tail = b""
    while chunk := stream.read(CHUNK):
        window = tail + chunk
        found.update(_kinds(window, binary=binary))
        tail = window[-OVERLAP:]
    return [Finding(mask(where), kind) for kind in PATTERNS if kind in found]


def _is_tar(head: bytes) -> bool:
    return head[TAR_MAGIC_OFFSET : TAR_MAGIC_OFFSET + 5] == b"ustar"


def _peek(handle: IO[bytes]) -> tuple[bytes, IO[bytes]]:
    """The first 512 bytes of a stream without consuming them, and the stream to read from."""
    if isinstance(handle, (io.BufferedReader, gzip.GzipFile, zipfile.ZipExtFile)):
        return handle.peek(512)[:512], handle
    data = handle.read()
    return data[:512], io.BytesIO(data)


def scan_member(where: str, size: int, handle: IO[bytes], depth: int) -> Iterator[Finding]:
    """A file's bytes; a tar, gzip or zip inside it is opened and scanned too, down to MAX_DEPTH."""
    lower = where.lower()
    if lower.endswith(WEIGHTS_SUFFIXES) and size >= WEIGHTS_MIN_BYTES:
        yield Finding(mask(where), "model weights")
    head, stream = _peek(handle)
    nested = depth < MAX_DEPTH
    if nested and head.startswith(GZIP_MAGIC) and lower.endswith((".tar.gz", ".tgz")):
        with gzip.GzipFile(fileobj=stream) as unzipped:
            yield from scan_tar(unzipped, f"{where}!", depth + 1)
    elif nested and _is_tar(head):
        yield from scan_tar(stream, f"{where}!", depth + 1)
    elif nested and head.startswith(b"PK") and lower.endswith(ARCHIVE_SUFFIXES) and size <= ARCHIVE_MAX_BYTES:
        with zipfile.ZipFile(io.BytesIO(stream.read())) as archive:
            for info in archive.infolist():
                if not info.is_dir():
                    with archive.open(info) as member:
                        yield from scan_member(f"{where}!/{info.filename}", info.file_size, member, depth + 1)
    else:
        yield from scan_stream(where, stream, binary=head.startswith(ELF_MAGIC))


def scan_tar(stream: IO[bytes] | gzip.GzipFile, prefix: str = "", depth: int = 0) -> Iterator[Finding]:
    """Every member's name, link target and bytes in a tar stream; a member that is itself a tar is opened too."""
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for member in archive:
            where = prefix + "/" + member.name.removeprefix("./")
            yield from scan_bytes(f"{where} (name)", where.encode("utf-8", "surrogateescape"))
            if member.issym() or member.islnk():
                yield from scan_bytes(f"{where} (link)", member.linkname.encode("utf-8", "surrogateescape"))
            elif member.isfile():
                handle = archive.extractfile(member)
                if handle is not None:
                    yield from scan_member(where, member.size, handle, depth)


def scan_image(image: str) -> list[Finding]:
    """Every layer of a local image as docker save writes it (lower layers' deleted files too), with its config."""
    with subprocess.Popen(["docker", "image", "save", image], stdout=subprocess.PIPE) as save:
        if save.stdout is None:
            msg = "docker image save gave no stream"
            raise RuntimeError(msg)
        findings = list(scan_tar(save.stdout, image))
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


def main(argv: Sequence[str] | None = None) -> int:
    """Run one scan; print each finding, masked; exit 1 on any."""
    parser = argparse.ArgumentParser(prog="python -m tools.scan", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("image").add_argument("image")
    for mode in ("staged", "push", "tree", "history"):
        sub.add_parser(mode)
    parser.add_argument("--require-private", action="store_true", help="fail when there are no private patterns")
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
    if mode == "image":
        findings = scan_image(args.image)
    elif mode == "staged":
        staged = _git(["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"])
        findings = scan_paths(_names(staged), staged=True)
    elif mode == "push":
        findings = scan_log(["HEAD", "--not", "--remotes"], "unpushed commits")
    elif mode == "tree":
        findings = scan_paths(_names(_git(["ls-files", "-z"])), staged=False)
    else:
        findings = scan_log(["--all"], "history")
    for finding in findings:
        sys.stdout.write(f"{finding}\n")
    sys.stdout.write(f"scan {mode}: {'clean' if not findings else f'{len(findings)} findings'}\n")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
