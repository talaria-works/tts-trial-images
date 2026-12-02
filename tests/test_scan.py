"""tools.scan: patterns, masking, layers, archives, weights, and the git modes the hooks run."""

from __future__ import annotations

import bz2
import codecs
import gzip
import hashlib
import io
import json
import lzma
import subprocess
import tarfile
import zipfile
import zlib
from typing import TYPE_CHECKING

import pytest

from tools import scan

if TYPE_CHECKING:
    from pathlib import Path

HOME = scan.private_kind("home")  # the kinds PRIVATE's rules report
HOST = scan.private_kind("host")
BEGIN = b"-----BEGIN "  # kept apart from "PRIVATE KEY" so that gitleaks reads no key here

# Stand-ins for the owner's private values, which no file here may spell out.
PRIVATE = (
    "# kind scope name regex\n"
    "text * home /home/owner-x\n"
    "path talaria-works/tts-trial-images host \\bnas\\.example-home\\.lan\\b\n"
    "text someone/else other \\bnot-ours\\b\n"
)


@pytest.fixture(autouse=True)
def _patterns(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Each test starts from the public patterns and no private source, and then loads its own."""
    monkeypatch.setattr(scan, "PATTERNS", dict(scan.PATTERNS))
    monkeypatch.setattr(scan, "PREFILTERS", {})
    monkeypatch.delenv("SCAN_PATTERNS", raising=False)
    monkeypatch.delenv("SCAN_PATTERNS_FILE", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "no-config"))


def _tar(files: dict[str, bytes], links: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            archive.addfile(info)
    return buf.getvalue()


def _found(data: bytes) -> list[str]:
    return [str(f) for f in scan.scan_tar(io.BytesIO(data))]


def test_a_clean_image_has_no_findings() -> None:
    files = {
        "usr/bin/tool": b"\x7fELF\x00\x01/usr/lib/x86_64-linux-gnu/libc.so.6",
        "opt/folivox/src/folivox/voices/catalog.json": b'{"en-peter-yearsley": {"source": "librivox.org"}}',
    }
    assert _found(_tar(files)) == []


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (b"copied from /mnt/c/" + b"Users/someone/Downloads/menu.docx", "personal path"),
        (b"scratch at /home/x/.local/share/claude-" + b"scratch/abc", "scratch path"),
        (b"token=ghp_" + b"a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", "GitHub token"),
        (b"HF_TOKEN=hf_" + b"AbCdEfGhIjKlMnOpQrStUvWxYz01234567", "Hugging Face token"),
        (b"key_id = 'AKIA" + b"Q3EGRIYBTPZ5WLKM'", "AWS key"),
    ],
)
def test_each_pattern_is_found_and_only_its_kind_is_printed(data: bytes, kind: str) -> None:
    assert _found(_tar({"etc/leak.txt": b"x\n" + data + b"\ny"})) == [f"/etc/leak.txt: {kind}"]


def test_a_private_match_in_a_name_is_masked() -> None:
    scan.load_private(PRIVATE)
    out = _found(_tar({"home/owner-x/notes.txt": b"clean"}, links={"opt/link": "/home/owner-x/x"}))
    assert out == [f"[{HOME}]/notes.txt (name): {HOME}", f"/opt/link (link): {HOME}"]
    assert all("owner-x" not in line for line in out)


def test_private_patterns_load_from_the_config_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "cfg" / "hk" / "public-repo-guard.patterns"
    config.parent.mkdir(parents=True)
    config.write_text(PRIVATE)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    assert scan.load_private(scan.private_patterns())
    assert [f.kind for f in scan.scan_bytes("/f", b"mounted at NAS.example-home.lan")] == [HOST]
    assert scan.scan_bytes("/f", b"a not-ours rule for another repository") == []


def test_a_malformed_private_rule_is_refused() -> None:
    with pytest.raises(ValueError, match="not <kind> <scope> <name> <regex>"):
        scan.load_private("/home/owner-x\n")


def test_a_file_a_later_layer_deletes_is_still_found() -> None:
    lower = _tar({"opt/app/config.ini": b"root=/home/owner-x/app\n"})
    upper = _tar({"opt/app/.wh.config.ini": b""})
    saved = _tar({"blobs/sha256/aaaa": lower, "blobs/sha256/bbbb": upper, "index.json": b"{}"})
    scan.load_private(PRIVATE)
    assert _found(saved) == [f"/blobs/sha256/aaaa!/opt/app/config.ini: {HOME}"]


def test_archives_inside_a_layer_are_opened() -> None:
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w") as archive:
        archive.writestr("pkg/settings.py", "CACHE = '/mnt/c/" + "Users/someone/cache'\n")
    tgz = gzip.compress(_tar({"data/readme.txt": b"see /mnt/c/" + b"Users/someone"}))
    layer = _tar({"opt/wheels/pkg-1.0-py3-none-any.whl": zipped.getvalue(), "opt/src/data.tar.gz": tgz})
    assert _found(layer) == [
        "/opt/wheels/pkg-1.0-py3-none-any.whl!/pkg/settings.py: personal path",
        "/opt/src/data.tar.gz!/data/readme.txt: personal path",
    ]


def test_model_weights_are_a_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan, "WEIGHTS_MIN_BYTES", 64)
    layer = _tar({"models/tts.safetensors": b"\0" * 64, "models/small.gguf": b"\0" * 8, "lib/libx.so": b"\0" * 64})
    assert _found(layer) == ["/models/tts.safetensors: model weights"]


def test_a_match_split_across_two_chunks_is_found(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan, "CHUNK", 16)
    data = b"." * 10 + b"/mnt/c/" + b"Users/someone" + b"." * 40
    assert [str(f) for f in scan.scan_stream("/f", io.BytesIO(data))] == ["/f: personal path"]


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    (root / "README.md").write_text("clean\n")
    _commit(root, "base")
    return root


def _commit(root: Path, message: str) -> None:
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run(["git", *identity, "commit", "-qm", message], cwd=root, check=True)


def test_staged_needs_private_patterns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(_repo(tmp_path))
    assert scan.main(["staged"]) == scan.USAGE_EXIT


def test_staged_finds_a_private_value_in_a_staged_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    monkeypatch.setenv("SCAN_PATTERNS", PRIVATE)
    (root / "notes.md").write_text("built on nas.example-home.lan\n")
    subprocess.run(["git", "add", "notes.md"], cwd=root, check=True)
    assert scan.main(["staged"]) == 1
    (root / "notes.md").write_text("built on a rented box\n")
    subprocess.run(["git", "add", "notes.md"], cwd=root, check=True)
    assert scan.main(["staged"]) == 0


def test_push_and_history_read_commit_messages_and_patches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    monkeypatch.setenv("SCAN_PATTERNS", PRIVATE)
    assert scan.main(["push"]) == 0
    (root / "a.txt").write_text("ok\n")
    _commit(root, "copied from /home/owner-x/dev")
    assert scan.main(["push"]) == 1
    assert scan.main(["history"]) == 1


def test_main_rejects_a_bad_command_line() -> None:
    assert scan.main([]) == scan.USAGE_EXIT


@pytest.mark.parametrize(
    "data",
    [
        b'_SK_START = b"-----BEGIN OPENSSH ' + b'PRIVATE KEY-----"',
        b'"private_key": "-----BEGIN EC ' + b'PRIVATE KEY-----\\n<key bytes>\\n-----END EC PRIVATE KEY-----"',
        b'"PrivateKey": "-----BEGIN DSA ' + b'PRIVATE KEY-----<a very long private key string>"',
        b'"AccessKeyId": "AKIA' + b'IOSFODNN7EXAMPLE"',
        b"# the header comes first:\n#   -----BEGIN RSA " + b"PRIVATE KEY-----\n#   then the body",
        b"x_hf_" + b"AbCdEfGhIjKlMnOpQrStUvWxYz01234567",  # inside a longer word: not a token
        b"MYAKIA" + b"Q3EGRIYBTPZ5WLKM",
    ],
)
def test_code_that_handles_credentials_is_not_a_credential(data: bytes) -> None:
    assert _found(_tar({"usr/lib/python3/dist-packages/pkg/mod.py": data})) == []


def _elf(payload: bytes) -> bytes:
    """A valid ELF64 little-endian shared-object header, then payload."""
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = ident + (3).to_bytes(2, "little") + (0x3E).to_bytes(2, "little") + (1).to_bytes(4, "little")
    header += bytes(52 - len(header)) + (64).to_bytes(2, "little")
    return header + bytes(64 - len(header)) + payload


def test_a_compiled_file_skips_keys_and_non_path_private_rules() -> None:
    """ELF is told by a valid header, whatever the file is called; path rules still read it."""
    scan.load_private(PRIVATE)
    token = b"ghp_" + b"a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    files = {
        "usr/lib/libtls.so": _elf(_keygen("ed25519")),
        "usr/lib/libhost.so": _elf(b" nas.example-home.lan "),
        "opt/tool.txt": _elf(b" nas.example-home.lan "),  # ELF despite its name
        "usr/lib/libhome.so": _elf(b" /home/owner-x/src/build "),  # a path rule: compiled-in home paths are found
        "usr/bin/tool": _elf(b" " + token),
        "usr/bin/paths": _elf(b" /mnt/c/" + b"Users/x "),
    }
    assert sorted(_found(_tar(files))) == [
        "/usr/bin/paths: personal path",
        "/usr/bin/tool: GitHub token",
        f"/usr/lib/libhome.so: {HOME}",
    ]


def test_the_elf_magic_alone_is_not_elf() -> None:
    """A text file that starts with the ELF magic is read by every rule (no bypass by a 4-byte prefix)."""
    scan.load_private(PRIVATE)
    fake = b"\x7fELF then text: nas.example-home.lan\n" + _keygen("ed25519")
    assert sorted(_found(_tar({"opt/notes": fake}))) == sorted([f"/opt/notes: {HOST}", "/opt/notes: private key"])
    assert scan.is_elf(_elf(b""))
    assert not scan.is_elf(b"\x7fELF" + bytes(60))
    assert not scan.is_elf(_elf(b"")[:63])


# A FLAC stream's start (marker, then the STREAMINFO block header): NUL bytes from the fifth byte on
FLAC = b"fLaC\x00\x00\x00\x22\x10\x00\x10\x00" + bytes(range(256))


def test_a_binary_file_skips_only_the_non_path_private_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    """A NUL byte in the first 8,000 bytes (git's test) makes a file binary, in an owned path too.

    A binary file that isn't ELF still has its keys found.
    """
    monkeypatch.setattr(scan, "CHUNK", 2 * scan.BINARY_SNIFF)  # the long file below spans several chunks
    scan.load_private(PRIVATE)
    token = b"ghp_" + b"a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    files = {
        "opt/folivox/voices/a.flac": FLAC + b" nas.example-home.lan ",  # a non-path rule: skipped
        "opt/folivox/voices/long.flac": FLAC + bytes(5 * scan.BINARY_SNIFF) + b" nas.example-home.lan ",  # skipped
        "opt/folivox/voices/b.flac": FLAC + b" /home/owner-x/rec ",  # a path rule: found
        "opt/folivox/voices/c.flac": FLAC + b" " + token,  # a token: found
        "opt/folivox/voices/key.bin": FLAC + _keygen("ed25519"),  # binary but not ELF: the key is found
    }
    scope = scan.Scope(owned=("/opt/folivox",))
    assert sorted(str(f) for f in scan.scan_tar(io.BytesIO(_tar(files)), "", 0, scope)) == [
        f"/opt/folivox/voices/b.flac: {HOME}",
        "/opt/folivox/voices/c.flac: GitHub token",
        "/opt/folivox/voices/key.bin: private key",
    ]


def test_a_text_file_is_read_by_every_rule_whatever_its_first_bytes() -> None:
    scan.load_private(PRIVATE)
    files = {
        "opt/a.txt": b"\x01\x02\xff\xfe\x7f text nas.example-home.lan",  # control and high bytes, no NUL: text
        "opt/b.txt": b"x" * scan.BINARY_SNIFF + b"\0 nas.example-home.lan",  # the first NUL after 8,000 bytes: text
    }
    assert sorted(_found(_tar(files))) == [f"/opt/a.txt: {HOST}", f"/opt/b.txt: {HOST}"]
    assert scan.is_binary(b"x" * (scan.BINARY_SNIFF - 1) + b"\0")
    assert not scan.is_binary(b"x" * scan.BINARY_SNIFF + b"\0")


def test_a_private_rule_still_reads_text_names_and_the_image_config() -> None:
    scan.load_private(PRIVATE)
    files = {
        "etc/hosts": b"10.0.0.2 nas.example-home.lan\n",
        "home/owner-x/lib.so": _elf(b""),
        "blobs/sha256/" + "a" * 64: b'{"config": {"Env": ["NAS=nas.example-home.lan"]}}',
        "usr/lib/notelf.so": b"not ELF: nas.example-home.lan",
    }
    assert sorted(_found(_tar(files))) == [
        "/blobs/sha256/" + "a" * 64 + f": {HOST}",
        f"/etc/hosts: {HOST}",
        f"/usr/lib/notelf.so: {HOST}",
        f"[{HOME}]/lib.so (name): {HOME}",
    ]
    assert _found(_tar({"etc/key.pem": _keygen("ed25519")})) == ["/etc/key.pem: private key"]


def test_a_known_public_credential_is_skipped_and_no_other(monkeypatch: pytest.MonkeyPatch) -> None:
    public = b"hf_" + b"PublicSandboxTokenForCi0123456789ab"
    other = b"hf_" + b"AbCdEfGhIjKlMnOpQrStUvWxYz01234567"
    line = f"{hashlib.sha256(public).hexdigest()} Hugging Face token: https://example.org/ci.py a public CI sandbox\n"
    listed = scan.known_public(line)
    monkeypatch.setattr(scan, "KNOWN_PUBLIC", listed)
    assert _found(_tar({"opt/a.py": b"TOKEN = '" + public + b"'"})) == []
    assert _found(_tar({"opt/b.py": public + b" " + other})) == ["/opt/b.py: Hugging Face token"]


@pytest.mark.parametrize(
    "line",
    [
        f"{'0' * 64} private home: https://example.org/x anywhere",
        f"{'0' * 64} private key: https://example.org/x a self-test key",
        f"{'0' * 64} Hugging Face token: a sandbox token, no URL",
        "not-a-digest Hugging Face token: https://example.org/x",
    ],
)
def test_only_a_token_with_its_source_can_be_known_public(line: str) -> None:
    with pytest.raises(ValueError, match="token kind"):
        scan.known_public(line)


def test_the_known_public_list_parses() -> None:
    assert scan.known_public(scan.KNOWN_PUBLIC_FILE.read_text()) == scan.KNOWN_PUBLIC


def _keygen(kind: str) -> bytes:
    """A private key made for this test only, never committed: PEM, encrypted for the traditional RSA and EC forms."""
    made = {
        "rsa-encrypted": (
            ["openssl", "genrsa", "2048"],
            ["openssl", "rsa", "-aes256", "-traditional", "-passout", "pass:t"],
        ),
        "ec-encrypted": (
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout"],
            ["openssl", "ec", "-aes256", "-passout", "pass:t"],
        ),
        "ed25519": (["openssl", "genpkey", "-algorithm", "ed25519"], ["openssl", "pkey"]),
        "x25519": (["openssl", "genpkey", "-algorithm", "x25519"], ["openssl", "pkey"]),
    }[kind]
    key = subprocess.run(made[0], capture_output=True, check=True).stdout
    return subprocess.run(made[1], input=key, capture_output=True, check=True).stdout


def _rewrap(pem: bytes, width: int) -> bytes:
    """The same key with its base64 body wrapped at width columns (headers and metadata lines kept)."""
    lines = pem.strip().split(b"\n")
    head = [line for line in lines[1:-1] if b": " in line or not line]
    body = b"".join(line for line in lines[1:-1] if b": " not in line and line)
    wrapped = [body[i : i + width] for i in range(0, len(body), width)]
    return b"\n".join([lines[0], *head, *wrapped, lines[-1]]) + b"\n"


def _forms(pem: bytes) -> dict[str, bytes]:
    """Every way a key can land in a file: wrapped, CRLF, in source, JSON, YAML, indented, quoted, as a diff."""
    forms = {f"wrapped {w}": _rewrap(pem, w) for w in (64, 40, 16)}
    forms["crlf"] = pem.replace(b"\n", b"\r\n")
    forms["source"] = b"KEY = " + repr(pem).encode()
    forms["source crlf"] = b"KEY = " + repr(forms["crlf"]).encode()
    forms["json"] = json.dumps({"key": pem.decode()}).encode()
    forms["json crlf"] = json.dumps({"key": forms["crlf"].decode()}).encode()
    forms["json after a newline"] = b'{"a": "x\\n' + json.dumps(pem.decode())[1:].encode() + b"}"
    forms["yaml"] = b"tls:\n  key: |\n" + b"".join(b"    " + line + b"\n" for line in _rewrap(pem, 16).splitlines())
    forms["python lines"] = b"KEY = (\n" + b"".join(b'    "' + line + b'\\n"\n' for line in pem.splitlines()) + b")\n"
    forms["quoted email"] = b"".join(b"> " + line + b"\n" for line in pem.splitlines())
    forms["diff"] = b"@@ -0,0 +1,9 @@\n" + b"".join(b"+" + line + b"\n" for line in _rewrap(pem, 40).splitlines())
    # the review of de78b74: each of these was missed
    forms["log prefix"] = b"".join(b"INFO: " + line + b"\n" for line in pem.splitlines())
    forms["timestamped log"] = b"".join(b"2026-12-02 05:01:08 INFO " + line + b"\n" for line in pem.splitlines())
    forms["json escaped"] = json.dumps({"key": pem.decode()}).encode().replace(b"/", b"\\/").replace(b"+", b"\\u002B")
    forms["one line"] = b'KEY="' + b" ".join(pem.splitlines()) + b'"\n'
    forms["docker env"] = b'{"Env":["TLS_KEY=' + b" ".join(pem.splitlines()) + b'"]}'
    forms["concatenated"] = b'key = "' + b'" + "'.join(_rewrap(pem, 16).splitlines()) + b'"'
    forms["html"] = b"<p>" + b"<br>".join(pem.splitlines()) + b"</p>"
    forms["escaped tabs"] = b'"' + b"\\n\\t".join(pem.splitlines()) + b'"'
    return forms


KEY_KINDS = ["rsa-encrypted", "ec-encrypted", "ed25519", "x25519"]
FORMS = list(_forms(BEGIN + b"PRIVATE KEY-----\nAAAA\n-----END " + b"PRIVATE KEY-----\n"))


@pytest.fixture(scope="module")
def keys() -> dict[str, bytes]:
    """One key of each kind, made once for the module."""
    return {kind: _keygen(kind) for kind in KEY_KINDS}


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("kind", KEY_KINDS)
def test_a_key_made_now_is_found_in_every_form(keys: dict[str, bytes], kind: str, form: str) -> None:
    assert _found(_tar({"opt/f": _forms(keys[kind])[form]})) == ["/opt/f: private key"]


@pytest.mark.parametrize("kind", KEY_KINDS)
def test_a_committed_key_is_found_in_the_history(
    keys: dict[str, bytes], kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    (root / "id").write_bytes(_rewrap(keys[kind], 16))
    _commit(root, "add a key")
    assert [str(f) for f in scan.scan_log(["--all"], "history")] == ["history: private key"]


@pytest.mark.parametrize(
    "data",
    [
        b'"""Read a PEM file: the text between "-----BEGIN RSA ' + b'PRIVATE KEY-----" and its END line."""',
        b"-----BEGIN EC " + b"PRIVATE KEY-----\nPaste the key here, then save.\n-----END EC PRIVATE KEY-----",
        b"# -----BEGIN " + b"PRIVATE KEY-----\n# MIIE...\n# -----END PRIVATE KEY-----",
        b"-----BEGIN RSA " + b"PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0F1E2D3C\n\n...\n",
        b'# "' + BEGIN + b'PRIVATE KEY-----...",\n# "' + BEGIN + b'EC PRIVATE KEY-----...",\n_KEY_REGEX = re.compile(',
        # code naming long identifiers after a header string (the review of a7f7130)
        b'const HEADER = "-----BEGIN ' + b'PRIVATE KEY-----";\n'
        b"const decodedPrivateKeyBuffer = Buffer.from(encodedPrivateKeyMaterial, encodingName);\n"
        b"const privateKeyObjectInstance = createPrivateKey(decodedPrivateKeyBuffer);\n",
    ],
)
def test_a_key_header_without_a_body_is_not_a_key(data: bytes) -> None:
    assert _found(_tar({"opt/doc.py": data})) == []


@pytest.mark.parametrize(
    "data",
    [
        b'"x\\n' + b"ghp_" + b'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"',
        b'"\\tghp_' + b'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"',
        b"https://example.org/?token%3D" + b"ghp_" + b"a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
        b"https://example.org/x%2F" + b"ghp_" + b"a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
        b'{"a": "\\u0022ghp_' + b'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"}',
    ],
)
def test_a_token_after_an_escape_is_found(data: bytes) -> None:
    assert _found(_tar({"opt/app.json": data})) == ["/opt/app.json: GitHub token"]


@pytest.mark.parametrize("kind", KEY_KINDS)
def test_a_documentation_example_with_a_truncated_key_is_not_a_key(keys: dict[str, bytes], kind: str) -> None:
    lines = keys[kind].splitlines()
    body = b"".join(line for line in lines[1:-1] if b": " not in line and line)
    truncated = body[:60] + b"..." + body[-7:]
    example = b'"PrivateKey": "' + lines[0] + b"\\n" + truncated + b"\\n" + lines[-1] + b'"'
    assert _found(_tar({"usr/share/doc/aws/example.rst": example})) == []
    assert _found(_tar({"usr/share/doc/aws/example.rst": example.replace(b"...", b"\xe2\x80\xa6")})) == []


@pytest.mark.parametrize(
    ("branch", "literal"),
    [
        (r"\bnas\.example-home\.lan\b", b"nas.example-home.lan"),
        ("/srv/Data/Shared", b"/srv/data/shared"),
        (r"abc[0-9]+", b"abc"),
        (r"abcd?e", b"abc"),
        (r"abc+d", b"abc"),
        (r"ab?c", None),
        (r"\d+abc", None),
        (r"(?i)abc", None),
        (r"(abc|def)", None),
        ("Ünïcode-Host", "Ünïcode-Host".encode().lower()),
    ],
)
def test_a_rule_branch_gives_the_literal_every_match_starts_with(branch: str, literal: bytes | None) -> None:
    assert scan.required_literal(branch) == literal


def test_a_rule_splits_into_its_top_level_alternatives() -> None:
    assert scan.rule_branches(r"a|(b|c)|[|]d|e\|f") == ["a", "(b|c)", "[|]d", r"e\|f"]


@pytest.mark.parametrize(
    "data",
    [
        b"mounted from NAS.Example-Home.LAN today",
        b"see D:\\Share\\Owner-X\\notes",
        b"in the dataset: example-home",
        b"backup-07 on host9",
        b"plain text with nothing private",
    ],
)
def test_the_literal_prefilter_changes_no_result(data: bytes) -> None:
    rules = (
        "text * host \\bnas\\.example-home\\.lan\\b\n"
        "text * user d:\\\\share\\\\owner-x|/home/owner-x\n"
        "text * backup \\bbackup-\\d+\\b\n"
        "text * any \\w+9\\b\n"
    )
    scan.load_private(rules)
    plain = {kind for kind, pattern in scan.PATTERNS.items() if kind.startswith("private") and pattern.search(data)}
    assert {f.kind for f in scan.scan_bytes("f", data) if f.kind.startswith("private")} == plain


def test_a_rule_with_a_comment_is_always_searched() -> None:
    scan.load_private("text * commented abc(?#x|y)def\n")
    assert scan.PREFILTERS[scan.private_kind("commented")] is None
    assert [f.kind for f in scan.scan_bytes("f", b"..ABCDEF..")] == [scan.private_kind("commented")]


@pytest.mark.parametrize(
    "body",
    [
        # 64 base64 characters at 16 columns, two lines of letters only (a real key's body can wrap so)
        b"MC4CAQAwBQYDK2Vw\nBCIEIabcdefghijk\nlmnopqrstuvwxyzA\nBCDEFGHIJKLMNOPq\n",
        b"abcdefghijklmnop\nqrstuvwxyzABCDEF\nMC4CAQAwBQYDK2Vw\nBCIEI0123456789a\n",
    ],
)
def test_letter_only_body_lines_count_once_the_body_is_a_key(body: bytes) -> None:
    pem = BEGIN + b"PRIVATE KEY-----\n" + body + b"-----END " + b"PRIVATE KEY-----\n"
    assert _found(_tar({"opt/id": pem})) == ["/opt/id: private key"]


def test_a_class_starting_with_a_bracket_splits_right() -> None:
    assert scan.rule_branches("abc[](|]def|secret") == ["abc[](|]def", "secret"]
    assert scan.rule_branches("x[^]|]y|z") == ["x[^]|]y", "z"]
    scan.load_private("text * example abc[](|]def|secret\n")
    assert [f.kind for f in scan.scan_bytes("f", b"a secret here")] == [scan.private_kind("example")]


def test_no_output_names_a_private_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A rule's name is private: findings, masks and the summary give only its id."""
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    monkeypatch.setenv("SCAN_PATTERNS", "text * zebra-quokka-name \\bwidgetron\\b\n")
    (root / "widgetron.txt").write_text("runs on widgetron\n")
    _commit(root, "add widgetron notes")
    assert scan.main(["tree"]) == 1
    assert scan.main(["history"]) == 1
    out = capsys.readouterr()
    text = out.out + out.err
    assert scan.private_kind("zebra-quokka-name") in text
    assert "zebra" not in text
    assert "quokka" not in text
    assert "widgetron" not in text


def _save(layer_files: dict[str, bytes], config: bytes) -> bytes:
    """A docker save stream: a config blob and one layer blob (a tar of the layer's files)."""
    return _tar(
        {"blobs/sha256/" + "c" * 64: config, "blobs/sha256/" + "d" * 64: _tar(layer_files), "index.json": b"{}"}
    )


def test_an_image_reads_private_rules_only_in_its_owned_paths() -> None:
    scan.load_private(PRIVATE)
    token = b"ghp_" + b"a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    layer = {
        "opt/folivox/src/notes.txt": b"host nas.example-home.lan",  # owned: found
        "opt/folivox-other/notes.txt": b"host nas.example-home.lan",  # a sibling, not inside: not read
        "usr/lib/python3/dist-packages/req/utils.py": b"e.g. nas.example-home.lan",  # upstream: not read
        "usr/share/doc/nas.example-home.lan.txt": b"",  # a name, anywhere: found
        "usr/lib/python3/dist-packages/leak.py": b"T = '" + token + b"'",  # public patterns read everything
        "opt/audiocpp/bin/server": _elf(b" /home/owner-x/build "),  # a path rule in an owned binary: found
        "opt/audiocpp/bin/tool": _elf(b" nas.example-home.lan "),  # a non-path rule in a binary: skipped
    }
    config = b'{"config": {"Env": ["HOST=nas.example-home.lan"]}, "history": []}'
    scope = scan.Scope(layers=("/opt/folivox", "/opt/audiocpp"))
    found = list(scan.scan_tar(io.BytesIO(_save(layer, config)), "img", 0, scope))
    layer_at = "img/blobs/sha256/" + "d" * 64 + "!"
    assert sorted(str(f) for f in found) == sorted(
        [
            "img/blobs/sha256/" + "c" * 64 + f": {HOST}",
            f"{layer_at}/opt/folivox/src/notes.txt: {HOST}",
            f"{layer_at}/usr/share/doc/[{HOST}].txt (name): {HOST}",
            f"{layer_at}/usr/lib/python3/dist-packages/leak.py: GitHub token",
            f"{layer_at}/opt/audiocpp/bin/server: {HOME}",
        ]
    )


@pytest.mark.parametrize("labels", [None, {}, {scan.OWNED_LABEL: ""}, {scan.OWNED_LABEL: "/opt/a relative/b"}])
def test_an_image_without_owned_paths_is_refused(labels: dict[str, str] | None) -> None:
    with pytest.raises(scan.ScanError, match="owned-paths"):
        scan.owned_paths(labels)


def test_owned_paths_are_read_from_the_label() -> None:
    assert scan.owned_paths({scan.OWNED_LABEL: "/opt/a  /opt/b"}) == ("/opt/a", "/opt/b")
    assert scan.is_owned("/opt/a/x", ("/opt/a",))
    assert scan.is_owned("/opt/a", ("/opt/a/",))
    assert not scan.is_owned("/opt/ab/x", ("/opt/a",))


@pytest.mark.parametrize("mode", ["staged", "tree"])
def test_a_repository_scan_reads_a_binary_looking_file(
    mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The binary skip is for an image's files only: the repository's own files meet every rule."""
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    monkeypatch.setenv("SCAN_PATTERNS", PRIVATE)
    (root / "data.bin").write_bytes(b"\x00\x01 built on nas.example-home.lan\n")
    subprocess.run(["git", "add", "data.bin"], cwd=root, check=True)
    assert scan.main([mode]) == 1


@pytest.mark.parametrize("mode", ["push", "history"])
def test_a_patch_with_an_early_nul_does_not_hide_the_history(
    mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    monkeypatch.setenv("SCAN_PATTERNS", PRIVATE)
    (root / "notes.txt").write_text("built on nas.example-home.lan\n")
    _commit(root, "notes")
    lines = b"x\n" * 4001  # git reads data.txt as text: its NUL comes after the first 8,000 bytes
    (root / "data.txt").write_bytes(lines + b"\0 one\n")
    _commit(root, "data")
    (root / "data.txt").write_bytes(lines + b"\0 two\n")
    _commit(root, "data again")
    newest = subprocess.run(["git", "log", "-p", "-1"], cwd=root, capture_output=True, check=True).stdout
    assert b"\0" in newest[: scan.BINARY_SNIFF]  # the log starts with a patch holding a NUL
    assert scan.main([mode]) == 1


UTF16_TEXT = "built on nas.example-home.lan\n"
UTF16_FORMS = {
    "le": UTF16_TEXT.encode("utf-16-le"),
    "be": UTF16_TEXT.encode("utf-16-be"),
    "le-bom": codecs.BOM_UTF16_LE + UTF16_TEXT.encode("utf-16-le"),
    "be-bom": codecs.BOM_UTF16_BE + UTF16_TEXT.encode("utf-16-be"),
}


@pytest.mark.parametrize("data", UTF16_FORMS.values(), ids=UTF16_FORMS.keys())
def test_utf16_text_is_read_by_every_rule(data: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    scan.load_private(PRIVATE)
    assert _found(_tar({"opt/notes.txt": data})) == [f"/opt/notes.txt: {HOST}"]
    root = _repo(tmp_path)
    monkeypatch.chdir(root)
    monkeypatch.setenv("SCAN_PATTERNS", PRIVATE)
    (root / "notes.txt").write_bytes(data)
    subprocess.run(["git", "add", "notes.txt"], cwd=root, check=True)
    assert scan.main(["staged"]) == 1


def test_utf16_text_split_across_chunks_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan, "CHUNK", scan.BINARY_SNIFF + 1)  # odd: a chunk ends inside a code unit
    scan.load_private(PRIVATE)
    data = ("x" * 9000 + " nas.example-home.lan ").encode("utf-16-le")
    assert _found(_tar({"opt/notes.txt": data})) == [f"/opt/notes.txt: {HOST}"]


def test_utf16_is_told_only_by_a_bom_or_nuls_beside_text() -> None:
    assert scan.utf16_encoding(codecs.BOM_UTF16_BE + b"\x00a") == "utf-16"
    assert scan.utf16_encoding("text".encode("utf-16-le")) == "utf-16-le"
    assert scan.utf16_encoding("text".encode("utf-16-be")) == "utf-16-be"
    assert scan.utf16_encoding(b"plain text") is None
    assert scan.utf16_encoding(FLAC) is None
    assert scan.utf16_encoding(bytes(64)) is None


COMPRESSORS = {"gz": gzip.compress, "bz2": bz2.compress, "xz": lzma.compress}


@pytest.mark.parametrize("ext", COMPRESSORS)
def test_a_compressed_file_is_read_decompressed(ext: str) -> None:
    scan.load_private(PRIVATE)
    compress = COMPRESSORS[ext]
    layer = {
        f"opt/folivox/notes.txt.{ext}": compress(b"built on nas.example-home.lan\n"),
        f"opt/folivox/src.tar.{ext}": compress(_tar({"a/readme.txt": b"see /mnt/c/" + b"Users/someone"})),
    }
    assert sorted(_found(_tar(layer))) == [
        f"/opt/folivox/notes.txt.{ext}: {HOST}",
        f"/opt/folivox/src.tar.{ext}!/a/readme.txt: personal path",
    ]


def test_a_compressed_file_past_the_cap_is_a_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan, "DECOMPRESSED_MAX_BYTES", 1000)
    scan.load_private(PRIVATE)
    layer = {
        "opt/late.gz": gzip.compress(b"a" * 2000 + b" nas.example-home.lan "),
        "opt/early.gz": gzip.compress(b" nas.example-home.lan " + b"a" * 2000),
        "opt/small.gz": gzip.compress(b"a" * 999),
    }
    assert _found(_tar(layer)) == [f"/opt/late.gz: {scan.CUT}", f"/opt/early.gz: {HOST}", f"/opt/early.gz: {scan.CUT}"]


def _gzip_with(data: bytes, *, name: bytes, comment: bytes) -> bytes:
    """A gzip member whose header holds a file name and a comment (RFC 1952's FNAME and FCOMMENT)."""
    deflate = zlib.compressobj(wbits=-15)
    body = deflate.compress(data) + deflate.flush()
    header = b"\x1f\x8b\x08\x18" + bytes(4) + b"\x00\x03" + name + b"\0" + comment + b"\0"
    return header + body + zlib.crc32(data).to_bytes(4, "little") + len(data).to_bytes(4, "little")


def test_a_compressed_file_s_own_bytes_are_read_too() -> None:
    """A gzip header's name and comment, and data after a bzip2 or xz stream, which decompressing never shows."""
    token = b"ghp_" + b"a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    layer = {
        "opt/a.gz": _gzip_with(b"clean", name=b"/mnt/c/" + b"Users/someone/notes.txt", comment=b"key " + token),
        "opt/b.bz2": bz2.compress(b"clean") + b" trailer " + token,
        "opt/c.xz": lzma.compress(b"clean") + b" trailer /mnt/c/" + b"Users/someone",
        "opt/d.gz": _gzip_with(b"clean", name=b"notes.txt", comment=b"a comment"),
    }
    assert gzip.decompress(layer["opt/a.gz"]) == b"clean"
    assert _found(_tar(layer)) == [
        "/opt/a.gz: personal path",
        "/opt/a.gz: GitHub token",
        "/opt/b.bz2: GitHub token",
        "/opt/c.xz: personal path",
    ]


def test_a_tar_is_told_inside_a_gzip_whose_first_member_is_short() -> None:
    """A peek stops at the end of a gzip member; the tar's magic (byte 257 on) is in the second here."""
    tarred = _tar({"a/readme.txt": b"see /mnt/c/" + b"Users/someone"})
    layer = {"opt/src.tar.gz": gzip.compress(tarred[:100]) + gzip.compress(tarred[100:])}
    assert _found(_tar(layer)) == ["/opt/src.tar.gz!/a/readme.txt: personal path"]


def test_compressed_data_that_will_not_decompress_is_a_finding() -> None:
    layer = {
        "opt/broken.gz": gzip.compress(b"some text " * 100)[:40] + b"not deflate data",
        "opt/notes.txt": b"BZh is how this line starts, and it is text",  # the magic alone is not bzip2
    }
    assert _found(_tar(layer)) == [f"/opt/broken.gz: {scan.UNREADABLE}"]


@pytest.mark.parametrize(
    "argv",
    [["--require-private", "image", "img"], ["image", "img", "--require-private"], ["tree", "--require-private"]],
)
def test_require_private_is_taken_before_or_after_the_mode(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    """The image workflow passes it after the image (image IMAGE --require-private).

    With no private patterns, each form fails for want of them, never on the command line.
    """
    assert scan.main(argv) == scan.USAGE_EXIT
    err = capsys.readouterr().err
    assert "no private patterns" in err
    assert "unrecognized" not in err


def test_without_require_private_an_image_scan_runs_on_the_public_patterns(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def no_findings(_image: str) -> list[scan.Finding]:
        return []

    monkeypatch.setattr(scan, "scan_image", no_findings)
    assert scan.main(["image", "img"]) == 0
    assert "the public patterns only" in capsys.readouterr().err
