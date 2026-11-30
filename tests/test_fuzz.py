"""Fuzzing: damaged databases, rotation journals and backup archives.

Every case must end with exit code 0 or 1 from the CLI (never an uncaught
exception), must not leave staging directories behind, and must never make
an intact live vault lose a memory.
"""

from __future__ import annotations

import contextlib
import io
import json
import random
import struct
import zipfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from agent_vault.cli import main
from tests.helpers import copy_vault_tree

SETTINGS = settings(
    max_examples=40,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)


def cli(*args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    assert code in (0, 1), (args, code, err.getvalue())
    assert "Traceback" not in err.getvalue()
    return code, out.getvalue(), err.getvalue()


@pytest.fixture(scope="module")
def template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("template") / "project"
    root.mkdir()
    cli("init", str(root))
    for index in range(6):
        cli(
            "record",
            f"memory {index} " + "x" * (index * 900),
            "--tag",
            f"t{index % 2}",
            "--path",
            str(root),
        )
    return root


@pytest.fixture(scope="module")
def archive(template: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("archive") / "vault.zip"
    cli("backup", str(path), "--path", str(template))
    return path


def _fresh(template: Path, base: Path) -> Path:
    root = base / "project"
    copy_vault_tree(template, root)
    return root


@SETTINGS
@given(st.data())
def test_damaged_database_is_reported_never_crashes(template: Path, data: st.DataObject) -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as temporary:
        root = _fresh(template, Path(temporary))
        database = root / ".agentvault" / "context.db"
        content = bytearray(database.read_bytes())
        operation = data.draw(st.sampled_from(["flip", "truncate", "zero-page", "garbage-tail"]))
        rng = random.Random(data.draw(st.integers(0, 2**32)))
        if operation == "flip":
            for _ in range(rng.randint(1, 20)):
                content[rng.randrange(len(content))] ^= 1 << rng.randrange(8)
        elif operation == "truncate":
            content = content[: rng.randrange(len(content))]
        elif operation == "zero-page":
            page = rng.randrange(len(content) // 4096) * 4096
            content[page : page + 4096] = bytes(4096)
        else:
            content += rng.randbytes(rng.randint(1, 5000))
        database.write_bytes(bytes(content))
        fetched = cli("fetch", str(root))
        verified = cli("verify", str(root))
        cli("status", str(root))
        if verified[0] == 0:
            assert fetched[0] == 0
        assert not list((root / ".agentvault").glob(".staging-*"))


journal_contents = st.one_of(
    st.binary(max_size=200),
    st.sampled_from(
        [
            b"",
            b"[]",
            b"{}",
            b"null",
            b'{"state": "prepared"}',
            b'{"state": "committed"}',
            b'{"state": 7}',
        ]
    ),
)


@SETTINGS
@given(
    journal_contents,
    st.lists(
        st.sampled_from(["old.db", "old.key", "new.db", "new.key", "live.db", "live.key", "junk"]),
        max_size=6,
        unique=True,
    ),
    st.integers(0, 2**32),
)
def test_junk_rotation_leftovers_never_cost_a_memory(
    template: Path, journal: bytes, files: list[str], seed: int
) -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as temporary:
        root = _fresh(template, Path(temporary))
        storage = root / ".agentvault"
        expected = json.loads(cli("fetch", str(root))[1])["memories"]
        leftover = storage / f".rotation-{seed:x}"
        leftover.mkdir()
        (leftover / "journal.json").write_bytes(journal)
        rng = random.Random(seed)
        for name in files:
            source = storage / ("context.db" if name.endswith(".db") else "context.key")
            data = source.read_bytes() if name != "junk" else rng.randbytes(64)
            if rng.random() < 0.5:
                data = data[: rng.randrange(max(len(data), 1))]
            (leftover / name).write_bytes(data)
        code, out, _ = cli("fetch", str(root))
        if code == 0:
            assert json.loads(out)["memories"] == expected
        else:
            assert leftover.exists()
        assert (storage / "context.db").exists() and (storage / "context.key").exists()


@SETTINGS
@given(st.sampled_from(["flip", "truncate", "insert"]), st.integers(0, 2**32))
def test_damaged_archive_restores_completely_or_not_at_all(
    archive: Path, operation: str, seed: int
) -> None:
    import tempfile

    rng = random.Random(seed)
    content = bytearray(archive.read_bytes())
    if operation == "flip":
        for _ in range(rng.randint(1, 8)):
            content[rng.randrange(len(content))] ^= 1 << rng.randrange(8)
    elif operation == "truncate":
        content = content[: rng.randrange(len(content))]
    else:
        position = rng.randrange(len(content))
        content[position:position] = rng.randbytes(rng.randint(1, 64))
    with tempfile.TemporaryDirectory() as temporary:
        damaged = Path(temporary) / "damaged.zip"
        damaged.write_bytes(bytes(content))
        target = Path(temporary) / "target"
        code, _, _ = cli("restore", str(damaged), "--path", str(target))
        if code == 0:
            assert cli("verify", str(target))[0] == 0
        else:
            assert not (target / ".agentvault").exists()
            assert not [path for path in target.iterdir()] if target.exists() else True


def _hostile(path: Path, members: list[tuple[zipfile.ZipInfo | str, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as bundle:
        for info, data in members:
            bundle.writestr(info, data)
    return path


def _info(name: str, **attributes: object) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name)
    for key, value in attributes.items():
        setattr(info, key, value)
    return info


@pytest.mark.parametrize(
    "case",
    [
        "absolute",
        "nested",
        "backslash",
        "directory",
        "symlink",
        "fourth-member",
        "lzma",
        "huge-declared",
        "unicode",
    ],
)
def test_hostile_archive_structures_are_refused(tmp_path: Path, archive: Path, case: str) -> None:
    with zipfile.ZipFile(archive) as bundle:
        real = {name: bundle.read(name) for name in bundle.namelist()}
    members: list[tuple[zipfile.ZipInfo | str, bytes]] = list(real.items())
    if case == "absolute":
        members[1] = ("/etc/context.db", real["context.db"])
    elif case == "nested":
        members[1] = ("sub/context.db", real["context.db"])
    elif case == "backslash":
        members[1] = ("..\\context.db", real["context.db"])
    elif case == "directory":
        members.append(("context.db/", b""))
    elif case == "symlink":
        members[2] = (_info("context.key", external_attr=(0o120777 << 16)), b"/etc/passwd")
    elif case == "fourth-member":
        members.append(("README.txt", b"extra"))
    elif case == "lzma":
        members[1] = (_info("context.db", compress_type=zipfile.ZIP_LZMA), real["context.db"])
    elif case == "unicode":
        members[1] = ("context\u202e.db", real["context.db"])
    path = _hostile(tmp_path / f"{case}.zip", members)
    if case == "huge-declared":
        data = bytearray(path.read_bytes())
        index = data.find(b"PK\x01\x02")
        while index >= 0:
            struct.pack_into("<I", data, index + 24, 0xFFFFFFF0)
            index = data.find(b"PK\x01\x02", index + 4)
        path.write_bytes(bytes(data))
    target = tmp_path / "target"
    code, _, err = cli("restore", str(path), "--path", str(target))
    assert code == 1, err
    assert not (target / ".agentvault").exists()
