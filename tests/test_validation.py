"""Validation and path safety (ported from test_agent_sync.py, plus H2 regressions)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import agent_vault.validation as validation_module
from agent_vault.models import Memory, ProjectState, utc_now
from agent_vault.validation import (
    ValidationError,
    canonical_sort_key,
    normalize_root,
    reject_symlink,
    validate_archive_path,
    validate_content,
    validate_limit,
    validate_memory,
    validate_memory_dict,
    validate_offset,
    validate_project_name,
    validate_source,
    validate_tags,
    validate_timestamp,
)
from tests.conftest import make_memory
from tests.helpers import IS_WINDOWS

posix_only = pytest.mark.skipif(IS_WINDOWS, reason="POSIX symlink ownership")


def test_models_and_validation_contract() -> None:
    memory = validate_memory(make_memory(tags=("Storage", "storage", "unicode-✓")))
    assert memory.tags == ("storage", "unicode-✓")
    assert (
        ProjectState("1.0", {"name": "x"}, (memory,)).to_dict()["memories"][0]["id"] == "memory-1"
    )
    assert utc_now().endswith("Z")
    with pytest.raises(ValidationError, match="timestamp"):
        validate_memory(make_memory(created_at="not-a-time"))
    with pytest.raises(ValidationError, match="kind"):
        validate_memory(make_memory(kind="invalid"))
    with pytest.raises(ValidationError, match="required fields"):
        validate_memory_dict({"id": "only-id"})
    with pytest.raises(ValidationError, match="content"):
        validate_memory(make_memory(content="\x00secret"))


def test_validation_rejects_bad_metadata_and_limits() -> None:
    with pytest.raises(ValidationError, match="project name"):
        validate_project_name(" ")
    with pytest.raises(ValidationError, match="source"):
        validate_source("\x00source")
    with pytest.raises(ValidationError, match="tags"):
        validate_tags(tuple(str(i) for i in range(33)))
    with pytest.raises(ValidationError, match="tag"):
        validate_tags(("",))
    with pytest.raises(ValidationError, match="memory id"):
        validate_memory(make_memory("bad id"))
    with pytest.raises(ValidationError, match="sensitivity"):
        validate_memory(Memory("valid", "note", "x", sensitivity="sensitive"))


def test_validation_edge_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValidationError, match="must be text"):
        validate_project_name(123)  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="exceeds"):
        validate_content("x" * 1_048_577)
    with pytest.raises(ValidationError, match="list"):
        validate_tags("not-a-list")  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="timestamp"):
        validate_timestamp("")
    with pytest.raises(ValidationError, match="timezone"):
        validate_timestamp("2026-01-01T00:00:00")
    with pytest.raises(ValidationError, match="Memory"):
        validate_memory("not-a-memory")  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="JSON object"):
        validate_memory_dict([])
    with pytest.raises(ValidationError, match="cannot be resolved"):
        normalize_root(tmp_path / "missing")
    archive_dir = tmp_path / "archive-dir"
    archive_dir.mkdir()
    with pytest.raises(ValidationError, match="regular file"):
        validate_archive_path(archive_dir)
    with monkeypatch.context() as context:
        context.setattr(
            validation_module, "is_link", lambda path: (_ for _ in ()).throw(OSError("denied"))
        )
        with pytest.raises(ValidationError, match="inspect"):
            reject_symlink(tmp_path / "any", "test path")


@posix_only
def test_symlinked_parent_owned_by_another_user_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """1.0.0 refused *every* symlinked parent of a restore target or archive.

    That also refused /tmp and /var on macOS, which are root-owned system
    symlinks, so `restore --path /tmp/x` could not work there. The rule now
    refuses symlinks owned by another account (which could redirect writes)
    and follows the user's own and the system's.
    """
    parent = tmp_path / "real-parent"
    parent.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(parent, target_is_directory=True)
    assert normalize_root(alias / "new", must_exist=False) == parent.resolve() / "new"
    monkeypatch.setattr(validation_module, "trusted_link", lambda path: False)
    with pytest.raises(ValidationError, match="owned by another user"):
        normalize_root(alias / "new", must_exist=False)
    with pytest.raises(ValidationError, match="archive parent"):
        validate_archive_path(alias / "backup.zip")


@pytest.mark.skipif(
    os.name == "nt", reason="Windows removes '..' from a path before it follows any link"
)
def test_dot_dot_after_a_link_does_not_skip_the_owner_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`link/../project` is resolved through `link`, so `link` is an ancestor to check."""
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "sub").mkdir(parents=True)
    (elsewhere / "project").mkdir()
    (tmp_path / "project").mkdir()
    link = tmp_path / "link"
    link.symlink_to(elsewhere / "sub", target_is_directory=True)
    sneaky = tmp_path / "link" / ".." / "project"
    assert normalize_root(sneaky) == (elsewhere / "project").resolve()
    monkeypatch.setattr(validation_module, "trusted_link", lambda path: path != link)
    assert normalize_root(tmp_path / "project") == (tmp_path / "project").resolve()
    with pytest.raises(ValidationError, match="owned by another user"):
        normalize_root(sneaky)
    with pytest.raises(ValidationError, match="archive parent"):
        validate_archive_path(tmp_path / "link" / ".." / "backup.zip")


def test_restore_parent_must_exist(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="restore parent"):
        normalize_root(tmp_path / "missing" / "repository", must_exist=False)


@pytest.mark.parametrize(
    "field,call",
    [
        ("content", lambda value: validate_content(value)),
        ("source", lambda value: validate_source(value)),
        ("tag", lambda value: validate_tags((value,))),
        ("project name", lambda value: validate_project_name(value)),
    ],
)
def test_lone_surrogates_are_rejected_in_every_text_field(field: str, call: object) -> None:
    """H2: undecodable input (surrogateescape) must be refused before it is stored."""
    with pytest.raises(ValidationError, match="not valid Unicode"):
        call("bad \udcff byte")  # type: ignore[operator]


@pytest.mark.parametrize("character", ["\u009b", "\u0085", "\u0080"])
def test_c1_control_characters_are_rejected(character: str) -> None:
    with pytest.raises(ValidationError, match="control characters"):
        validate_content(f"text {character}[31m")
    with pytest.raises(ValidationError, match="control characters"):
        validate_tags((f"tag{character}",))


def test_stored_values_from_1_0_0_remain_readable() -> None:
    """Memories that 1.0.0 already stored stay readable; only new input is refused."""
    stored = validate_memory_dict(
        {
            "id": "legacy",
            "kind": "note",
            "content": "bad \udcff byte and \u009b",
            "tags": [],
            "source": None,
            "sensitivity": "normal",
            "created_at": "2026-01-01T00:00:00Z",
        },
        stored=True,
    )
    assert "\udcff" in stored.content
    with pytest.raises(ValidationError):
        validate_memory(stored)


def test_page_values_are_bounded() -> None:
    assert validate_limit(None) is None
    assert validate_limit(2**63 - 1) == 2**63 - 1
    with pytest.raises(ValidationError, match="greater than zero"):
        validate_limit(0)
    with pytest.raises(ValidationError, match="must not exceed"):
        validate_limit(10**30)
    with pytest.raises(ValidationError, match="negative"):
        validate_offset(-1)
    with pytest.raises(ValidationError, match="must not exceed"):
        validate_offset(2**63)
    with pytest.raises(ValidationError, match="integer"):
        validate_limit(True)


def test_sort_key_orders_offsets_chronologically() -> None:
    """Timestamps with different UTC offsets sort by instant, not by spelling."""
    earlier = "2026-01-01T10:00:00+02:00"  # 08:00Z
    later = "2026-01-01T09:00:00Z"
    assert earlier > later  # as strings, the wrong way round
    assert canonical_sort_key(earlier) < canonical_sort_key(later)
    assert canonical_sort_key("2026-01-01T00:00:00.5Z") > canonical_sort_key("2026-01-01T00:00:00Z")


def test_timestamps_parse_identically_on_every_python() -> None:
    """Python 3.10's fromisoformat refuses forms 3.11+ accepts; parsing must not depend on it."""
    from agent_vault.validation import parse_timestamp

    for text, expected in (
        ("2026-01-01T00:00:00.5Z", "2026-01-01T00:00:00.500000Z"),
        ("2026-01-01T00:00:00.123456789+00:00", "2026-01-01T00:00:00.123456Z"),
        ("2026-01-01 02:00:00+02:00", "2026-01-01T00:00:00.000000Z"),
        ("2026-01-01T00:00:00z", "2026-01-01T00:00:00.000000Z"),
    ):
        assert canonical_sort_key(text) == expected
    assert parse_timestamp("2026-01-01T00:00:00").tzinfo is None
    for bad in ("2026-13-01T00:00:00Z", "2026-01-01T00:00:00+24:00", "2026-01-01T25:00:00Z"):
        with pytest.raises(ValidationError):
            validate_timestamp(bad)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("0999-06-01T00:00:00+00:00", "0999-06-01T00:00:00.000000Z"),
        ("0001-01-01T00:30:00+01:00", "0001-01-01T00:00:00.000000Z"),
        ("9999-12-31T23:00:00-05:00", "9999-12-31T23:59:59.999999Z"),
        ("2026-11-30T14:46:13+02:00", "2026-11-30T12:46:13.000000Z"),
    ],
)
def test_sort_keys_have_one_width_across_the_whole_range(value: str, expected: str) -> None:
    """Values 1.0.0 accepted must neither break the order nor make a vault unreadable."""
    assert canonical_sort_key(value) == expected
    assert sorted(
        [canonical_sort_key(value), canonical_sort_key("2000-01-01T00:00:00Z")]
    ) == sorted([expected, "2000-01-01T00:00:00.000000Z"])


@pytest.mark.parametrize(
    ("value", "utc"),
    [
        ("20260820T090000Z", "2026-08-20T09:00:00.000000Z"),
        ("2026-08-20T09:00:00+0530", "2026-08-20T03:30:00.000000Z"),
        ("2026-08-20T09:00:00+05", "2026-08-20T04:00:00.000000Z"),
        ("2026-08-20T09:00:00.5Z", "2026-08-20T09:00:00.500000Z"),
    ],
)
def test_new_timestamps_mean_the_same_on_every_python(value: str, utc: str) -> None:
    """These forms are parsed here, not by fromisoformat, whose rules differ by version."""
    assert validate_timestamp(value) == value
    assert canonical_sort_key(value) == utc


def test_forms_only_newer_pythons_understand_are_refused_as_new_input() -> None:
    """A week date accepted on 3.11+ would make the vault unreadable on 3.10."""
    with pytest.raises(ValidationError, match="ISO-8601"):
        validate_timestamp("2026-W34-4T09:00:00Z")
    validate_timestamp("2026-08-20T09:00:00+00:00", stored=True)


@pytest.mark.skipif(os.name == "nt", reason="Windows does not check parent directories")
def test_an_untrusted_link_behind_a_trusted_one_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`trusted -> untrusted/sub`: the path goes through `untrusted` without spelling it."""
    real = tmp_path / "real"
    (real / "sub" / "proj").mkdir(parents=True)
    untrusted = tmp_path / "untrusted"
    untrusted.symlink_to(real, target_is_directory=True)
    trusted = tmp_path / "trusted"
    trusted.symlink_to(Path("untrusted") / "sub", target_is_directory=True)
    assert normalize_root(trusted / "proj") == (real / "sub" / "proj").resolve()
    monkeypatch.setattr(validation_module, "trusted_link", lambda path: path != untrusted)
    with pytest.raises(ValidationError, match="owned by another user"):
        normalize_root(trusted / "proj")
    loop = tmp_path / "loop"
    loop.symlink_to(loop, target_is_directory=True)
    with pytest.raises(ValidationError):
        normalize_root(loop / "proj")


@pytest.mark.parametrize(
    "value",
    [
        "\u0662\u0660\u0662\u0666-\u0660\u0661-\u0660\u0661T00:00:00Z",  # Arabic-Indic
        "2026-01-01T\uff10\uff10:00:00Z",  # full-width digits
    ],
)
def test_timestamps_use_ascii_digits_only(value: str) -> None:
    """Other scripts' digits are not ISO-8601, and other tools would not read them."""
    with pytest.raises(ValidationError, match="ISO-8601"):
        validate_timestamp(value)
