"""Property-based tests (Hypothesis) for validation, round trips and output."""

from __future__ import annotations

import json
import re
import tempfile
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from agent_vault.archive import parse_manifest
from agent_vault.crypto import derive_keys, generate_key, index_token
from agent_vault.errors import LifecycleError
from agent_vault.models import MEMORY_KINDS, SENSITIVITY_LEVELS, Memory
from agent_vault.output import render_json, safe_text
from agent_vault.storage import add_memory, fetch_state, initialize
from agent_vault.validation import (
    ValidationError,
    canonical_sort_key,
    validate_content,
    validate_memory,
    validate_memory_dict,
    validate_project_name,
    validate_source,
    validate_tags,
)

FAST = settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
SLOW = settings(
    max_examples=30,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)

_UNSAFE_OUTPUT = re.compile(
    "[\u0080-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)

safe_text_strategy = st.text(
    alphabet=st.characters(blacklist_categories=("Cs", "Cc"), blacklist_characters="\u2028\u2029"),
    min_size=1,
    max_size=200,
).filter(lambda value: value.strip() != "")


@FAST
@given(st.text(max_size=300))
def test_text_validators_either_accept_unchanged_or_raise_validation_error(value: str) -> None:
    for validator in (validate_content, validate_source, validate_project_name):
        try:
            result = validator(value)
        except ValidationError:
            continue
        assert result is not None
        assert result.strip() == value.strip()
        assert not re.search("[\ud800-\udfff\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]", result)


@FAST
@given(st.lists(st.text(max_size=80), max_size=40))
def test_tags_validation_is_total_and_idempotent(tags: list[str]) -> None:
    try:
        normalized = validate_tags(tags)
    except ValidationError:
        return
    assert validate_tags(normalized) == normalized
    assert len(set(normalized)) == len(normalized)


json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=40),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=12), children, max_size=6)
    ),
    max_leaves=20,
)


@FAST
@given(json_values, st.booleans())
def test_payload_validation_never_raises_anything_but_validation_error(
    data: object, stored: bool
) -> None:
    try:
        validate_memory_dict(data, stored=stored)
    except ValidationError:
        pass


@FAST
@given(json_values)
def test_rendered_json_is_valid_utf8_and_terminal_safe(value: object) -> None:
    text = render_json(value)
    assert json.loads(text) == value or value != value
    assert not _UNSAFE_OUTPUT.search(text)
    text.encode("utf-8")


@FAST
@given(st.text(max_size=200))
def test_rendered_strings_round_trip_exactly(value: str) -> None:
    text = render_json({"content": value}, pretty=True)
    assert json.loads(text)["content"] == value
    assert not _UNSAFE_OUTPUT.search(text)
    text.encode("utf-8")
    assert not re.search("[\x00-\x08\x0b-\x1f\x7f-\x9f]", safe_text(value))


@FAST
@given(
    st.datetimes(
        min_value=datetime(1970, 1, 2),
        max_value=datetime(9998, 12, 30),
        timezones=st.just(timezone.utc),
    ),
    st.integers(min_value=-14 * 60, max_value=14 * 60),
    st.timedeltas(min_value=timedelta(0), max_value=timedelta(days=3)),
)
def test_sort_key_order_matches_time_order(
    moment: datetime, offset_minutes: int, gap: timedelta
) -> None:
    zone = timezone(timedelta(minutes=offset_minutes))
    earlier = moment.astimezone(zone).isoformat()
    later = (moment + gap).isoformat().replace("+00:00", "Z")
    first, second = canonical_sort_key(earlier), canonical_sort_key(later)
    assert (first < second) == (gap > timedelta(0)) and (first == second) == (gap == timedelta(0))


@FAST
@given(st.text(max_size=40))
def test_tokens_are_deterministic_domain_separated_and_nfc_insensitive(value: str) -> None:
    keys = derive_keys(KEY)
    assert index_token(keys.index_key, "tag", value) == index_token(
        keys.index_key, "tag", unicodedata.normalize("NFD", value)
    )
    assert index_token(keys.index_key, "tag", value) != index_token(keys.index_key, "kind", value)


KEY = generate_key()


@FAST
@given(st.binary(max_size=2000))
def test_manifest_parsing_raises_only_lifecycle_errors(data: bytes) -> None:
    try:
        parse_manifest(data)
    except LifecycleError:
        pass


@FAST
@given(json_values)
def test_manifest_parsing_of_arbitrary_json(value: object) -> None:
    try:
        parse_manifest(json.dumps(value).encode())
    except LifecycleError:
        pass


memories = st.builds(
    Memory,
    id=st.from_regex(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,40}", fullmatch=True),
    kind=st.sampled_from(MEMORY_KINDS),
    content=safe_text_strategy,
    tags=st.lists(
        st.text(
            alphabet=st.characters(blacklist_categories=("Cs", "Cc", "Zl", "Zp")),
            min_size=1,
            max_size=20,
        ).filter(lambda value: value.strip() != ""),
        max_size=5,
    ).map(tuple),
    source=st.none() | safe_text_strategy.map(lambda value: value[:100]),
    sensitivity=st.sampled_from(SENSITIVITY_LEVELS),
    created_at=st.datetimes(
        min_value=datetime(2000, 1, 1),
        max_value=datetime(2100, 1, 1),
        timezones=st.just(timezone.utc),
    ).map(lambda moment: moment.replace(microsecond=0).isoformat().replace("+00:00", "Z")),
)


@SLOW
@given(st.lists(memories, min_size=1, max_size=4, unique_by=lambda memory: memory.id))
def test_any_valid_memory_round_trips_through_the_vault(batch: list[Memory]) -> None:
    with tempfile.TemporaryDirectory() as temporary:
        _round_trip(Path(temporary), batch)


def _round_trip(root: Path, batch: list[Memory]) -> None:
    initialize(root)
    stored = []
    for memory in batch:
        try:
            stored.append(validate_memory(memory))
        except ValidationError:
            continue
        add_memory(root, memory)
    fetched = {memory.id: memory for memory in fetch_state(root).memories}
    assert fetched == {memory.id: memory for memory in stored}
    for memory in stored:
        for tag in memory.tags:
            assert memory.id in {item.id for item in fetch_state(root, tag=tag).memories}
        assert memory.id in {item.id for item in fetch_state(root, kind=memory.kind).memories}
