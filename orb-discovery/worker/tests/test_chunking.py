#!/usr/bin/env python
# Copyright 2026 NetBox Labs Inc
"""Tests for worker.chunking."""

import random

import pytest
from netboxlabs.diode.sdk import create_message_chunks
from netboxlabs.diode.sdk.diode.v1 import ingester_pb2

from worker.chunking import iter_message_chunks


def make_entities(count, seed, max_description):
    """Entities of mixed types and sizes, the same for the same seed."""
    rnd = random.Random(seed)
    entities = []
    for i in range(count):
        entity = ingester_pb2.Entity()
        kind = rnd.choice(["device", "site", "interface"])
        if kind == "device":
            entity.device.name = f"dev-{i}"
            entity.device.description = "x" * rnd.randint(0, max_description)
        elif kind == "site":
            entity.site.name = f"site-{i}"
            entity.site.description = "y" * rnd.randint(0, max_description)
        else:
            entity.interface.name = f"eth{i}"
            entity.interface.description = "z" * rnd.randint(0, max_description)
        entities.append(entity)
    return entities


def identities(chunks):
    """Chunks as object ids, so equality means the very same entities in order."""
    return [[id(entity) for entity in chunk] for chunk in chunks]


@pytest.mark.parametrize("seed", range(100))
def test_boundaries_match_sdk_create_message_chunks(seed):
    """Same greedy rule as the SDK: a list gives the same chunks, entity for entity."""
    rnd = random.Random(seed)
    entities = make_entities(
        rnd.randint(1, 60), seed, max_description=rnd.choice([10, 500, 5000])
    )
    max_mb = rnd.choice([0.0005, 0.002, 0.01, 0.05, 3.0])

    expected = create_message_chunks(entities, max_chunk_size_mb=max_mb)
    got = list(iter_message_chunks(iter(entities), max_chunk_size_mb=max_mb))

    assert identities(got) == identities(expected)


def test_default_limit_matches_sdk_default():
    """Without a size argument both chunkers use 3 MB."""
    entities = make_entities(4000, seed=1, max_description=2000)  # ~4 MB

    expected = create_message_chunks(entities)
    got = list(iter_message_chunks(entities))

    assert len(got) == 2
    assert identities(got) == identities(expected)


def test_empty_input_yields_no_chunk():
    """No entities, no chunk: the runner then sends nothing."""
    assert list(iter_message_chunks(iter([]))) == []


def test_entity_over_limit_goes_alone():
    """An entity larger than the limit is sent in a chunk of its own."""
    small = make_entities(3, seed=2, max_description=10)
    big = ingester_pb2.Entity()
    big.device.name = "big"
    big.device.description = "q" * 2000

    chunks = list(
        iter_message_chunks([small[0], big, small[1], small[2]], max_chunk_size_mb=0.001)
    )

    assert identities(chunks) == identities([[small[0]], [big], small[1:]])


def test_yields_a_full_chunk_before_reading_the_rest():
    """The chunker holds one chunk: it reads one entity past the chunk, no more."""
    entities = make_entities(100, seed=3, max_description=200)
    pulled = 0

    def source():
        nonlocal pulled
        for entity in entities:
            pulled += 1
            yield entity

    first = next(iter_message_chunks(source(), max_chunk_size_mb=0.001))

    assert 0 < len(first) < len(entities)
    assert pulled == len(first) + 1
