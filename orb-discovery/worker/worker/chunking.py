#!/usr/bin/env python
# Copyright 2026 NetBox Labs Inc
"""Size-aware chunking of an entity stream for Diode ingestion."""

from collections.abc import Iterable, Iterator

from netboxlabs.diode.sdk.diode.v1 import ingester_pb2

# Same default as the SDK's create_message_chunks: a safe margin below the
# 4 MB gRPC message limit.
MAX_CHUNK_SIZE_MB = 3.0


def iter_message_chunks(
    entities: Iterable[ingester_pb2.Entity],
    max_chunk_size_mb: float = MAX_CHUNK_SIZE_MB,
) -> Iterator[list[ingester_pb2.Entity]]:
    """
    Yield size-aware chunks of ``entities`` without materialising the input.

    Streaming counterpart of the SDK's ``create_message_chunks``: the same
    greedy bin-packing over ``entity.ByteSize()`` plus the ``IngestRequest``
    overhead, so a list gives the same chunk boundaries. A chunk is yielded as
    soon as the next entity would push it over the limit, so a caller that sends
    each chunk before asking for the next holds one chunk at a time. An entity
    larger than the limit goes alone in its own chunk. An empty input yields no
    chunk.
    """
    max_chunk_size_bytes = int(max_chunk_size_mb * 1024 * 1024)
    base_overhead = ingester_pb2.IngestRequest().ByteSize()
    chunk: list[ingester_pb2.Entity] = []
    chunk_size = base_overhead
    for entity in entities:
        entity_size = entity.ByteSize()
        if chunk and chunk_size + entity_size > max_chunk_size_bytes:
            yield chunk
            chunk = [entity]
            chunk_size = base_overhead + entity_size
        else:
            chunk.append(entity)
            chunk_size += entity_size
    if chunk:
        yield chunk
