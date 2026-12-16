"""Shared JSON helpers for evidence reviews."""
import json


def distinct_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Ambiguous event fields.")
    return result


def json_rows(data, rows):
    yield json.dumps(data).encode()[:-1] + b', "records": ['
    for i, row in enumerate(rows):
        yield (b"," if i else b"") + json.dumps(row).encode()
    yield b"]}"
