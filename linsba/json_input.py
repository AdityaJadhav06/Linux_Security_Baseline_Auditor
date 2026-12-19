"""Strict, bounded loading of user-supplied JSON documents."""
import json
import os
import stat


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("non-standard JSON constant")


def _open_nonblocking(path, flags):
    return os.open(path, flags | getattr(os, "O_NONBLOCK", 0))


def read_json(path, limit):
    with open(path, "rb", opener=_open_nonblocking) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("expected a regular JSON file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"JSON exceeds the {limit} byte input limit")
    try:
        return json.loads(
            data.decode("utf-8-sig"),
            object_pairs_hook=unique_fields,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid UTF-8 JSON, duplicate field, or non-standard constant") from exc
