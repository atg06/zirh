"""Tiny path-query language for structured documents.

    jobs.*.steps.*.uses          '*'  = any key / list index (one level)
    **.securityContext.privileged '**' = any depth (zero or more levels)
    mcpServers|servers.*.command 'a|b' = alternative keys at one level
    spec.containers.0.image       digits index lists
    ''  or  '.'                   the current node itself

Keys that contain dots can be written with backticks: `a.b`.
"""

from __future__ import annotations

from typing import Any, Iterator

MAX_VISITS = 500_000


class QueryError(ValueError):
    pass


def parse_query(q: str) -> tuple:
    q = (q or "").strip()
    if q in ("", "."):
        return ()
    segs, buf, in_tick = [], [], False
    for ch in q:
        if ch == "`":
            in_tick = not in_tick
        elif ch == "." and not in_tick:
            segs.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if in_tick:
        raise QueryError(f"unbalanced backtick in query: {q!r}")
    segs.append("".join(buf))
    if any(s == "" for s in segs):
        raise QueryError(f"empty segment in query: {q!r}")
    return tuple(segs)


def _children(value: Any) -> Iterator[tuple]:
    if isinstance(value, dict):
        yield from value.items()
    elif isinstance(value, list):
        yield from enumerate(value)


def _step(value: Any, seg: str) -> Iterator[tuple]:
    if seg == "*":
        yield from _children(value)
        return
    for alt in seg.split("|"):
        if isinstance(value, dict):
            if alt in value:
                yield alt, value[alt]
        elif isinstance(value, list) and alt.isdigit():
            i = int(alt)
            if i < len(value):
                yield i, value[i]


def select(value: Any, segs: tuple, base: tuple = ()) -> list[tuple]:
    """Return [(path, value)] for every node matching the query segments."""
    out: list[tuple] = []
    seen: set = set()
    visits = [0]

    def rec(v: Any, i: int, path: tuple) -> None:
        visits[0] += 1
        if visits[0] > MAX_VISITS:
            return
        if i == len(segs):
            if path not in seen:
                seen.add(path)
                out.append((path, v))
            return
        seg = segs[i]
        if seg == "**":
            rec(v, i + 1, path)  # zero levels
            for k, child in _children(v):
                rec(child, i, path + (k,))
            return
        for k, child in _step(v, seg):
            rec(child, i + 1, path + (k,))

    rec(value, 0, tuple(base))
    return out
