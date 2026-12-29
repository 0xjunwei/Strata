"""Exact UTC order shared by case queries, findings and cross-case merges.

Seven fractional digits are canonical for 100 ns ticks. Use nine only if
the last two digits carry information. The terminal Z sorts after digits,
so omit that suffix from comparison keys. No floating point or rounding.
"""


def fraction(digits):
    return digits.ljust(9, "0") if digits[7:].strip("0") else digits[:7].ljust(7, "0")


def key(stamp):
    return stamp.removesuffix("Z") if stamp else ""


def canonical(stamp):
    from .evtx import clock_time

    if not isinstance(stamp, str):
        return False
    if len(stamp) == 30 and stamp[-1] == "Z":
        tail = stamp[-3:-1]
        return (tail.isascii() and tail.isdigit() and tail != "00"
                and clock_time(stamp[:27]+"Z") == stamp[:27]+"Z")
    return clock_time(stamp) == stamp


def _coverage_key(stamp):
    """Compare explicit UTC only, including older spellings. Keep the stored text for citation."""
    from .evtx import clock_time

    if not isinstance(stamp, str) or len(stamp) > 35:
        return None
    if stamp.endswith("+00:00"):
        stamp = stamp[:-6] + "Z"
    if not stamp.endswith("Z"):
        return None
    whole, dot, digits = stamp[:-1].partition(".")
    if dot and not (1 <= len(digits) <= 9 and digits.isascii() and digits.isdigit()):
        return None
    if len(whole) != 19 or not clock_time(whole + "Z"):
        return None
    return whole + "." + digits.ljust(9, "0")


def coverage_bounds(inputs):
    """Count inputs sharing each endpoint. Cite the lowest source ID, independent of path order."""
    result = {"first": None, "last": None, "unverified_inputs": 0}
    keys = {}
    for source in inputs:
        first, last = source.get("first"), source.get("last")
        undated = source.get("undated")
        if first is None and last is None and (undated is None or undated == source["n"]):
            continue
        start, end = _coverage_key(first), _coverage_key(last)
        if (not start or not end or start > end or not source["n"]
                or (undated is not None and undated == source["n"])):
            result["unverified_inputs"] += 1
            continue
        identity = source.get("id")
        if type(identity) is not int or not 0 < identity < 2**53:
            identity = None
        for field, value in (("first", start), ("last", end)):
            current = result[field]
            if current and keys[field] == value:
                current["inputs"] += 1
                if identity and (not current["source_id"] or identity < current["source_id"]):
                    current.update(time=source[field], source_id=identity)
            elif not current or (value < keys[field] if field == "first" else value > keys[field]):
                result[field] = {"time": source[field], "source_id": identity, "inputs": 1}
                keys[field] = value
    return result


def sql_key(column, precise):
    # Only internal column names, never a query parameter.
    return f"rtrim({column},'Z')" if precise else column


def order(db, column):
    # Preserve the original covering indexes on existing and FILETIME-only cases.
    precise = db.execute("SELECT 1 FROM sqlite_master WHERE type='index' "
                         "AND tbl_name='events' AND name='chronology_ns'").fetchone()
    return sql_key(column, precise)
