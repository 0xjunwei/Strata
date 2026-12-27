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


def sql_key(column, precise):
    # Only internal column names, never a query parameter.
    return f"rtrim({column},'Z')" if precise else column


def order(db, column):
    # Preserve the original covering indexes on existing and FILETIME-only cases.
    precise = db.execute("SELECT 1 FROM sqlite_master WHERE type='index' "
                         "AND tbl_name='events' AND name='chronology_ns'").fetchone()
    return sql_key(column, precise)
