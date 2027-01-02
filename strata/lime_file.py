"""File-order LiME v1 coverage derived only from validated segment coordinates."""
from . import core_file

HEADER, DATA = "LiME header", "Range data"
_FILTERS = {"all": (HEADER, DATA), "headers": (HEADER,), "data": (DATA,)}
SCOPES = tuple(_FILTERS)
COLUMNS = ("kind", "file_offset", "file_end", "bytes", "segment", "header_offset", "mapped_start", "mapped_end")
SCOPE = ("Decimal file offsets and physical address ends are inclusive. Each header describes the following "
         "segment. Only range data maps to physical memory. Physical gaps have no stored bytes.")
FIELDS = (("Magic", 0, 3), ("Version", 4, 7), ("First physical address", 8, 15),
          ("Last physical address", 16, 23), ("Reserved", 24, 31))


def partition(regions):
    # _check_coordinates has already established exact file coverage and header widths.
    rows = []
    for r in regions:
        ref = dict(segment=r.index, header_offset=str(r.header))
        rows.append(dict(kind=HEADER, file_offset=str(r.header), file_end=str(r.file-1), bytes=str(r.file-r.header),
                         mapped_start=None, mapped_end=None, **ref))
        rows.append(dict(kind=DATA, file_offset=str(r.file), file_end=str(r.file+r.length-1), bytes=str(r.length),
                         mapped_start=hex(r.base), mapped_end=hex(r.base+r.length-1), **ref))
    return rows


def field_at(row, pos):
    start = int(row["file_offset"])
    for name, first, last in FIELDS:
        if first <= pos-start <= last:
            return dict(name=name, file_offset=str(start+first), file_end=str(start+last))
    raise ValueError("Offset outside LiME header.")


def review(db, args, *, full=False):
    return core_file.review(db, args, full=full, name="LiME v1", marker=None, filters=_FILTERS, interpretation=SCOPE)


def export(db, args, fmt):
    data = review(db, args, full=True)
    return core_file.export(data, fmt, COLUMNS, map_check=data["coverage"]["Map check"])
