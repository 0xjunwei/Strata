"""Summarize bounded evidence for one computer, startup partition and logon ID."""
from collections import Counter
from itertools import chain

from . import observables
from .log_coverage import computer_key, correlation_computer_key


_KINDS = frozenset(("logon", "end", "logoff", "privilege", "process", "reconnect", "disconnect"))


def _parts(account):
    value = observables.windows_key(account)
    if "\\" in value:
        domain, _, user = value.partition("\\")
        return user, domain
    if value.count("@") == 1:
        user, _, domain = value.partition("@")
        if user and domain:
            return user, domain
    return value, ""


def merge_account(a, b):
    """Retain a recorded spelling, preferring qualified names. None means conflict."""
    if a is None or b is None:
        return None
    if not a or not b:
        return a or b
    user, domain = _parts(a)
    other_user, other_domain = _parts(b)
    if user != other_user or (domain and other_domain and domain != other_domain):
        return None
    return b if other_domain and not domain else a


def _merge(a, b, normalize):
    """Compare nonempty values without choosing a winner after disagreement."""
    if a is None or (a and b and normalize(a) != normalize(b)):
        return None
    return a or b


def _domain_pair(short, qualified):
    """Recognize one short domain and a valid DNS form for the same username."""
    if not short or not qualified:
        return False
    user, domain = _parts(short)
    other_user, dns = _parts(qualified)
    if not user or user != other_user or domain != dns.partition(".")[0]:
        return False
    try:
        return "." in dns.removesuffix(".") and observables.key("domain", dns) == dns.removesuffix(".")
    except ValueError:
        return False


def summarize(rows):
    """Fold a nonempty stream ordered by event UTC and row ID in constant space.

    A missing start or end is a gap in the available evidence. Neither the
    first nor the last observation can stand in for that missing endpoint.
    """
    rows = iter(rows)
    head = next(rows, None)
    if head is None:
        raise ValueError("Choose at least one logon observation.")
    host = computer_key(head["computer"])
    usable = correlation_computer_key(head["computer"], exact=True)
    luid, boot_id = head["luid"], head["boot_id"]
    counts = Counter()
    short = qualified = sid = logon_type = address = ""
    same_sid = bool(observables.sid(head["sid"]))
    start = end = start_id = end_id = None
    first = last = head["time"]
    first_nonprivilege = None
    unplaced = conflict = False
    account_warnings = set()

    for row in chain((head,), rows):
        kind, stamp = row["kind"], row["time"]
        if (kind not in _KINDS or row["luid"] != luid or row["boot_id"] != boot_id
                or computer_key(row["computer"]) != host):
            raise ValueError("Inconsistent logon observation group.")
        if stamp and last and stamp < last:
            raise ValueError("Logon observations must be in recorded time order.")
        counts[kind] += 1
        unplaced |= bool(row["unplaced"] or not stamp or not usable)
        conflict |= bool(row["conflict"])
        if row.get("account_warning"):
            account_warnings.add(row["account_warning"])
        last = stamp
        # Keep each spelling class separately so a second domain in either
        # class remains a conflict, even after an apparent short/DNS pair.
        account = row["account"]
        domain = _parts(account)[1]
        same_sid &= bool(domain and row["sid"] == head["sid"])
        if "." in domain:
            qualified = merge_account(account, qualified) if kind == "logon" else merge_account(qualified, account)
        else:
            short = merge_account(short, account)
        sid = _merge(sid, row["sid"], observables.sid)
        if kind in ("logon", "end"):
            logon_type = _merge(logon_type, row["logon_type"], int)
        if kind != "privilege" and first_nonprivilege is None:
            first_nonprivilege = stamp
        if kind == "logon":
            # Only a unique 4624 can supply the logon address. A reconnect
            # describes its own client and may come from another endpoint.
            start, start_id, address = stamp, row["id"], row["address"]
        elif kind == "end":
            end, end_id = stamp, row["id"]

    account = merge_account(short, qualified)
    domain_pair = same_sid and not conflict and not account_warnings and _domain_pair(short, qualified)
    if domain_pair:
        account = qualified
    problems = sorted(account_warnings)
    if unplaced:
        if not host:
            problems.append("The computer name is unavailable.")
        elif not usable:
            problems.append("Unusable computer name. This observation cannot be linked by logon ID.")
        if not first:
            problems.append("The event time is unavailable.")
        if first and usable:
            problems.append("The event shares a timestamp with a startup marker.")
    if conflict:
        problems.append("A process record contains conflicting creator and target identities.")
    if account is None:
        problems.append("Account names or domains differ.")
    if sid is None:
        problems.append("Account SIDs differ.")
    if logon_type is None:
        problems.append("Logon types differ.")
    if counts["logon"] > 1:
        problems.append("Multiple 4624 logons share this ID.")
        start = start_id = None
        address = ""
    if counts["end"] > 1:
        problems.append("Multiple 4634 end records share this ID.")
        end = end_id = None

    if start and end and start >= end:
        problems.append("The 4634 end time is at or before the 4624 logon time.")
    else:
        if start and first_nonprivilege and first_nonprivilege < start:
            problems.append("Activity was logged before the 4624 logon.")
        if end and last and last > end:
            problems.append("Activity was logged after the 4634 end record.")

    if problems:
        state = "review"
    elif not start:
        state = "no_start"
    elif not end:
        state = "no_end"
    else:
        state = "ended"

    if domain_pair:
        problems.append("Short and fully qualified domain names differ. Every record carries the same SID.")
    # A 4672 can be recorded before the matching 4624. Preserve that order
    # and flag it without inferring the logon time from the privilege event.
    if start and first and first < start and first_nonprivilege == start:
        problems.append("A 4672 privilege record precedes the 4624 logon. Check both timestamps.")
    if not counts["logon"]:
        problems.append("No 4624 logon record was found.")
    if not counts["end"]:
        problems.append("A 4647 logoff request does not confirm an end. No 4634 was found."
                        if counts["logoff"] else "No 4634 end record was found.")

    return dict(computer=head["computer"], luid=luid, account="" if account_warnings else (account or ""), sid=sid or "",
                logon_type=logon_type or "", address=address, state=state, first=first, last=last,
                start=start, end=end, observations=counts.total(), processes=counts["process"],
                privileges=counts["privilege"], reconnects=counts["reconnect"],
                disconnects=counts["disconnect"], starts=counts["logon"], ends=counts["end"],
                problems=problems, boot_id=boot_id, first_id=head["id"], start_id=start_id, end_id=end_id)
