"""Shared offline checks for schema-validated synthetic fixtures only."""
from datetime import datetime
import re

from jsonschema import FormatChecker


# Use an instance-local profile. The pinned jsonschema core can omit both
# implementations, and installing optional packages must not change the result.
FIXTURE_FORMATS = FormatChecker(formats=[])


@FIXTURE_FORMATS.checks("date-time", raises=ValueError)
def utc_timestamp(value):
    if not isinstance(value, str):
        return True  # The schema's type keyword handles non-strings.
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z", value):
        return False
    datetime.fromisoformat(value)  # Check the calendar and clock as well as the spelling.
    return True


@FIXTURE_FORMATS.checks("uri")
def reserved_uri(value):
    # Canonical reserved HTTPS authority, then only URI path characters and
    # complete percent triplets. Never normalize or dereference the locator.
    return not isinstance(value, str) or re.fullmatch(
        r"https://example\.invalid(?:/(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})*)?",
        value) is not None


def fixture_errors(records, other_ids):
    """IDs are unique across fixtures. Field paths are local to one record."""
    errors = []
    identities = list(other_ids)
    for record in records:
        identities.append(record["id"])
        paths = set()
        for claim in record["claims"]:
            identities.append(claim["id"])
            if claim["path"] in paths:
                errors.append("synthetic record: duplicate claim path")
            paths.add(claim["path"])
            if claim["evidence"]["verification"] != "not_verified":
                errors.append("bootstrap claims cannot be independently reproduced")
    if len(set(identities)) != len(identities):
        errors.append("duplicate fixture or claim identity")
    return errors
