"""The normalized connection schema and Zeek field validation."""

from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import ip_address
from math import isfinite


@dataclass(frozen=True, slots=True)
class Connection:
    capture_id: str
    uid: str
    ts: float
    orig_h: str
    orig_p: int
    resp_h: str
    resp_p: int
    proto: str
    service: str | None
    duration: float | None
    orig_bytes: int | None
    resp_bytes: int | None
    orig_pkts: int | None
    resp_pkts: int | None
    conn_state: str | None
    orig_ip_bytes: int | None = None
    resp_ip_bytes: int | None = None
    missed_bytes: int | None = None
    history: str | None = None

    @classmethod
    def from_zeek(cls, row: Mapping[str, object], capture_id: str) -> "Connection":
        return cls._from_row(row, capture_id, endpoint_prefix="id.")

    @classmethod
    def from_normalized(cls, row: Mapping[str, object]) -> "Connection":
        capture_id = _text(_required(row, "capture_id"), "capture_id")
        return cls._from_row(row, capture_id, endpoint_prefix="")

    @classmethod
    def _from_row(
        cls, row: Mapping[str, object], capture_id: str, *, endpoint_prefix: str
    ) -> "Connection":
        orig_h, orig_p, resp_h, resp_p = (
            endpoint_prefix + field for field in ("orig_h", "orig_p", "resp_h", "resp_p")
        )
        return cls(
            capture_id=capture_id,
            uid=_text(_required(row, "uid"), "uid"),
            ts=_number(_required(row, "ts"), "ts"),
            orig_h=_address(_required(row, orig_h), orig_h),
            orig_p=_port(_required(row, orig_p), orig_p),
            resp_h=_address(_required(row, resp_h), resp_h),
            resp_p=_port(_required(row, resp_p), resp_p),
            proto=_text(_required(row, "proto"), "proto"),
            service=_optional_text(row.get("service"), "service"),
            duration=_duration(row.get("duration")),
            orig_bytes=_optional_count(row.get("orig_bytes"), "orig_bytes"),
            resp_bytes=_optional_count(row.get("resp_bytes"), "resp_bytes"),
            orig_pkts=_optional_count(row.get("orig_pkts"), "orig_pkts"),
            resp_pkts=_optional_count(row.get("resp_pkts"), "resp_pkts"),
            conn_state=_optional_text(row.get("conn_state"), "conn_state"),
            orig_ip_bytes=_optional_count(row.get("orig_ip_bytes"), "orig_ip_bytes"),
            resp_ip_bytes=_optional_count(row.get("resp_ip_bytes"), "resp_ip_bytes"),
            missed_bytes=_optional_count(row.get("missed_bytes"), "missed_bytes"),
            history=_optional_text(row.get("history"), "history"),
        )


class InvalidField(ValueError):
    """A row is missing a required value or contains an invalid field."""


def _required(row: Mapping[str, object], field: str) -> object:
    value = row.get(field)
    if value is None:
        raise InvalidField(f"missing_field:{field}")
    return value


def _text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InvalidField(f"invalid_field:{field}")
    return value


def _optional_text(value: object, field: str) -> str | None:
    if value is None:
        return None
    if value == "":
        return ""
    return _text(value, field)


def _address(value: object, field: str) -> str:
    try:
        return str(ip_address(_text(value, field)))
    except ValueError:
        raise InvalidField(f"invalid_field:{field}") from None


def _number(value: object, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise InvalidField(f"invalid_field:{field}")
    try:
        number = float(value)
    except (ValueError, OverflowError):
        raise InvalidField(f"invalid_field:{field}") from None
    if not isfinite(number):
        raise InvalidField(f"invalid_field:{field}")
    return number


def _count(value: object, field: str) -> int:
    if type(value) is int:
        number = value
    elif isinstance(value, str) and value.isascii() and value.isdecimal():
        try:
            number = int(value)
        except ValueError:
            raise InvalidField(f"invalid_field:{field}") from None
    else:
        raise InvalidField(f"invalid_field:{field}")
    if number < 0:
        raise InvalidField(f"invalid_field:{field}")
    return number


def _port(value: object, field: str) -> int:
    number = _count(value, field)
    if number > 65535:
        raise InvalidField(f"invalid_field:{field}")
    return number


def _duration(value: object) -> float | None:
    if value is None:
        return None
    number = _number(value, "duration")
    if number < 0:
        raise InvalidField("invalid_field:duration")
    return number


def _optional_count(value: object, field: str) -> int | None:
    return None if value is None else _count(value, field)
