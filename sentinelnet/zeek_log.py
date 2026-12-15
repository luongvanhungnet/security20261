"""Stream Zeek JSON Lines or header-based TSV into normalized records."""

import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from .connection import Connection, InvalidField

_INVALID_UTF8 = re.compile(r"[\udc80-\udcff]")


@dataclass(slots=True)
class NormalizationReport:
    accepted: int = 0
    rejected: int = 0
    reasons: dict[str, int] = field(default_factory=dict)

    def reject(self, reason: str) -> None:
        self.rejected += 1
        self.reasons[reason] = self.reasons.get(reason, 0) + 1


class InvalidRow(ValueError):
    """A data line cannot be decoded as a Zeek record."""


def normalize_log(
    lines: Iterable[str],
    capture_id: str,
    write_record: Callable[[Connection], None],
) -> NormalizationReport:
    """Write valid rows in input order and count each rejection by its first error."""
    if not capture_id.strip():
        raise ValueError("capture_id must not be blank")

    def parse_row(row: Mapping[str, object]) -> Connection:
        return Connection.from_zeek(row, capture_id)

    return _normalize_rows(_read_rows(lines), parse_row, write_record)


def read_normalized_log(
    lines: Iterable[str], write_record: Callable[[Connection], None]
) -> NormalizationReport:
    """Read SentinelNet JSON Lines with the capture ID supplied by each row."""
    return _normalize_rows(
        read_json_rows(lines), Connection.from_normalized, write_record
    )


def read_json_rows(lines: Iterable[str]) -> Iterator[Mapping[str, object] | InvalidRow]:
    """Read JSON Lines, skipping blanks and yielding an error for each malformed row."""
    return _read_rows(lines, allow_tsv=False)


def _normalize_rows(
    rows: Iterable[Mapping[str, object] | InvalidRow],
    parse_row: Callable[[Mapping[str, object]], Connection],
    write_record: Callable[[Connection], None],
) -> NormalizationReport:
    report = NormalizationReport()
    for row in rows:
        if isinstance(row, InvalidRow):
            report.reject(str(row))
            continue
        try:
            record = parse_row(row)
        except InvalidField as error:
            report.reject(str(error))
            continue
        write_record(record)
        report.accepted += 1
    return report


@dataclass(slots=True)
class ZeekTSV:
    """Header and value decoding for Zeek text logs."""

    separator: str = "\t"
    unset: str = "-"
    empty: str = "(empty)"
    fields: tuple[str, ...] = ()

    def read_header(self, line: str) -> None:
        if line.startswith("#separator "):
            self.separator = re.sub(
                r"\\x([0-9a-fA-F]{2})",
                lambda match: chr(int(match[1], 16)),
                line.removeprefix("#separator "),
            ) or "\t"
            self.unset = "-"
            self.empty = "(empty)"
            self.fields = ()
            return
        directive, _, value = line.partition(self.separator)
        if directive == "#fields":
            fields = tuple(value.split(self.separator))
            self.fields = fields if all(fields) and len(set(fields)) == len(fields) else ()
        elif directive == "#unset_field":
            self.unset = value
        elif directive == "#empty_field":
            self.empty = value

    def read_row(self, line: str) -> Mapping[str, object]:
        return self.read_values(line.split(self.separator))

    def read_values(self, values: Sequence[str]) -> Mapping[str, object]:
        if not self.fields:
            raise InvalidRow("missing_tsv_fields")
        if len(values) != len(self.fields):
            raise InvalidRow("tsv_column_count")
        return {
            name: self._decode(value)
            for name, value in zip(self.fields, values, strict=True)
        }

    def _decode(self, value: str) -> str | None:
        if value == self.unset:
            return None
        if value == self.empty:
            return ""
        return value


def _read_rows(
    lines: Iterable[str], *, allow_tsv: bool = True
) -> Iterator[Mapping[str, object] | InvalidRow]:
    tsv = ZeekTSV()
    is_tsv: bool | None = None if allow_tsv else False
    for raw_line in lines:
        if _INVALID_UTF8.search(raw_line):
            yield InvalidRow("invalid_utf8")
            continue
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        if is_tsv is None:
            is_tsv = line.startswith("#")
        if is_tsv and line.startswith("#"):
            tsv.read_header(line)
            continue
        try:
            row = tsv.read_row(line) if is_tsv else _read_json(line)
        except InvalidRow as error:
            yield error
        else:
            yield row


def _read_json(line: str) -> Mapping[str, object]:
    try:
        row = json.loads(line)
    except (ValueError, RecursionError):
        raise InvalidRow("invalid_json") from None
    if not isinstance(row, dict):
        raise InvalidRow("json_not_object")
    return row
