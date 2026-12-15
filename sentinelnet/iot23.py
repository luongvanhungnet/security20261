"""Parse labeled IoT-23 v1 connections and report rejected rows."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .connection import Connection, InvalidField
from .zeek_log import InvalidRow, ZeekTSV

LABELS = {"Benign": 0, "Malicious": 1}
_MERGED_FIELDS = ("tunnel_parents", "label", "detailed-label")


@dataclass(frozen=True, slots=True)
class LabeledConnection:
    connection: Connection
    label: int


@dataclass(slots=True)
class LabelReport:
    accepted_by_class: dict[int, int] = field(default_factory=lambda: {0: 0, 1: 0})
    missing_labels: int = 0
    invalid_labels: int = 0
    other_rejections: dict[str, int] = field(default_factory=dict)


def read_iot23(
    lines: Iterable[str],
    capture_id: str,
    write_record: Callable[[LabeledConnection], None],
) -> LabelReport:
    """Emit valid labeled connections in input order using the Zeek normalizer."""
    if not capture_id.strip():
        raise ValueError("capture_id must not be blank")

    report = LabelReport()
    tsv = ZeekTSV()
    has_header = False
    label_index = 0
    combined_label_tail = False
    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        if line.startswith("#"):
            tsv.read_header(line)
            if line.startswith("#fields" + tsv.separator):
                _expand_label_header(tsv)
                if "label" not in tsv.fields:
                    raise ValueError("expected an IoT-23 #fields header containing label")
                has_header = True
                label_index = tsv.fields.index("label")
                combined_label_tail = (
                    label_index > 0
                    and tsv.fields[label_index - 1:label_index + 2] == _MERGED_FIELDS
                )
            continue
        if not tsv.fields:
            raise ValueError("expected an IoT-23 #fields header before data")

        values = line.split(tsv.separator)
        if combined_label_tail:
            tunnel_index = label_index - 1
            if tunnel_index < len(values):
                parts = values[tunnel_index].split(maxsplit=2)
                if len(parts) > 1:
                    values[tunnel_index:tunnel_index + 1] = parts

        label = values[label_index].strip() if label_index < len(values) else ""
        if label in ("", tsv.unset, tsv.empty):
            report.missing_labels += 1
            continue
        if label not in LABELS:
            report.invalid_labels += 1
            continue
        # A binary label is sufficient when only trailing detailed-label is absent.
        if len(values) == len(tsv.fields) - 1 and tsv.fields[-1] == "detailed-label":
            values.append(tsv.unset)
        try:
            row = tsv.read_values(values)
            connection = Connection.from_zeek(row, capture_id)
        except (InvalidRow, InvalidField) as error:
            reason = str(error)
            report.other_rejections[reason] = report.other_rejections.get(reason, 0) + 1
            continue
        target = LABELS[label]
        write_record(LabeledConnection(connection, target))
        report.accepted_by_class[target] += 1

    if not has_header:
        raise ValueError("missing IoT-23 #fields header")
    return report


def _expand_label_header(tsv: ZeekTSV) -> None:
    if not tsv.fields or tuple(tsv.fields[-1].split()) != _MERGED_FIELDS:
        return
    fields = tsv.fields[:-1] + _MERGED_FIELDS
    if len(set(fields)) != len(fields):
        raise ValueError("duplicate field in IoT-23 #fields header")
    tsv.fields = fields
