"""Deterministic capture-level partitioning and train-only row sampling."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from random import Random

SPLIT_WEIGHTS = {"train": 3, "validation": 1, "test": 1}


def grouped_split(
    class_counts: Mapping[str, Mapping[int, int]], *, seed: int
) -> dict[str, list[str]]:
    """Assign nonempty captures, reserving both classes before balancing group counts."""
    ids = sorted(class_counts)
    Random(seed).shuffle(ids)
    by_class: dict[tuple[int, ...], list[str]] = {(0, 1): [], (0,): [], (1,): []}
    for capture_id in ids:
        labels = tuple(label for label in (0, 1) if class_counts[capture_id].get(label, 0))
        if labels:
            by_class[labels].append(capture_id)

    mixed, benign, malicious = by_class[(0, 1)], by_class[(0,)], by_class[(1,)]
    if len(mixed) + min(len(benign), len(malicious)) < len(SPLIT_WEIGHTS):
        raise ValueError("cannot split captures into train, validation and test with both classes")

    groups: dict[str, list[str]] = {}
    for split in SPLIT_WEIGHTS:
        groups[split] = [mixed.pop()] if mixed else [benign.pop(), malicious.pop()]

    remaining = set(mixed + benign + malicious)
    for capture_id in ids:
        if capture_id in remaining:
            split = min(groups, key=lambda name: len(groups[name]) / SPLIT_WEIGHTS[name])
            groups[split].append(capture_id)
    return {split: sorted(captures) for split, captures in groups.items()}


@dataclass(slots=True)
class TrainSampler:
    """Uniform sampling without replacement per class, preserving input order."""

    available: dict[int, int]
    limit: int
    seed: int
    _remaining: dict[int, int] = field(init=False)
    _quota: dict[int, int] = field(init=False)
    _rng: Random = field(init=False)

    def __post_init__(self) -> None:
        self._remaining = self.available.copy()
        self._quota = {label: min(self.limit, count) for label, count in self.available.items()}
        self._rng = Random(self.seed)

    def keep(self, label: int) -> bool:
        remaining = self._remaining[label]
        if remaining == 0:
            raise ValueError("training input changed during dataset preparation")
        quota = self._quota[label]
        self._remaining[label] -= 1
        if quota == remaining or (quota > 0 and self._rng.randrange(remaining) < quota):
            self._quota[label] -= 1
            return True
        return False
