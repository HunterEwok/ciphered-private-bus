# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""How often each line of the library runs, as `llvm-cov export --format=lcov` reports it."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

SOURCE_FILE, COUNTED_LINE = "SF:", "DA:"
WHOLE = 100


@dataclass(frozen=True)
class ReachedLines:
    """The lines with code of each file, and how often each one ran. A file goes by the name it has in the
    repository, such as crates/cpb/src/lib.rs."""

    files: Mapping[str, Mapping[int, int]]

    @classmethod
    def read(cls, report: str, folder: str = "crates/") -> ReachedLines:
        """Reads a report, of which only the files in the folder of the repository count."""
        files: dict[str, dict[int, int]] = {}
        counts: dict[int, int] = {}
        for line in report.splitlines():
            if line.startswith(SOURCE_FILE):
                name = f"/{line.removeprefix(SOURCE_FILE)}"
                _, inside, rest = name.rpartition(f"/{folder}")
                counts = files.setdefault(f"{folder}{rest}", {}) if inside else {}
            elif line.startswith(COUNTED_LINE):
                number, count, *_ = line.removeprefix(COUNTED_LINE).split(",")
                counts[int(number)] = counts.get(int(number), 0) + int(count)
        return cls(files)

    def of_file(self, name: str) -> Mapping[int, int]:
        return self.files.get(name, {})

    def together_with(self, other: ReachedLines) -> ReachedLines:
        """What the runs of both reports reach."""
        files = {}
        for name in {**self.files, **other.files}:
            one, two = self.of_file(name), other.of_file(name)
            files[name] = {line: one.get(line, 0) + two.get(line, 0) for line in {**one, **two}}
        return ReachedLines(files)

    def said(self) -> str:
        """The share of the lines that ran, in words."""
        return f"{self.share():.2f} % ({sum(map(bool, self.counts()))} of {len(self.counts())} lines)"

    def share(self) -> float:
        """The share of the lines that ran, in per cent."""
        return sum(map(bool, self.counts())) * WHOLE / max(1, len(self.counts()))

    def counts(self) -> list[int]:
        return [count for lines in self.files.values() for count in lines.values()]

    def not_reached(self) -> list[str]:
        """The lines that never ran, one file a line."""
        found = []
        for name, counts in sorted(self.files.items()):
            lines = [str(line) for line, count in sorted(counts.items()) if not count]
            if lines:
                found.append(f"{name}: {' '.join(lines)}")
        return found
