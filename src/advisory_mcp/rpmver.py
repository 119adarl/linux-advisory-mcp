"""RPM version comparison, following rpm's rpmvercmp rules.

"Is this host patched?" is a version comparison, and RPM versions do not sort as
strings or as semantic versions: 5.14.0-70.el9 is older than 5.14.0-284.el9, and
1.0~rc1 is older than 1.0. This module implements the same ordering rpm uses.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_SEGMENT = re.compile(r"(\d+|[a-zA-Z]+|~|\^)")


def rpmvercmp(a: str, b: str) -> int:
    """Compare two version or release strings. Returns -1, 0 or 1."""
    if a == b:
        return 0
    xs, ys = _SEGMENT.findall(a), _SEGMENT.findall(b)
    i = 0
    while i < len(xs) or i < len(ys):
        x = xs[i] if i < len(xs) else None
        y = ys[i] if i < len(ys) else None
        # Tilde sorts before everything, including the end of the string.
        if x == "~" or y == "~":
            if x != "~":
                return 1
            if y != "~":
                return -1
            i += 1
            continue
        # Caret sorts after the end of the string but before any other segment.
        if x == "^" or y == "^":
            if x is None:
                return -1
            if y is None:
                return 1
            if x != "^":
                return 1
            if y != "^":
                return -1
            i += 1
            continue
        if x is None:
            return -1
        if y is None:
            return 1
        x_num, y_num = x.isdigit(), y.isdigit()
        if x_num and y_num:
            xi, yi = int(x), int(y)
            if xi != yi:
                return 1 if xi > yi else -1
        elif x_num != y_num:
            return 1 if x_num else -1  # numeric segments are newer than alphabetic ones
        elif x != y:
            return 1 if x > y else -1
        i += 1
    return 0


@dataclass(frozen=True)
class EVR:
    epoch: int | None  # None means "not stated", as in default `rpm -qa` output
    version: str
    release: str

    def __str__(self) -> str:
        prefix = f"{self.epoch}:" if self.epoch else ""
        return f"{prefix}{self.version}-{self.release}"


def compare_evr(a: EVR, b: EVR) -> int:
    """Compare epoch, then version, then release. An unstated epoch is assumed equal to the other side's."""
    if a.epoch is not None and b.epoch is not None and a.epoch != b.epoch:
        return 1 if a.epoch > b.epoch else -1
    return rpmvercmp(a.version, b.version) or rpmvercmp(a.release, b.release)


_ARCHES = {"x86_64", "aarch64", "ppc64le", "s390x", "i686", "noarch", "src"}


@dataclass(frozen=True)
class Package:
    name: str
    evr: EVR
    arch: str | None


def parse_evr(text: str) -> EVR:
    """Parse "[epoch:]version-release"."""
    text = text.strip()
    epoch = None
    if ":" in text:
        head, text = text.split(":", 1)
        if not head.isdigit():
            raise ValueError(f"bad epoch in {text!r}")
        epoch = int(head)
    if "-" not in text:
        raise ValueError("expected version-release, for example 3.0.7-27.el9")
    version, release = text.rsplit("-", 1)
    if not version or not release:
        raise ValueError("expected version-release, for example 3.0.7-27.el9")
    return EVR(epoch, version, release)


def parse_nevra(line: str) -> Package:
    """Parse one line of `rpm -qa` output: name-[epoch:]version-release[.arch]."""
    line = line.strip()
    if line.endswith(".rpm"):
        line = line[:-4]
    arch = None
    if "." in line and line.rsplit(".", 1)[1] in _ARCHES:
        line, arch = line.rsplit(".", 1)
    parts = line.rsplit("-", 2)
    if len(parts) != 3 or not all(parts):
        raise ValueError(f"cannot parse {line!r} as name-version-release")
    name, version, release = parts
    epoch = None
    if ":" in version:
        head, version = version.split(":", 1)
        if not head.isdigit():
            raise ValueError(f"bad epoch in {line!r}")
        epoch = int(head)
    return Package(name, EVR(epoch, version, release), arch)
