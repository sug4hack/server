"""Select and verify the runtime subset of the shared Linux wheel lock."""

import hashlib
import re
import sys
from importlib.metadata import distributions
from pathlib import Path


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def entries(path, pattern):
    result = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.fullmatch(pattern, line)
        if not match:
            raise ValueError(f"Malformed dependency entry in {path.name}")
        name = normalize(match[1])
        if name in result:
            raise ValueError(f"Duplicate dependency: {name}")
        result[name] = match
    if not result:
        raise ValueError(f"Empty dependency input: {path.name}")
    return result


PIN = r"([A-Za-z0-9][A-Za-z0-9_.-]*)==([A-Za-z0-9.!+_-]+)"
WHEEL = (
    r"([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[a-z0-9,-]+\])?==([A-Za-z0-9.!+_-]+)"
    r" --hash=sha256:([a-f0-9]{64}) # ([A-Za-z0-9_.+-]+\.whl)"
)


def select(constraints, lock):
    pins = entries(constraints, PIN)
    locked = entries(lock, WHEEL)
    for name, pin in pins.items():
        if name not in locked or locked[name][2] != pin[2]:
            raise ValueError(f"Runtime lock missing or mismatched dependency: {name}")
    return "\n".join(locked[name][0] for name in sorted(pins)) + "\n"


def verify_files(lock, wheelhouse):
    expected = {}
    for match in entries(lock, WHEEL).values():
        digest, filename = match[3], match[4]
        if filename in expected:
            raise ValueError(f"Duplicate wheel filename: {filename}")
        expected[filename] = digest
    actual = {path.name for path in wheelhouse.iterdir()}
    if missing := sorted(expected.keys() - actual):
        raise ValueError(f"Missing runtime wheels: {', '.join(missing)}")
    if extra := sorted(actual - expected.keys()):
        raise ValueError(f"Unexpected runtime wheels: {', '.join(extra)}")
    for name, digest in sorted(expected.items()):
        path = wheelhouse / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Invalid runtime wheel file: {name}")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Runtime wheel checksum mismatch: {name}")


def verify_installed(constraints):
    expected = {name: match[2] for name, match in entries(constraints, PIN).items()}
    installed = {}
    for distribution in distributions():
        name = normalize(distribution.metadata["Name"])
        if name == "pip":
            continue
        if name in installed:
            raise ValueError(f"Duplicate installed dependency: {name}")
        installed[name] = distribution.version
    if installed != expected:
        raise ValueError("Installed runtime inventory differs from constraints")
    return "".join(
        f"{name}=={version}\n" for name, version in sorted(installed.items())
    )


if __name__ == "__main__":
    command, *paths = sys.argv[1:]
    if command == "select":
        print(select(*map(Path, paths)), end="")
    elif command == "verify-files":
        verify_files(*map(Path, paths))
    elif command == "verify-installed":
        print(verify_installed(*map(Path, paths)), end="")
    else:
        raise SystemExit(f"Unsupported runtime wheel command: {command}")
