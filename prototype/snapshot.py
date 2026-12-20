# SPDX-FileCopyrightText: 2026 Context Integrity Kit contributors
# SPDX-License-Identifier: Apache-2.0

"""Bounded local reads and strict JSON for the Linux scratch prototype."""

from contextlib import ExitStack
from decimal import Decimal, InvalidOperation
from hashlib import sha256
import errno
import json
import os
import re
import stat


SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}\Z")
MAX_FILE = 512 * 1024
MAX_TOTAL = 2 * 1024 * 1024
MAX_READS = 96


class InputProblem(Exception):
    def __init__(self, state):
        super().__init__(state)
        self.state = state


def signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def parts(reference):
    if not isinstance(reference, str) or len(reference) > 512:
        raise InputProblem("boundary")
    names = reference.split("/")
    if len(names) > 8 or any(not SEGMENT.fullmatch(part) for part in names):
        raise InputProblem("boundary")
    return names


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n"


def object_without_duplicates(items):
    data = {}
    for key, value in items:
        if key in data:
            raise InputProblem("invalid")
        data[key] = value
    return data


def finite_number(value):
    number = Decimal(value)
    if not number.is_finite():
        raise InputProblem("invalid")
    return number


def load_json(data):
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=object_without_duplicates,
                           parse_int=finite_number, parse_float=finite_number, parse_constant=finite_number)
    except (UnicodeError, json.JSONDecodeError, InvalidOperation) as exc:
        raise InputProblem("invalid") from exc
    except RecursionError as exc:
        raise InputProblem("limit") from exc
    pending = [(value, 0)]
    seen = 0
    while pending:
        item, depth = pending.pop()
        seen += 1
        if seen > 9000 or depth > 18:
            raise InputProblem("limit")
        if isinstance(item, dict):
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
    return value


class Snapshot:
    def __init__(self, root):
        self.root = root
        self.files = {}
        self.attempts = 0
        self.total_bytes = 0

    def __enter__(self):
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.read_only = bool(os.fstatvfs(self.fd).f_flag & os.ST_RDONLY)
        return self

    def __exit__(self, *_):
        os.close(self.fd)

    def identify(self, directory, name):
        before = signature(os.fstat(directory))
        try:
            return os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError as exc:
            if self.read_only and signature(os.fstat(directory)) == before:
                raise InputProblem("missing") from exc
            raise InputProblem("unstable") from exc

    def read(self, reference, max_bytes=MAX_FILE):
        names = parts(reference)
        self.attempts += 1
        budget = min(max_bytes, MAX_TOTAL - self.total_bytes)
        if self.attempts > MAX_READS or budget < 0:
            raise InputProblem("limit")
        try:
            with ExitStack() as handles:
                directory = self.fd
                for name in names[:-1]:
                    initial = self.identify(directory, name)
                    if not stat.S_ISDIR(initial.st_mode):
                        raise InputProblem("boundary")
                    directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                        dir_fd=directory)
                    handles.callback(os.close, directory)
                    if signature(os.fstat(directory)) != signature(initial):
                        raise InputProblem("unstable")

                leaf = names[-1]
                initial = self.identify(directory, leaf)
                if not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1:
                    raise InputProblem("boundary")
                if initial.st_size > budget:
                    raise InputProblem("limit")
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                fd = os.open(leaf, flags, dir_fd=directory)
                with os.fdopen(fd, "rb") as stream:
                    original = signature(initial)
                    if signature(os.fstat(fd)) != original:
                        raise InputProblem("unstable")
                    data = stream.read(budget + 1)
                    self.total_bytes += len(data)
                    if len(data) > budget:
                        raise InputProblem("limit")
                    if len(data) != initial.st_size or signature(os.fstat(fd)) != original:
                        raise InputProblem("unstable")
                    try:
                        current = self.identify(directory, leaf)
                    except InputProblem as failure:
                        if failure.state == "missing":
                            raise InputProblem("unstable") from failure
                        raise
                    if signature(current) != original:
                        raise InputProblem("unstable")
        except OSError as exc:
            outcome = {errno.ELOOP: "boundary", errno.ENOTDIR: "boundary",
                       errno.ENOENT: "unstable", errno.ESTALE: "unstable"}.get(exc.errno, "unreadable")
            raise InputProblem(outcome) from exc
        self.files[reference] = sha256(data).hexdigest()
        return data

    def json(self, reference):
        return load_json(self.read(reference))
