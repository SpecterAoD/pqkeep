#!/usr/bin/env python3
"""Tests for check_binary.py with sample readelf output and a file that is no ELF.

Usage: python3 tests/test_check_binary.py
"""

import script_path  # noqa: F401  (makes scripts/ importable)
import os
import tempfile
import unittest

import check_binary as cb  # noqa: E402


def test_other_formats_are_refused() -> None:
    with tempfile.TemporaryDirectory() as folder:
        for name, data in (("pe", b"MZ" + bytes(200)), ("empty", b"")):
            path = os.path.join(folder, name)
            with open(path, "wb") as file:
                file.write(data)
            assert cb.main([path]) == 1
            assert cb.main([path, "--dry-run"]) == 1


def test_elf() -> None:
    header = "  Type:                              DYN (Position-Independent Executable file)"
    dynamic = " 0x1e (FLAGS) BIND_NOW\n 0x6ffffffb (FLAGS_1) Flags: NOW PIE"
    headers = ("  GNU_STACK 0x0 0x0 0x0 0x0 0x0 RW  0x10\n"
               "  GNU_RELRO 0x1 0x2 0x3 0x4 0x5 R   0x1")
    assert all(cb.elf_features(dynamic, headers, header).values())
    partial = cb.elf_features("", headers, header)
    assert not partial["BIND_NOW (Full RELRO)"] and not partial["PIE"]
    exec_stack = headers.replace("RW ", "RWE")
    assert not cb.elf_features(dynamic, exec_stack, header)["NX stack"]


def load_tests(_loader, _tests, _pattern) -> unittest.TestSuite:
    """`unittest discover` finds only classes; without this it skips the functions here."""
    tests = [test for name, test in globals().items() if name.startswith("test_")]
    return unittest.TestSuite(map(unittest.FunctionTestCase, tests))


if __name__ == "__main__":
    test_other_formats_are_refused()
    test_elf()
    print("OK: check_binary.py behaves as expected")
