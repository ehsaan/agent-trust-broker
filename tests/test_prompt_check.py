import json, subprocess, sys
from pathlib import Path

import pytest

HOOK = Path(__file__).parent.parent / "clients/prompt_check.py"


def run(prompt):
    return subprocess.run([sys.executable, "-I", HOOK], input=json.dumps({"prompt": prompt}), text=True, capture_output=True)


@pytest.mark.parametrize("text", [
    "my number is 123-45-6789 thanks", "SSN: 123456789", "pay with 4111 1111 1111 1111", "4111111111111111",
    "amex 3782 822463 10005", "send to NL91 ABNA 0417 1643 00 please", "nl91abna0417164300", "BSN 111222333"])
def test_blocks(text):
    r = run(text)
    assert r.returncode == 2 and text not in r.stderr


@pytest.mark.parametrize("text", [
    "fix the bug in line 123456789", "call 555-123-4567", "version 2026-12-29", "order 4111111111111112", "id 1735489200123",
    "commit e0812a55773bfeac846b2d605b4d93638b8dfa71", "uuid 19db1e8f-b3bb-488f-b483-3606154f9bf2", "BSN 123456789", ""])
def test_lets_ordinary_text_through(text):
    assert run(text).returncode == 0
