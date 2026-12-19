#!/usr/bin/env python3
"""Builds the compact list of phone numbers reported for fraud or unwanted
calls that Pocket Shield's call filter checks on the phone.

Sources:
  * US Federal Trade Commission, Do Not Call reported calls data. One CSV
    per weekday with the numbers consumers complained about. It is a work
    of the US government (public domain). The FTC does not verify the
    reports, and scammers forge caller numbers, so a number only enters the
    list after several independent reports, and the app only warns about
    listed numbers: it never blocks them.
    https://www.ftc.gov/policy-notices/open-government/data-sets/do-not-call-data

  * Pocket Shield users who chose to share the labels they give to numbers.
    The report server only hands over numbers that several independent
    installations, on different networks, labelled as fraud or sales. Read
    from COMMUNITY_EXPORT_URL with the password COMMUNITY_EXPORT_TOKEN; when
    either is missing or the server does not answer, this source is skipped.
  * call_number_overrides.txt, next to this script: manual corrections, one
    "<remove|fraud|spam> <+number>" per line. "remove" keeps a number out of
    the list whatever the other sources say.

An FTC number is listed when, in the last DAYS days, it has at least MIN_REPORTS
complaints from at least MIN_AREAS different consumer area codes. It is
"fraud" when at least half of its complaints are about impersonation,
prizes or fake technical support, and "spam" otherwise.

File format "PSCN" version 1 (big-endian):
  0   4  magic "PSCN"
  4   1  format version (1)
  5   1  number of sections
  6   2  reserved (0)
  8   4  build time, seconds since 1970 (UTC)
  12  -  sections. Each one:
           1  category: 1 = fraud, 2 = spam (others are ignored by the app)
           4  number of phone numbers
           -  the numbers in ascending order, each one the digits of the
              international number (no "+") as an integer, stored as the
              difference to the previous one (the first is its own value)
              in LEB128: 7 bits per byte, least significant group first,
              high bit set on every byte but the last.

Usage:
  build_call_number_list.py --out call-numbers-v1.bin
  build_call_number_list.py --out fixture.bin --numbers-file numbers.txt --time 0

A --numbers-file has one "<fraud|spam> <+number>" per line.

This same script runs every day in the public repository
Ingeniare-Technologies/ingeniare-pocket-shield-data. Keep both copies equal.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import io
import os
import re
import struct
import sys
import time
import urllib.error
import urllib.request

FTC_URL = "https://www.ftc.gov/sites/default/files/DNC_Complaint_Numbers_{date}.csv"
USER_AGENT = "pocket-shield-list-builder"

MAGIC = b"PSCN"
VERSION = 1
FRAUD = 1
SPAM = 2

DAYS = 45
MIN_REPORTS = 4
MIN_AREAS = 2
# With fewer daily files than this the source is down or has changed:
# fail, so the last good list stays published.
MIN_FILES = 5

FRAUD_SUBJECTS = ("pretending", "lotteries", "technical support")
NANP = re.compile(r"^[2-9]\d{2}[2-9]\d{6}$")


def fetch(url: str, token: str | None = None) -> bytes | None:
    headers = {"User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None  # weekend or holiday: no file that day
        raise


def parse_ftc(data: bytes) -> list[tuple[str, str, str]]:
    """(number in +1 form, consumer area code, subject) per complaint."""
    rows = []
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig", "replace")))
    for row in reader:
        digits = re.sub(r"\D", "", row.get("Company_Phone_Number") or "")
        if len(digits) == 11 and digits.startswith("1"):
            digits = digits[1:]
        if not NANP.match(digits):
            continue
        rows.append(
            (
                "+1" + digits,
                (row.get("Consumer_Area_Code") or "").strip(),
                (row.get("Subject") or "").lower(),
            )
        )
    return rows


def classify(complaints: list[tuple[str, str, str]]) -> dict[str, int]:
    by_number: dict[str, list[tuple[str, str]]] = {}
    for number, area, subject in complaints:
        by_number.setdefault(number, []).append((area, subject))
    out = {}
    for number, reports in by_number.items():
        if len(reports) < MIN_REPORTS:
            continue
        if len({area for area, _ in reports if area}) < MIN_AREAS:
            continue
        fraud = sum(1 for _, s in reports if any(k in s for k in FRAUD_SUBJECTS))
        out[number] = FRAUD if fraud * 2 >= len(reports) else SPAM
    return out


def download_ftc(today: datetime.date) -> tuple[list[tuple[str, str, str]], int]:
    complaints: list[tuple[str, str, str]] = []
    files = 0
    for back in range(DAYS):
        date = today - datetime.timedelta(days=back)
        try:
            data = fetch(FTC_URL.format(date=date.isoformat()))
        except Exception as error:  # noqa: BLE001 - one bad day is not fatal
            print(f"warning: {date}: {error}", file=sys.stderr)
            continue
        if data is None:
            continue
        rows = parse_ftc(data)
        if rows:
            files += 1
            complaints.extend(rows)
    return complaints, files


E164 = re.compile(r"\+[1-9]\d{6,14}")


def parse_labelled(text: str, allowed: dict[str, int | None]) -> dict[str, int | None]:
    """Lines of "<word> <+number>"; "#" starts a comment. Bad lines raise."""
    out: dict[str, int | None] = {}
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or parts[0] not in allowed or not E164.fullmatch(parts[1]):
            raise ValueError(f"bad line: {line[:40]}")
        out[parts[1]] = allowed[parts[0]]
    return out


def download_community(url: str, token: str) -> dict[str, int]:
    """Numbers agreed on by Pocket Shield users, or {} when unavailable."""
    if not url or not token:
        return {}
    if not url.startswith("https://"):
        print("warning: COMMUNITY_EXPORT_URL must be https; skipped", file=sys.stderr)
        return {}
    try:
        data = fetch(url, token) or b""
        return parse_labelled(data.decode("utf-8"), {"fraud": FRAUD, "spam": SPAM})
    except Exception as error:  # noqa: BLE001 - the list is built without it
        print(f"warning: community reports skipped: {type(error).__name__}", file=sys.stderr)
        return {}


def merge(ftc: dict[str, int], community: dict[str, int],
          overrides: dict[str, int | None]) -> dict[str, int]:
    """One category per number: fraud wins over spam, overrides win over all."""
    numbers = dict(ftc)
    for number, category in community.items():
        numbers[number] = min(category, numbers.get(number, category))
    for number, category in overrides.items():
        if category is None:
            numbers.pop(number, None)
        else:
            numbers[number] = category
    return numbers


def read_overrides(path: str) -> dict[str, int | None]:
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as handle:
        return parse_labelled(handle.read(), {"remove": None, "fraud": FRAUD, "spam": SPAM})


def varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def encode(numbers: dict[str, int], built_at: int) -> bytes:
    sections = []
    for category in (FRAUD, SPAM):
        values = sorted({int(n.lstrip("+")) for n, c in numbers.items() if c == category})
        body = bytearray()
        previous = 0
        for value in values:
            body += varint(value - previous)
            previous = value
        sections.append(struct.pack(">BI", category, len(values)) + bytes(body))
    header = MAGIC + struct.pack(">BBHI", VERSION, len(sections), 0, built_at)
    return header + b"".join(sections)


def read_numbers_file(path: str) -> dict[str, int]:
    numbers = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.split("#")[0].strip()
            if not line:
                continue
            category, number = line.split()
            if not re.fullmatch(r"\+[1-9]\d{6,14}", number):
                raise SystemExit(f"bad number: {line}")
            numbers[number] = {"fraud": FRAUD, "spam": SPAM}[category]
    return numbers


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", required=True)
    parser.add_argument("--numbers-file", help="build from this file instead of downloading")
    parser.add_argument("--time", type=int, help="build time (seconds since 1970)")
    args = parser.parse_args()

    built_at = int(time.time()) if args.time is None else args.time
    if args.numbers_file:
        numbers = read_numbers_file(args.numbers_file)
        note = "from file"
    else:
        today = datetime.datetime.fromtimestamp(built_at, datetime.timezone.utc).date()
        complaints, files = download_ftc(today)
        if files < MIN_FILES:
            raise SystemExit(f"only {files} FTC daily files could be read; not building")
        ftc = classify(complaints)
        community = download_community(
            os.environ.get("COMMUNITY_EXPORT_URL", "").strip(),
            os.environ.get("COMMUNITY_EXPORT_TOKEN", "").strip(),
        )
        overrides = read_overrides(
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "call_number_overrides.txt")
        )
        numbers = merge(ftc, community, overrides)
        note = (
            f"FTC Do Not Call: {len(ftc)} numbers from {len(complaints)} complaints in "
            f"{files} daily files; community: {len(community)}; overrides: {len(overrides)}"
        )

    data = encode(numbers, built_at)
    with open(args.out, "wb") as handle:
        handle.write(data)
    fraud = sum(1 for c in numbers.values() if c == FRAUD)
    print(
        f"Call numbers: {len(numbers)} ({fraud} fraud, {len(numbers) - fraud} spam), "
        f"{len(data)} bytes ({note})"
    )


if __name__ == "__main__":
    main()
