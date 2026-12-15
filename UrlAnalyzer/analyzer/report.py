"""扫描日志文件、统计、去重与 CSV 导出。"""

from __future__ import annotations

import csv
import threading
from dataclasses import dataclass, field
from pathlib import Path

from .matcher import BLACK, WHITE, RuleSet
from .parser import Record, parse_line
from .skip import SkipList
from .tables import detect_encoding

LOG_SUFFIXES = (".log", ".txt", ".csv", ".bak")

HEADERS = ["姓名", "用户名", "时间", "MAC地址", "IP地址", "URL地址"]


@dataclass(slots=True)
class Stats:
    files: int = 0
    lines: int = 0
    parsed: int = 0
    skipped: int = 0
    bypass: int = 0
    white: int = 0
    black: int = 0
    outside: int = 0
    cancelled: bool = False

    def summary(self) -> str:
        return (
            f"文件 {self.files} 个 ｜ 读取 {self.lines} 行 ｜ 有效 {self.parsed} 条 ｜ "
            f"跳过名单 {self.bypass} 条 ｜ 无法解析 {self.skipped} 行 ｜ "
            f"白名单放行 {self.white} 条 ｜ 违规 {self.black} 条 ｜ 名单外 {self.outside} 条"
        )


__all__ = [
    "HEADERS", "LOG_SUFFIXES", "Stats", "build_rows", "collect_files",
    "dedupe", "detect_encoding", "export_csv", "scan_files",
]


def collect_files(folder: Path, recursive: bool = True) -> list[Path]:
    if not folder.is_dir():
        return []
    items = folder.rglob("*") if recursive else folder.glob("*")
    return sorted(
        p for p in items
        if p.is_file() and p.suffix.lower() in LOG_SUFFIXES
    )


def _iter_records(path: Path, stats: Stats, on_bytes, stop):
    encoding = detect_encoding(path)
    name = path.name
    with path.open("rb") as fh:
        for line_no, raw in enumerate(fh, 1):
            if stop is not None and stop.is_set():
                stats.cancelled = True
                return
            on_bytes(len(raw))
            stats.lines += 1
            text = raw.decode(encoding, errors="replace").rstrip("\r\n")
            record = parse_line(text, source=name, line_no=line_no)
            if record is None:
                stats.skipped += 1
            else:
                stats.parsed += 1
            yield record


def scan_files(
    paths: list[Path],
    rules: RuleSet,
    skip: SkipList | None = None,
    progress=None,
    stop: threading.Event | None = None,
) -> tuple[list[Record], Stats]:
    """逐行扫描并按名单分流，只返回命中的记录。

    跳过名单优先于黑白名单：命中就整条忽略，既不判违规也不进导出结果。
    ``progress(done_bytes, total_bytes, stats)`` 用于界面进度条。
    """
    stats = Stats()
    hits: list[Record] = []
    total_bytes = sum(p.stat().st_size for p in paths) or 1
    done = 0

    def on_bytes(size: int) -> None:
        nonlocal done
        done += size
        if progress is not None and stats.lines % 500 == 0:
            progress(done, total_bytes, stats)

    try:
        for path in paths:
            stats.files += 1
            try:
                for record in _iter_records(path, stats, on_bytes, stop):
                    if record is None:
                        continue
                    if skip is not None and skip.match(record):
                        stats.bypass += 1
                        continue
                    verdict, _pattern = rules.classify(record.host)
                    if verdict == WHITE:
                        stats.white += 1
                    elif verdict == BLACK:
                        stats.black += 1
                        hits.append(record)
                    else:
                        stats.outside += 1
                    if stats.cancelled:
                        break
            except OSError:
                stats.skipped += 1
            if progress is not None:
                progress(done, total_bytes, stats)
            if stats.cancelled:
                break
    finally:
        if progress is not None:
            progress(done, total_bytes, stats)
    return hits, stats


def dedupe(records: list[Record]) -> tuple[list[Record], int]:
    """同一人 + 同一 URL 只保留时间最早的一条。

    报文里 UserName 为空时（只带 MAC / IP），按 MAC 或 IP 区分人，
    避免所有人被并成一条。
    """
    best: dict[tuple[str, str], Record] = {}
    for record in records:
        user = record.user_name.strip().lower()
        if not user:
            user = "mac:" + record.src_mac.lower() if record.src_mac else "ip:" + record.src_ip
        key = (user, record.url_norm.lower())
        current = best.get(key)
        if current is None or record.sort_time < current.sort_time:
            best[key] = record
    result = sorted(best.values(), key=lambda r: (r.sort_time, r.user_name, r.url_norm))
    return result, len(records) - len(result)


def build_rows(records: list[Record], names: dict[str, str]) -> list[list[str]]:
    rows: list[list[str]] = []
    for record in records:
        user = record.user_name.strip()
        name = names.get(user.lower(), "") or user
        rows.append([
            name,
            user,
            record.time_text(),
            record.src_mac,
            record.src_ip,
            record.url_norm or record.url_raw,
        ])
    return rows


def export_csv(path: Path, rows: list[list[str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(HEADERS)
        writer.writerows(rows)
