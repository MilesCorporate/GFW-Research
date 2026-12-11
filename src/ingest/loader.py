"""统一的 CSV/文本入库器：流式读取、schema 驱动、带质检报告。

取代原来 6 个复制粘贴的 `CSV_DB_*.py`。旧实现的共同缺陷：

  1. 全量驻留：`readingResults = []` 累积 8.3M 行后才写库（≈3–4GB）
  2. 逐条写库：`for r in results: insert_one(r)`（800 万次往返）
  3. 位置索引：`row[2]` / `row[3]` / `row[6]`，列一变就静默错位
  4. 静默丢弃：`except: pass`，丢失的失败 = 丢失的数据，分母失真

本模块的做法：
  - `iter_rows` 是生成器，内存占用与文件大小无关
  - 每次写库走 `batch_size` 批量的 `insert_many`
  - 列通过 schema 按**语义**定位
  - 每条被拒的记录都进 `IngestStats`，最终随元数据落盘
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, Protocol

from .schemas import SourceSchema


class BatchSink(Protocol):
  """批量写入目标。pymongo 的 collection 与内存实现都满足此协议。"""

  def insert_many(self, documents: list[dict[str, Any]],
                  ordered: bool = True) -> Any: ...


# ---------------------------------------------------------------------------
# 统计
# ---------------------------------------------------------------------------


@dataclass
class IngestStats:
  """一次入库的完整统计。`rejected_*` 是诚实性的一部分。"""

  files_read: int = 0
  files_failed: int = 0
  rows_read: int = 0
  rows_written: int = 0
  rows_rejected: int = 0
  # 按原因归类
  reject_reasons: dict[str, int] = field(default_factory=dict)
  # 字段级质检：多少行该字段有无法解析的值
  field_issues: dict[str, int] = field(default_factory=dict)
  # 源数据字符级损坏的行数
  corrupted_rows: int = 0
  errors: list[str] = field(default_factory=list)

  def reject(self, reason: str) -> None:
    self.rows_rejected += 1
    self.reject_reasons[reason] = self.reject_reasons.get(reason, 0) + 1

  def issue(self, field_name: str, count: int = 1) -> None:
    self.field_issues[field_name] = self.field_issues.get(field_name, 0) + count

  def merge(self, other: "IngestStats") -> None:
    self.files_read += other.files_read
    self.files_failed += other.files_failed
    self.rows_read += other.rows_read
    self.rows_written += other.rows_written
    self.rows_rejected += other.rows_rejected
    self.corrupted_rows += other.corrupted_rows
    for k, v in other.reject_reasons.items():
      self.reject_reasons[k] = self.reject_reasons.get(k, 0) + v
    for k, v in other.field_issues.items():
      self.field_issues[k] = self.field_issues.get(k, 0) + v
    self.errors.extend(other.errors)

  def as_dict(self) -> dict[str, Any]:
    return {
        "files_read": self.files_read,
        "files_failed": self.files_failed,
        "rows_read": self.rows_read,
        "rows_written": self.rows_written,
        "rows_rejected": self.rows_rejected,
        "reject_rate": (round(self.rows_rejected / self.rows_read, 6)
                        if self.rows_read else 0.0),
        "reject_reasons": dict(sorted(self.reject_reasons.items())),
        "field_issues": dict(sorted(self.field_issues.items())),
        "corrupted_rows": self.corrupted_rows,
        "errors": self.errors[:20],
    }


# ---------------------------------------------------------------------------
# 行解析
# ---------------------------------------------------------------------------


def parse_row(row: dict[str, Any], schema: SourceSchema,
              stats: IngestStats) -> dict[str, Any] | None:
  """把一行 CSV 转成一个文档。返回 None 表示该行被拒。"""
  resolved = schema.resolve_columns(list(row.keys()))

  document: dict[str, Any] = {}
  for spec in schema.columns:
    # 关键：一个目标字段可能由**多个**源列合并而来
    # （例如 CM_DNSPOISONING 的 ips 来自 result_ipv4 + result_ipv6）。
    # 旧实现只看第一个匹配的列，会把 IPv6 整列丢掉。
    raw_values: list[Any] = []
    for candidate in spec.sources:
      actual = resolved.get(candidate)
      if actual is None:
        continue
      raw_values.append(row.get(actual))

    if not raw_values:
      if spec.required:
        stats.reject(f"missing_column:{spec.target}")
        return None
      continue

    try:
      if spec.multi:
        merged: list[str] = []
        for raw in raw_values:
          value = spec.parser(raw)
          if isinstance(value, list):
            merged.extend(value)
          elif value not in (None, ""):
            merged.append(value)
        merged = [v for v in merged if v not in (None, "")]
        if not merged:
          if spec.required:
            stats.reject(f"empty_required:{spec.target}")
            return None
          continue
        document[spec.target] = merged
      else:
        # 单值字段：取第一个非空
        chosen = None
        for raw in raw_values:
          value = spec.parser(raw)
          if value not in (None, ""):
            chosen = value
            break
        if chosen is None:
          if spec.required:
            stats.reject(f"empty_required:{spec.target}")
            return None
          continue
        document[spec.target] = chosen
    except Exception:  # noqa: BLE001 - 解析失败要计数而非崩溃
      stats.issue(spec.target)
      if spec.required:
        stats.reject(f"parse_error:{spec.target}")
        return None
      continue

  # 必填列校验（避免产出残缺文档）
  for spec in schema.columns:
    if spec.required and spec.target not in document:
      stats.reject(f"missing_required:{spec.target}")
      return None

  return document


# ---------------------------------------------------------------------------
# 读取
# ---------------------------------------------------------------------------


def open_text(path: Path) -> io.TextIOBase:
  """统一以 utf-8 读取，坏字节替换而不是崩溃。

  原数据里确实存在非 UTF-8 字节；崩溃会丢掉整个文件。
  """
  return path.open("r", encoding="utf-8", errors="replace", newline="")


def detect_csv_encoding(path: Path) -> str:
  with path.open("rb") as fh:
    head = fh.read(4)
  if head.startswith(b"\xef\xbb\xbf"):
    return "utf-8-sig"
  return "utf-8"


def iter_csv_rows(path: Path) -> Iterator[dict[str, Any]]:
  """按 DictReader 流式读取。列名去空白。

  容错：部分源文件缺失表头（实测 `DNS_Checking_Result_2025_02_06.csv`
  第一行直接是数据），此时 DictReader 会把第一行数据当列名，导致
  后续每一行都取不到 `timestamp` 而全部被拒。
  这里先探测首行是否像表头，不像就用 schema 的期望列名重建。
  """
  encoding = detect_csv_encoding(path)
  with path.open("r", encoding=encoding, errors="replace",
                 newline="") as fh:
    reader = csv.reader(fh)
    try:
      first = next(reader)
    except StopIteration:
      return
    if not first:
      return

    fieldnames = [name.strip() for name in first]
    if _looks_like_header(fieldnames):
      header_row = fieldnames
      pending: list[list[str]] | None = None
    else:
      # 首行就是数据：用规范列名重建表头，并把首行放回待处理
      header_row = list(CANONICAL_HEADERS)
      pending = [first]

    def rows() -> Iterator[list[str]]:
      if pending:
        for row in pending:
          yield row
      for row in reader:
        yield row

    for raw in rows():
      if not raw or not any((cell or "").strip() for cell in raw):
        continue
      doc = {}
      for idx, name in enumerate(header_row):
        doc[name] = raw[idx] if idx < len(raw) else None
      yield doc


# 无表头文件的标准列名（按项目里所有已知 DNS 结果文件的顺序）
CANONICAL_HEADERS = (
    "timestamp", "domain", "dns_server", "record_type", "answers",
    "error_code", "error_reason",
)

# 表头判定：至少命中两个已知列名，且首列不像时间戳
_KNOWN_HEADER_TOKENS = {
    "timestamp", "domain", "dns_server", "record_type", "answers",
    "error_code", "error_reason", "domain", "ipv4", "ipv6",
    "rst detected", "redirection detected", "invalid ip", "error",
    "ip", "ip_type", "port", "is_accessible", "china_result_ipv4",
    "global_result_ipv4",
}


def _looks_like_header(fieldnames: list[str]) -> bool:
  """判断首行是表头还是数据。"""
  if not fieldnames:
    return False
  lowered = [f.lower() for f in fieldnames]
  hits = sum(1 for f in lowered if f in _KNOWN_HEADER_TOKENS)
  if hits >= max(2, len(lowered) // 3):
    return True
  # 首列是 ISO 时间戳/纯数字 -> 数据行
  first = fieldnames[0].strip().lower()
  if first.startswith("timestamp") or first.startswith("domain"):
    return True
  if len(first) >= 10 and first[4] == "-" and first[7] == "-":
    return False  # 形如 2025-02-06T...
  return hits >= 1


def iter_source_rows(path: Path) -> Iterator[dict[str, Any]]:
  """按扩展名选择读取方式。"""
  suffix = path.suffix.lower()
  if suffix == ".csv":
    yield from iter_csv_rows(path)
  elif suffix == ".txt":
    yield from iter_txt_rows(path)
  else:
    raise ValueError(f"unsupported source file: {path}")


def iter_txt_rows(path: Path) -> Iterator[dict[str, Any]]:
  """读取 `domain: result` 形式的纯文本结果。"""
  with path.open("r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
      line = line.rstrip("\n")
      if not line.strip():
        continue
      # 用第一个冒号切分；域名里不会有冒号，结果里可能有
      if ":" not in line:
        yield {"raw": line}
        continue
      domain, _, result = line.partition(":")
      yield {"domain": domain.strip(), "result": result.strip()}


# ---------------------------------------------------------------------------
# 入库
# ---------------------------------------------------------------------------


def ingest_file(path: Path,
                schema: SourceSchema,
                sink: BatchSink,
                *,
                batch_size: int = 5000,
                stats: IngestStats | None = None,
                dry_run: bool = False,
                transform: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None
                ) -> IngestStats:
  """把一个文件流式入库。返回本次的统计（未与外部合并）。"""
  stats = stats if stats is not None else IngestStats()
  stats.files_read += 1

  batch: list[dict[str, Any]] = []

  def flush() -> None:
    nonlocal batch
    if not batch:
      return
    if not dry_run:
      sink.insert_many(batch, ordered=False)
    stats.rows_written += len(batch)
    batch = []

  try:
    for row in iter_source_rows(path):
      stats.rows_read += 1
      document = parse_row(row, schema, stats)
      if document is None:
        continue
      if transform is not None:
        document = transform(document)
        if document is None:
          continue
      batch.append(document)
      if len(batch) >= batch_size:
        flush()
    flush()
  except Exception as exc:  # noqa: BLE001 - 单文件失败要可追溯
    stats.files_failed += 1
    stats.errors.append(f"{path.name}: {type(exc).__name__}: {exc}")

  return stats


def ingest_directory(directory: Path,
                     schema: SourceSchema,
                     sink: BatchSink,
                     *,
                     pattern: tuple[str, ...] = (".csv", ".txt"),
                     batch_size: int = 5000,
                     dry_run: bool = False,
                     transform: Callable[[dict[str, Any]],
                                         dict[str, Any] | None] | None = None
                     ) -> IngestStats:
  """入库一个目录下的所有匹配文件（非递归，按文件名排序保证可复现）。"""
  total = IngestStats()
  if not directory.exists():
    total.errors.append(f"directory not found: {directory}")
    total.files_failed += 1
    return total

  for path in sorted(directory.iterdir()):
    if not path.is_file() or path.suffix.lower() not in pattern:
      continue
    file_stats = ingest_file(path, schema, sink, batch_size=batch_size,
                             dry_run=dry_run, transform=transform)
    total.merge(file_stats)
  return total
