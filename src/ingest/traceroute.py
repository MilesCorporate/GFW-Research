"""GFWLocation / traceroute 类数据的解析与入库。

取代两个旧脚本：
  - `CSV_DB_ADC_GFWL.py`：解析 China-Mobile 的 JSON 行格式 + 纯文本格式。
    旧实现的问题：`parse_csv` 的标准分支把 `row[2]`（ip）当结果、
    `row[4]`（port）当 `is_accessible`；`output_file` 用循环外变量，
    目录为空时 UnboundLocalError，且只写最后一个文件；引用了根本不存在的
    `UCDavis-Server` 目录。
  - `CSV_DB_BDC_GFWL.py`：`format_row` 用 `row[3]`（ip_type）当 IP、
    `row[6]`（不存在，只有 6 列）当 is_accessible，直接 IndexError。
    `CT_IPB_Processor` 还以 `dns_server` 为 merge key 但根本产不出该字段，
    KeyError。

本模块用显式的、按格式分支的解析器重写，全部可单测。
"""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from . import fields
from .loader import IngestStats
from .schemas import IP_BLOCKING

# 文本结果里的状态前缀
_NO_GFW = "No GFW detected"
_NO_GFW_ALT = "No GFW detection"
_GFW_DETECTED = "Possible GFW detection"
_NO_IP = "No IP addresses found"


# ---------------------------------------------------------------------------
# 纯文本 `domain: result` 格式
# ---------------------------------------------------------------------------


@dataclass
class TextOutcome:
  """一条纯文本 traceroute 结果的规范化形式。"""

  domain: str
  status: str          # reached | gfw_detected | no_ip | traceroute_failed
  detail: str = ""
  destination: str = ""

  def as_dict(self) -> dict[str, Any]:
    return {
        "domain": self.domain,
        "status": self.status,
        "detail": self.detail,
        "destination": self.destination,
    }


def parse_text_result(line: str) -> TextOutcome | None:
  """解析 `domain: <结果描述>` 一行。

  结果描述的种类（来自实际数据）：
    No GFW detected (Reached destination 23.23.98.209)
    No GFW detected (reached destination)
    Possible GFW detection (Traceroute timed out)
    No IP addresses found in traceroute
    Traceroute failed
  """
  if ":" not in line:
    return None
  domain, _, result = line.partition(":")
  domain = domain.strip()
  result = result.strip()
  if not domain:
    return None

  # 提取括号内的详情与目的地
  destination = ""
  detail = ""
  match = re.search(r"\(([^()]*)\)", result)
  if match:
    inner = match.group(1).strip()
    detail = inner
    dest_match = re.search(
        r"(?:reached destination|Reached destination)\s+(\S+)", inner,
        re.IGNORECASE)
    if dest_match:
      destination = dest_match.group(1).strip(").,;")

  lowered = result.lower()
  if _NO_IP in result:
    status = "no_ip"
  elif lowered.startswith(_GFW_DETECTED.lower()):
    status = "gfw_detected"
  elif lowered.startswith(_NO_GFW.lower()) or lowered.startswith(
      _NO_GFW_ALT.lower()):
    status = "reached"
  elif "traceroute failed" in lowered or "timed out" in lowered:
    status = "traceroute_failed"
  else:
    status = "unknown"

  return TextOutcome(domain=domain, status=status, detail=detail,
                     destination=destination)


def iter_text_results(path: Path,
                      stats: IngestStats) -> Iterator[dict[str, Any]]:
  with path.open("r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
      line = line.strip()
      if not line:
        continue
      stats.rows_read += 1
      outcome = parse_text_result(line)
      if outcome is None:
        stats.reject("unparseable_text_line")
        continue
      stats.rows_written += 1
      yield outcome.as_dict()


# ---------------------------------------------------------------------------
# China-Mobile GFWLocation 的 JSON 行格式
# ---------------------------------------------------------------------------


def parse_json_line(line: str, stats: IngestStats) -> dict[str, Any] | None:
  """解析一行 Python 字典字面量（不是严格 JSON —— 用单引号）。

  实际形态有三种：
    {'domain': 'x', 'result': 'No GFW detected (Reached destination 1.2.3.4)'}
    {'domain': 'x', 'ips': {'ipv4': [...], 'ipv6': []}, 'location': {...}}
    {'domain': 'x', 'error': 'Domain does not exist'}
  """
  text = line.strip()
  if not text:
    return None
  try:
    record = ast.literal_eval(text)
  except (ValueError, SyntaxError):
    try:
      record = json.loads(text)
    except json.JSONDecodeError:
      stats.reject("unparseable_json_line")
      return None

  if not isinstance(record, dict):
    stats.reject("json_line_not_dict")
    return None

  domain = fields.parse_str(record.get("domain"))
  if not domain:
    stats.reject("missing_domain")
    return None

  document: dict[str, Any] = {"domain": domain}

  # 情况 A：result 字符串
  raw_result = record.get("result")
  if isinstance(raw_result, str) and raw_result:
    outcome = parse_text_result(f"{domain}: {raw_result}")
    if outcome is not None:
      document["status"] = outcome.status
      document["detail"] = outcome.detail
      document["destination"] = outcome.destination

  # 情况 B：ips + 跳数路径
  ips = record.get("ips")
  if isinstance(ips, dict):
    for family in ("ipv4", "ipv6"):
      raw = ips.get(family) or []
      if isinstance(raw, str):
        raw = [raw]
      parsed = fields.parse_ips(raw)
      if parsed.rejected:
        stats.issue(f"ips_{family}", len(parsed.rejected))
      if parsed.corrupted:
        stats.corrupted_rows += 1
      if parsed.values:
        document[f"ips_{family}"] = parsed.values

  # 情况 C：显式错误
  error = fields.parse_str(record.get("error"))
  if error:
    document["error"] = error
    if document.get("status") is None:
      document["status"] = ("no_ip" if "does not exist" in error.lower()
                            else "traceroute_failed")

  # 地理位置（如有）
  location = record.get("location")
  if isinstance(location, dict):
    document["location"] = {str(k): fields.parse_str(v)
                            for k, v in location.items()}

  return document


def ingest_json_lines(path: Path, sink, *,
                      batch_size: int = 5000,
                      stats: IngestStats | None = None,
                      dry_run: bool = False) -> IngestStats:
  """把 JSON 行格式的 GFWLocation 结果流式入库。"""
  stats = stats if stats is not None else IngestStats()
  stats.files_read += 1
  batch: list[dict[str, Any]] = []

  def flush() -> None:
    nonlocal batch
    if batch:
      if not dry_run:
        sink.insert_many(batch, ordered=False)
      stats.rows_written += len(batch)
      batch = []

  try:
    with path.open("r", encoding="utf-8", errors="replace") as fh:
      for line in fh:
        line = line.strip()
        if not line:
          continue
        stats.rows_read += 1
        document = parse_json_line(line, stats)
        if document is None:
          continue
        batch.append(document)
        if len(batch) >= batch_size:
          flush()
    flush()
  except Exception as exc:  # noqa: BLE001
    stats.files_failed += 1
    stats.errors.append(f"{path.name}: {type(exc).__name__}: {exc}")
  return stats


# ---------------------------------------------------------------------------
# IPBlocking（表头统一）
# ---------------------------------------------------------------------------


def ingest_ip_blocking(path: Path, sink, *,
                       batch_size: int = 5000,
                       stats: IngestStats | None = None,
                       dry_run: bool = False) -> IngestStats:
  """IP 层阻断结果入库。

  该表头在所有 4 个目录完全一致：
    timestamp,domain,ip,ip_type,port,is_accessible

  旧代码分别在 row[3] 取 IP（实为 ip_type）、row[6] 取 is_accessible
  （越界），因此全部失败。
  """
  from .loader import ingest_file
  return ingest_file(path, IP_BLOCKING, sink, batch_size=batch_size,
                     stats=stats, dry_run=dry_run)
