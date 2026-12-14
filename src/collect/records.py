"""采集记录的 schema 与持久化。

核心设计: append-only JSONL，一条记录一次 fsync 由调用方决定。

为什么不直接写 MongoDB:
  - 采集进程可能跑数天，Mongo 抖动不该导致数据丢失；
  - JSONL 是纯文本，任何文本工具都能校验、grep、diff；
  - 采集完成后由独立的 import 步骤写入 Mongo，采集与入库解耦。

每条观测记录 (observation) 是一次"查询-响应"的完整快照，包含:
  - 谁问的 (probe/viewpoint)、问谁 (resolver)、问什么 (qname/qtype)
  - 收到了什么 (rcode/flags/answers/authority/ttl/edns)
  - 网络层事实 (响应来源地址、耗时、是否重试、原始报文哈希)
  - 明确没有做任何推断 (verdict 字段刻意不存在)
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import socket
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA_VERSION = "collect.observation.v1"

# 采集记录的顶层类型，便于一个文件里混放多种记录
REC_OBSERVATION = "dns_observation"
REC_RUN_START = "run_start"
REC_RUN_END = "run_end"
REC_ERROR = "probe_error"


def utc_now_iso() -> str:
  return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def sha256_file(path: Path) -> str:
  h = hashlib.sha256()
  with path.open("rb") as fh:
    for chunk in iter(lambda: fh.read(1 << 20), b""):
      h.update(chunk)
  return h.hexdigest()


@dataclass(frozen=True)
class Viewpoint:
  """采集点身份。诚实上报要求明确"从哪测的"。"""

  hostname: str
  platform: str
  python: str
  local_addrs: tuple[str, ...]

  @classmethod
  def detect(cls) -> "Viewpoint":
    addrs: list[str] = []
    try:
      for info in socket.getaddrinfo(socket.gethostname(), None):
        addr = info[4][0]
        if addr not in addrs:
          addrs.append(addr)
    except OSError:
      pass
    return cls(
        hostname=socket.gethostname(),
        platform=f"{platform.system()} {platform.release()}",
        python=sys.version.split()[0],
        local_addrs=tuple(addrs),
    )

  def as_dict(self) -> dict[str, Any]:
    return {
        "hostname": self.hostname,
        "platform": self.platform,
        "python": self.python,
        "local_addrs": list(self.local_addrs),
    }


@dataclass
class RunContext:
  """一次采集运行的身份与输入快照。"""

  run_id: str
  started_at: str
  viewpoint: Viewpoint
  input_hashes: dict[str, str]
  params: dict[str, Any]
  out_file: Path
  counter: int = 0
  errors: int = 0
  started_monotonic: float = field(default_factory=time.monotonic)

  @classmethod
  def create(cls, out_dir: Path, input_hashes: dict[str, str],
             params: dict[str, Any]) -> "RunContext":
    run_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    return cls(
        run_id=run_id,
        started_at=utc_now_iso(),
        viewpoint=Viewpoint.detect(),
        input_hashes=input_hashes,
        params=params,
        out_file=out_dir / f"{run_id}.jsonl",
    )

  def elapsed_seconds(self) -> float:
    return time.monotonic() - self.started_monotonic


class JsonlWriter:
  """append-only JSONL 写入器。

  持久性语义（如实描述，不含糊）：

  - 每次 `write()` 把整行交给 Python 的用户态缓冲；
  - 累计 `fsync_every` 行调用一次 `flush()` —— 这是**把用户态缓冲交给
    操作系统**，不是 `fsync`；
  - 只有 `close()` 才真正 `fsync` 到磁盘。

  因此进程被 kill 时，最多丢失最后 `fsync_every` 行（它们可能还在
  Python 缓冲里）；整机掉电时丢失范围更大（操作系统页缓存）。
  对采集场景这是有意的权衡：每行 fsync 会把吞吐压到个位数。

  崩溃不会产生"半行"之外的损坏：读取端 `iter_jsonl()` 会跳过并计数
  无法解析的行，而不是静默丢弃文件。
  """

  def __init__(self, path: Path, fsync_every: int = 200) -> None:
    self.path = path
    self.fsync_every = fsync_every
    self._pending = 0
    self._fh = path.open("a", encoding="utf-8")

  def write(self, record: dict[str, Any]) -> None:
    self._fh.write(json.dumps(record, ensure_ascii=False,
                              sort_keys=True, separators=(",", ":")))
    self._fh.write("\n")
    self._pending += 1
    if self._pending >= self.fsync_every:
      self.flush()

  def flush(self, sync: bool = False) -> None:
    """把用户态缓冲刷给操作系统。`sync=True` 时才真正落盘。"""
    self._fh.flush()
    if sync:
      os.fsync(self._fh.fileno())
    self._pending = 0

  def close(self) -> None:
    if not self._fh.closed:
      self.flush(sync=True)
      self._fh.close()

  def __enter__(self) -> "JsonlWriter":
    return self

  def __exit__(self, *exc: object) -> None:
    self.close()


def iter_jsonl(path: Path) -> Iterator[dict[str, Any]]:
  """容错读取 JSONL：损坏行被跳过（含行号），由调用方上报而非静默。"""
  with path.open("r", encoding="utf-8") as fh:
    for lineno, line in enumerate(fh, start=1):
      line = line.strip()
      if not line:
        continue
      try:
        yield json.loads(line)
      except json.JSONDecodeError:
        yield {"_corrupt_line": lineno, "_raw": line[:500]}


def run_start_record(ctx: RunContext) -> dict[str, Any]:
  return {
      "record_type": REC_RUN_START,
      "schema_version": SCHEMA_VERSION,
      "run_id": ctx.run_id,
      "started_at": ctx.started_at,
      "viewpoint": ctx.viewpoint.as_dict(),
      "input_hashes": ctx.input_hashes,
      "params": ctx.params,
  }


def run_end_record(ctx: RunContext, status: str = "completed",
                   notes: str = "",
                   counts: dict[str, int] | None = None) -> dict[str, Any]:
  return {
      "record_type": REC_RUN_END,
      "schema_version": SCHEMA_VERSION,
      "run_id": ctx.run_id,
      "ended_at": utc_now_iso(),
      "status": status,
      "notes": notes,
      "observations": ctx.counter,
      "errors": ctx.errors,
      "outcomes": dict(sorted((counts or {}).items())),
      "elapsed_seconds": round(ctx.elapsed_seconds(), 3),
  }


def observation_record(ctx: RunContext,
                       *,
                       domain: str,
                       qtype: str,
                       resolver: dict[str, Any],
                       probe: dict[str, Any]) -> dict[str, Any]:
  """组装一条观测记录。

  `probe` 是 dns_probe.probe_dns() 的原始返回值；本函数只加壳，
  不解释、不筛选、不改写任何字段。
  """
  return {
      "record_type": REC_OBSERVATION,
      "schema_version": SCHEMA_VERSION,
      "run_id": ctx.run_id,
      "observed_at": utc_now_iso(),
      "observed_monotonic": round(time.monotonic(), 6),
      "domain": domain,
      "qtype": qtype,
      "resolver": resolver,
      "viewpoint": ctx.viewpoint.as_dict(),
      "probe": probe,
  }


def error_record(ctx: RunContext,
                 *,
                 domain: str,
                 qtype: str,
                 resolver: dict[str, Any],
                 stage: str,
                 error: BaseException | str) -> dict[str, Any]:
  """采集过程中的异常记录。

  这些记录让"为什么少了一条数据"可回答，而不是让它静默消失。
  """
  if isinstance(error, BaseException):
    detail = {"type": type(error).__name__, "message": str(error)[:1000]}
  else:
    detail = {"type": "ProbeError", "message": str(error)[:1000]}
  return {
      "record_type": REC_ERROR,
      "schema_version": SCHEMA_VERSION,
      "run_id": ctx.run_id,
      "observed_at": utc_now_iso(),
      "domain": domain,
      "qtype": qtype,
      "resolver": resolver,
      "stage": stage,
      "error": detail,
  }
