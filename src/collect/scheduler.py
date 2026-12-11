"""采集调度器：把 (domain × qtype × resolver) 的计划展开、并发执行、落盘。

设计要点：
  - **断点续采**：进度写入 SQLite（WAL + 批量提交），中断后用同一条命令续采。
  - **并发**：线程池。DNS 探测是 IO 密集，GIL 不是瓶颈。
  - **背压**：结果经有界队列交给单一写线程。写线程若失败会继续排空队列
    （丢弃而非阻塞），保证生产者不会死锁，最后由调用方抛出首个写错误。
  - **诚实计数**：成功/超时/格式错误/OS 错误分别计数并写入 run_end。
"""

from __future__ import annotations

import queue
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator

from . import records
from .dns_probe import probe_dns
from .inventory import Resolver


# ---------------------------------------------------------------------------
# 断点状态
# ---------------------------------------------------------------------------


class ProgressStore:
  """记录已完成的探测单元。

  用 SQLite 而非内存 dict/JSON：百万级 key 下内存不可行，且每次提交
  落盘保证被杀进程后不重复探测同一单元。
  """

  def __init__(self, path: Path, *, commit_every: int = 500) -> None:
    self.path = path
    self.commit_every = commit_every
    self._pending = 0
    self._conn = sqlite3.connect(str(path), check_same_thread=False)
    self._lock = threading.Lock()
    self._conn.execute(
        "CREATE TABLE IF NOT EXISTS done ("
        "  key TEXT PRIMARY KEY,"
        "  outcome TEXT,"
        "  at TEXT"
        ")")
    self._conn.execute("PRAGMA journal_mode=WAL")
    # NORMAL 在 WAL 下不会损坏数据库，只是崩溃时可能丢最后几次提交
    self._conn.execute("PRAGMA synchronous=NORMAL")
    self._conn.commit()

  @staticmethod
  def make_key(domain: str, qtype: str, resolver_ip: str) -> str:
    return f"{domain}\x1f{qtype}\x1f{resolver_ip}"

  def is_done(self, key: str) -> bool:
    with self._lock:
      cur = self._conn.execute("SELECT 1 FROM done WHERE key = ?", (key,))
      return cur.fetchone() is not None

  def mark_done(self, key: str, outcome: str) -> None:
    with self._lock:
      self._conn.execute(
          "INSERT OR REPLACE INTO done (key, outcome, at) VALUES (?, ?, ?)",
          (key, outcome, records.utc_now_iso()))
      self._pending += 1
      if self._pending >= self.commit_every:
        self._conn.commit()
        self._pending = 0

  def flush(self) -> None:
    with self._lock:
      if self._pending:
        self._conn.commit()
        self._pending = 0

  def completed_count(self) -> int:
    with self._lock:
      cur = self._conn.execute("SELECT COUNT(*) FROM done")
      return int(cur.fetchone()[0])

  def close(self) -> None:
    with self._lock:
      if self._pending:
        self._conn.commit()
        self._pending = 0
      self._conn.close()


# ---------------------------------------------------------------------------
# 计划展开
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProbePlan:
  domain: str
  qtype: str
  resolver: Resolver

  def key(self) -> str:
    return ProgressStore.make_key(self.domain, self.qtype,
                                  self.resolver.primary)

  def resolver_dict(self) -> dict[str, Any]:
    return {
        "provider": self.resolver.provider,
        "region": self.resolver.region,
        "ipv4": self.resolver.ipv4,
        "ipv6": self.resolver.ipv6,
        "queried_ip": self.resolver.primary,
    }


def iter_plan(domains: Iterable[str],
              qtypes: Iterable[str],
              resolvers: Iterable[Resolver]) -> Iterator[ProbePlan]:
  """展开采集计划。顺序固定为 domain → qtype → resolver，保证可复现。"""
  qtype_list = list(qtypes)
  resolver_list = list(resolvers)
  for domain in domains:
    for qtype in qtype_list:
      for resolver in resolver_list:
        yield ProbePlan(domain=domain, qtype=qtype, resolver=resolver)


def plan_size(domains: int, qtypes: int, resolvers: int) -> int:
  return domains * qtypes * resolvers


# ---------------------------------------------------------------------------
# 执行
# ---------------------------------------------------------------------------

_STOP = object()


def run_collection(ctx: records.RunContext,
                   plans: Iterable[ProbePlan],
                   progress: ProgressStore | None,
                   *,
                   concurrency: int = 32,
                   timeout: float = 3.0,
                   retries: int = 1,
                   edns_buffer: int | None = 4096,
                   use_0x20: bool = True) -> dict[str, int]:
  """并发执行采集计划并把结果写入 ctx.out_file。

  返回按 outcome 分类的计数（含 "error" 与 "skipped_done"）。
  网络层失败不会抛出；只有写盘失败才抛。
  """
  writer = records.JsonlWriter(ctx.out_file)
  writer.write(records.run_start_record(ctx))

  counts: dict[str, int] = {}
  lock = threading.Lock()
  write_queue: queue.Queue[Any] = queue.Queue(maxsize=max(64, concurrency * 8))
  write_error: list[BaseException] = []

  def writer_thread() -> None:
    while True:
      item = write_queue.get()
      try:
        if item is _STOP:
          return
        if write_error:
          # 已经失败：继续排空，避免生产者阻塞；数据由调用方报错
          continue
        try:
          writer.write(item)
        except BaseException as exc:  # noqa: BLE001
          write_error.append(exc)
      finally:
        write_queue.task_done()

  wt = threading.Thread(target=writer_thread, name="jsonl-writer",
                        daemon=True)
  wt.start()

  def bump(kind: str, *, observation: bool = False,
           error: bool = False) -> None:
    with lock:
      counts[kind] = counts.get(kind, 0) + 1
      if observation:
        ctx.counter += 1
      if error:
        ctx.errors += 1

  def worker(plan: ProbePlan) -> None:
    key = plan.key()
    if progress is not None and progress.is_done(key):
      bump("skipped_done")
      return
    try:
      probe = probe_dns(
          plan.domain, plan.qtype, plan.resolver.primary,
          timeout=timeout, retries=retries,
          edns_buffer=edns_buffer, use_0x20=use_0x20,
      )
    except BaseException as exc:  # noqa: BLE001 - 必须记录而非丢弃
      write_queue.put(
          records.error_record(ctx, domain=plan.domain, qtype=plan.qtype,
                               resolver=plan.resolver_dict(),
                               stage="probe", error=exc))
      bump("error", error=True)
      return

    outcome = probe.get("outcome", "unknown")
    write_queue.put(
        records.observation_record(ctx, domain=plan.domain, qtype=plan.qtype,
                                   resolver=plan.resolver_dict(), probe=probe))
    bump(outcome, observation=True)
    if progress is not None:
      progress.mark_done(key, outcome)

  status = "completed"
  pool = ThreadPoolExecutor(max_workers=concurrency)
  try:
    futures = [pool.submit(worker, plan) for plan in plans]
    try:
      for fut in as_completed(futures):
        exc = fut.exception()
        if exc is not None:
          bump("scheduler_error", error=True)
    except KeyboardInterrupt:
      status = "aborted"
      for fut in futures:
        fut.cancel()
      raise
  finally:
    pool.shutdown(wait=True, cancel_futures=True)
    if progress is not None:
      progress.flush()
    write_queue.put(_STOP)
    wt.join()
    writer.write(records.run_end_record(ctx, status=status,
                                        counts=dict(counts)))
    writer.close()
    if write_error and status == "completed":
      raise write_error[0]

  return counts


def inspect_jsonl(path: Path) -> dict[str, Any]:
  """统计一个已有 JSONL 的完成情况（中断后人工核对用）。"""
  by_type: dict[str, int] = {}
  by_outcome: dict[str, int] = {}
  corrupt = 0
  for rec in records.iter_jsonl(path):
    if "_corrupt_line" in rec:
      corrupt += 1
      continue
    kind = rec.get("record_type", "unknown")
    by_type[kind] = by_type.get(kind, 0) + 1
    if kind == records.REC_OBSERVATION:
      outcome = (rec.get("probe") or {}).get("outcome", "unknown")
      by_outcome[outcome] = by_outcome.get(outcome, 0) + 1
  return {"path": str(path), "by_type": by_type,
          "by_outcome": by_outcome, "corrupt_lines": corrupt}
