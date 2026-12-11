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


# ---------------------------------------------------------------------------
# 异步执行（默认路径）
# ---------------------------------------------------------------------------

# 实测（benchmarks/bench_concurrency.py，**用真实 RSS 而非 ru_maxrss**）：
#   async  conc=512 -> 581 ops/s, +7MB
#   thread conc=512 -> 578 ops/s, +30MB
#   两者内存都远非瓶颈（2000 线程也仅占几 MB）。
#
# 选 asyncio 为默认的真实理由，
# 不是内存，而是：
#   1. 事件循环单线程，没有线程调度抖动，延迟更稳定
#   2. fd 管理集中，便于将来做连接复用
#   3. 阻塞调用会立刻暴露（卡住整个循环）而不是悄悄占用一个线程
# threads 引擎保留作对照与调试用。
DEFAULT_ASYNC_CONCURRENCY = 512


def recommend_concurrency(target_ops_per_sec: float = 700.0,
                          median_latency_ms: float = 400.0,
                          memory_budget_mb: float = 4096.0) -> dict[str, Any]:
  """按目标机器与延迟特征推导推荐并发度。

  依据实测模型（真实 DNS 查询，见 benchmarks/bench_concurrency.py）：
    - asyncio 下每个并发连接的常驻开销约 0.2MB（socket + task）
    - 吞吐 ≈ 并发 / 平均延迟，直到触到对端限速或本地 fd 上限
    - 线程模型的每线程开销约 25-40MB（macOS pthread 默认栈），
      32GB 机器上安全上限约 200 线程

  **内存在这里不是约束**：实测 2000 并发仅占几 MB 真实 RSS。
  `memory_budget_mb` 保留是为了极端场景下的显式上限，
  正常情况下 `little_law_needed` 才是决定项。

  **重要**：`median_latency_ms` 不是单次 RTT，而是"有效占位时间"——
  包含超时(3s)与重试。实测 3000 次真实查询时，512 并发才到
  ~311 ops/s，反推有效延迟约 1.6s（因为含大量 3s 超时）。
  用 8ms 的 RTT 去套 Little's Law 会严重低估所需并发。

  返回建议值与推导过程（可审计，不是拍脑袋的数字）。
  """
  import os

  cpu_total = os.cpu_count() or 8

  # 达到目标吞吐所需并发（Little's Law）
  needed = max(16, int(target_ops_per_sec * median_latency_ms / 1000.0))

  # 内存约束：每连接约 0.2MB（实测值，含 socket 内核缓冲）
  per_conn_mb = 0.2
  by_memory = max(16, int(memory_budget_mb / per_conn_mb))

  # 线程模型的安全上限（对照用）
  thread_safe = max(16, min(200, cpu_total * 8))

  suggested = min(by_memory, max(needed, 64), 4096)

  return {
      "suggested_async_concurrency": suggested,
      "thread_safe_concurrency": thread_safe,
      "derivation": {
          "cpu_total": cpu_total,
          "little_law_needed": needed,
          "memory_cap": by_memory,
          "per_connection_mb": per_conn_mb,
          "memory_budget_mb": memory_budget_mb,
          "target_ops_per_sec": target_ops_per_sec,
          "assumed_median_latency_ms": median_latency_ms,
      },
      "note": (
          "内存不是瓶颈（实测 2000 并发仅占数 MB）。真实约束是对端限速"
          "（实测 512 后吞吐不再增长）与本地文件描述符上限。"),
  }


def run_collection_async(ctx: records.RunContext,
                         plans: Iterable[ProbePlan],
                         progress: ProgressStore | None,
                         *,
                         concurrency: int = DEFAULT_ASYNC_CONCURRENCY,
                         timeout: float = 3.0,
                         retries: int = 1,
                         edns_buffer: int | None = 4096,
                         use_0x20: bool = True,
                         tcp_fallback: bool = True) -> dict[str, int]:
  """用 asyncio 事件循环执行采集。

  结构：
    - 事件循环线程：只做 socket 等待与解析，无阻塞调用
    - 写盘线程：消费有界队列，做 JSONL 写入与断点库更新

  断点库操作放在写盘线程，探测路径完全不碰 SQLite —— 这是把
  「探测延迟」与「持久化延迟」解耦的关键。
  """
  import asyncio

  from .dns_probe_async import collect_async

  writer = records.JsonlWriter(ctx.out_file)
  writer.write(records.run_start_record(ctx))

  counts: dict[str, int] = {}
  counts_lock = threading.Lock()
  # 有界队列：内存上限 = maxsize × 单条记录大小（约 2KB）
  write_queue: queue.Queue[Any] = queue.Queue(maxsize=max(1024, concurrency))
  write_error: list[BaseException] = []

  def writer_thread() -> None:
    while True:
      item = write_queue.get()
      try:
        if item is _STOP:
          return
        if write_error:
          continue
        kind, plan, record = item
        try:
          writer.write(record)
          if progress is not None and plan is not None:
            progress.mark_done(plan.key(), kind)
          counts[kind] = counts.get(kind, 0) + 1
          if kind == "error":
            ctx.errors += 1
          else:
            ctx.counter += 1
        except BaseException as exc:  # noqa: BLE001
          write_error.append(exc)
      finally:
        write_queue.task_done()

  wt = threading.Thread(target=writer_thread, name="jsonl-writer",
                        daemon=True)
  wt.start()

  status = "completed"

  def on_result(plan: ProbePlan, probe: dict | None,
                error: BaseException | None) -> None:
    # 在事件循环线程里被调用 —— 只做记录构造 + 入队，不做阻塞操作
    if error is not None:
      record = records.error_record(
          ctx, domain=plan.domain, qtype=plan.qtype,
          resolver=plan.resolver_dict(), stage="probe", error=error)
      write_queue.put(("error", plan, record))
      return
    outcome = (probe or {}).get("outcome", "unknown")
    record = records.observation_record(
        ctx, domain=plan.domain, qtype=plan.qtype,
        resolver=plan.resolver_dict(), probe=probe or {})
    write_queue.put((outcome, plan, record))

  # 断点：先在主线程过滤已完成的计划，避免把重复任务送进事件循环
  def pending() -> Iterator[ProbePlan]:
    for plan in plans:
      if progress is not None and progress.is_done(plan.key()):
        counts["skipped_done"] = counts.get("skipped_done", 0) + 1
        continue
      yield plan

  loop = asyncio.new_event_loop()
  try:
    asyncio.set_event_loop(loop)
    loop.run_until_complete(
        collect_async(pending(), on_result,
                      concurrency=concurrency, timeout=timeout,
                      retries=retries, edns_buffer=edns_buffer,
                      use_0x20=use_0x20, tcp_fallback=tcp_fallback))
  except KeyboardInterrupt:
    status = "aborted"
    raise
  finally:
    asyncio.set_event_loop(None)
    loop.close()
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


def run_collection_threads(ctx: records.RunContext,
                           plans: Iterable[ProbePlan],
                           progress: ProgressStore | None,
                           *,
                           concurrency: int = 64,
                           timeout: float = 3.0,
                           retries: int = 1,
                           edns_buffer: int | None = 4096,
                           use_0x20: bool = True,
                           tcp_fallback: bool = True) -> dict[str, int]:
  """线程池版本。用于对照、调试，或需要与同步探针行为完全一致时。

  内存不是问题（实测 2000 线程仅占 2.2MB 真实 RSS —— macOS 的线程栈
  是惰性分配，未触及的栈页不计入 RSS）。真正的约束是：
    - 线程调度抖动在高并发下会拉高尾延迟
    - 每个线程的生命周期管理开销（创建/销毁）
  实测吞吐与 asyncio 基本持平（512 并发时 578 vs 581 ops/s）。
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
          tcp_fallback=tcp_fallback)
    except BaseException as exc:  # noqa: BLE001
      write_queue.put(
          records.error_record(ctx, domain=plan.domain, qtype=plan.qtype,
                               resolver=plan.resolver_dict(),
                               stage="probe", error=exc))
      bump("error", error=True)
      return

    outcome = probe.get("outcome", "unknown")
    write_queue.put(
        records.observation_record(ctx, domain=plan.domain,
                                   qtype=plan.qtype,
                                   resolver=plan.resolver_dict(),
                                   probe=probe))
    bump(outcome, observation=True)
    if progress is not None:
      progress.mark_done(key, outcome)

  status = "completed"
  pool = ThreadPoolExecutor(max_workers=concurrency)
  try:
    futures = [pool.submit(worker, plan) for plan in plans]
    try:
      for fut in as_completed(futures):
        if fut.exception() is not None:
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


def run_collection(ctx: records.RunContext,
                   plans: Iterable[ProbePlan],
                   progress: ProgressStore | None,
                   *,
                   concurrency: int | None = None,
                   timeout: float = 3.0,
                   retries: int = 1,
                   edns_buffer: int | None = 4096,
                   use_0x20: bool = True,
                   tcp_fallback: bool = True,
                   engine: str = "async") -> dict[str, int]:
  """执行采集计划并把结果写入 ctx.out_file。

  `engine` 选择执行模型：
    "async"   —— 默认。asyncio 事件循环，内存与并发数解耦
    "threads" —— 线程池。仅在需要与同步探针完全一致或调试时使用

  返回按 outcome 分类的计数（含 "error" 与 "skipped_done"）。
  网络层失败不会抛出；只有写盘失败才抛。
  """
  if engine == "threads":
    return run_collection_threads(
        ctx, plans, progress,
        concurrency=concurrency or 64,
        timeout=timeout, retries=retries,
        edns_buffer=edns_buffer, use_0x20=use_0x20,
        tcp_fallback=tcp_fallback)

  if engine != "async":
    raise ValueError(f"unknown engine: {engine!r}")

  return run_collection_async(
      ctx, plans, progress,
      concurrency=concurrency or DEFAULT_ASYNC_CONCURRENCY,
      timeout=timeout, retries=retries,
      edns_buffer=edns_buffer, use_0x20=use_0x20,
      tcp_fallback=tcp_fallback)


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
