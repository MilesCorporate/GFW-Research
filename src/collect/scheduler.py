"""采集调度器：把 (domain × qtype × resolver) 的计划展开、并发执行、落盘。

设计要点：
  - **断点续采**：进度写入 SQLite（WAL + 批量提交），中断后用同一条命令续采。
  - **并发**：默认 asyncio 事件循环（IO 密集，GIL 不是瓶颈）；
    线程池是保留的对照引擎。
  - **背压**：结果经有界队列交给单一写线程。写线程失败后继续排空队列
    （丢弃而非阻塞），保证生产者不会死锁，最后由调用方抛出首个写错误。
  - **诚实计数**：成功/超时/格式错误/OS 错误分别计数并写入 run_end；
    计数与 `ctx.counter/errors` 的修改都在锁内，因为写线程与事件循环
    线程会并发访问。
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

  # 这些 outcome 是"可复现的结论"，重跑大概率得到同样结果，值得记入断点。
  # 其余（timeout / connection_refused / 各种 os_error / malformed_response）
  # 是瞬态事实，重跑可能成功 —— 它们**不应**被永久跳过。
  # 早期实现把所有 outcome 都写进断点，于是一次瞬时超时就让该单元永远不再采集。
  RESUMABLE_OUTCOMES = frozenset({
      "response",   # 拿到了结构合法的响应（rcode 是什么都属于真实回答）
      "nxdomain",
  })

  @staticmethod
  def make_key(domain: str, qtype: str, resolver_ip: str,
               fingerprint: str = "") -> str:
    """探测单元的断点键。

    `fingerprint` 是影响探测结果的参数摘要（timeout / retries / 0x20 /
    tcp_fallback / qtypes ...）。带上它之后，改变这些参数就不会错误地
    复用旧的"已完成"标记。

    早期实现只用 `domain|qtype|resolver`，于是把 timeout 从 3s 改成 10s
    重跑时，之前因超时而"完成"的单元会被整体跳过 —— 新参数下本可能成功
    的探测永远不会执行，而 run_start 里记录的却是新参数。
    """
    if fingerprint:
      return f"{domain}\x1f{qtype}\x1f{resolver_ip}\x1f{fingerprint}"
    return f"{domain}\x1f{qtype}\x1f{resolver_ip}"

  @staticmethod
  def fingerprint(params: dict[str, Any]) -> str:
    """把影响探测结果的参数压成短摘要（不含 limit 等采样参数）。"""
    import hashlib
    import json as _json

    keys = ("qtypes", "timeout", "retries", "use_0x20", "edns_buffer",
            "tcp_fallback")
    payload = {k: params.get(k) for k in keys}
    blob = _json.dumps(payload, sort_keys=True, default=str).encode()
    return hashlib.sha256(blob).hexdigest()[:12]

  def is_done(self, key: str) -> bool:
    with self._lock:
      cur = self._conn.execute(
          "SELECT outcome FROM done WHERE key = ?", (key,))
      row = cur.fetchone()
      if row is None:
        return False
      # 历史上写入的瞬时失败不应阻止重采
      return row[0] in self.RESUMABLE_OUTCOMES

  def mark_done(self, key: str, outcome: str) -> None:
    """记录一个单元已完成。

    只有 `RESUMABLE_OUTCOMES` 里的结论会阻止重采；瞬态失败也会被记下
    （便于统计"这个单元试过几次"），但 `is_done()` 不会因此返回 True。
    """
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
  # 影响探测结果的参数摘要；空串表示不区分参数（仅用于测试）
  fingerprint: str = ""

  def key(self) -> str:
    return ProgressStore.make_key(self.domain, self.qtype,
                                  self.resolver.primary, self.fingerprint)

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
              resolvers: Iterable[Resolver],
              *, fingerprint: str = "") -> Iterator[ProbePlan]:
  """展开采集计划。顺序固定为 domain → qtype → resolver，保证可复现。

  `fingerprint` 会进入断点键，避免不同探测参数共用进度记录。
  """
  qtype_list = list(qtypes)
  resolver_list = list(resolvers)
  for domain in domains:
    for qtype in qtype_list:
      for resolver in resolver_list:
        yield ProbePlan(domain=domain, qtype=qtype, resolver=resolver,
                        fingerprint=fingerprint)


def plan_size(domains: int, qtypes: int, resolvers: int) -> int:
  return domains * qtypes * resolvers


# ---------------------------------------------------------------------------
# 执行
# ---------------------------------------------------------------------------

_STOP = object()


# ---------------------------------------------------------------------------
# 异步执行（默认路径）
# ---------------------------------------------------------------------------

# 内存实测（benchmarks/bench_concurrency.py，**用真实 RSS 而非 ru_maxrss**）：
#   256/512/1000/2000 线程 -> +0.0 / +0.4 / +0.7 / +5.0 MB
#   asyncio 在同样并发档位下增量约 0.1 MB
#   两者内存都远非瓶颈；真实约束是对端限速与 fd 上限。
#
# 选 asyncio 为默认的真实理由，
# 不是内存，而是：
#   1. 事件循环单线程，没有线程调度抖动，延迟更稳定
#   2. fd 管理集中，便于将来做连接复用
#   3. 阻塞调用会立刻暴露（卡住整个循环）而不是悄悄占用一个线程
# threads 引擎保留作对照与调试用。
DEFAULT_ASYNC_CONCURRENCY = 512


# 实测吞吐上限（真实 DNS 查询，3000 次）：并发从 512 提到 1024，
# 吞吐停在约 313 ops/s 不再增长 —— 瓶颈是对端限速，不是本地资源。
# 任何"目标吞吐"若超过它，推导出的并发只是浪费 fd 并增加被拉黑的风险。
MEASURED_THROUGHPUT_CEILING_OPS = 313.0

# 实测推荐区间（8c16t/32GB）。下界来自"低于此并发会明显浪费等待时间"，
# 上界来自"超过此并发吞吐不再增长且限速风险上升"。
# Little's Law 推导结果会被夹在这个区间内 —— 纯公式推出来的数字
# 不一定是最优工作点。
RECOMMENDED_CONCURRENCY_RANGE = (200, 400)


def recommend_concurrency(target_ops_per_sec: float = 300.0,
                          median_latency_ms: float = 1600.0,
                          memory_budget_mb: float = 4096.0) -> dict[str, Any]:
  """按目标吞吐与实测延迟特征推导推荐并发度。

  这是 IO 等待型负载，**CPU 不是约束**：并发度由 Little's Law
  （吞吐 × 有效延迟）与内核资源（fd 上限、对端限速）决定。
  `cpu_total` 只用于给出 threads 引擎的对照上限，不参与 async 建议值。

  ## 默认值怎么来的（不是拍脑袋）

  - `target_ops_per_sec=300`：实测吞吐上限约 313 ops/s（见
    `MEASURED_THROUGHPUT_CEILING_OPS`）。**早期默认写 700**，
    比实测上限高出一倍多 —— 那个目标根本不可达，反推出来的
    「有效延迟 400ms」也只是为了凑数，导致建议并发虚高。
  - `median_latency_ms=1600`：由上面两个实测数字反推 ——
    512 并发时吞吐约 313 ops/s，313 × 1.6 ≈ 501，与 512 吻合。
    这里的"延迟"是**有效占位时间**，包含 3s 超时与重试，
    不是 8ms 的单次 RTT。用 RTT 套 Little's Law 会严重低估并发。

  ## 约束

  - 内存不是约束（实测 2000 并发仅占几 MB 真实 RSS），
    `memory_budget_mb` 仅作极端场景的显式上限。
  - 若 `target_ops_per_sec` 超过实测上限，推导结果会被上限钳制，
    并在 `derivation.requested_exceeds_measured` 里如实标注。

  返回建议值与完整推导过程（可审计）。
  """
  import os

  cpu_total = os.cpu_count() or 8

  # 目标吞吐不能超过实测上限：超过的部分不可达，只会浪费并发。
  effective_target = min(target_ops_per_sec, MEASURED_THROUGHPUT_CEILING_OPS)

  # 达到目标吞吐所需并发（Little's Law）
  needed = max(16, int(effective_target * median_latency_ms / 1000.0))

  # 内存约束：每连接约 0.2MB（实测值，含 socket 内核缓冲）
  per_conn_mb = 0.2
  by_memory = max(16, int(memory_budget_mb / per_conn_mb))

  # 线程模型的安全上限（对照用，不参与 async 建议值）
  thread_safe = max(16, min(200, cpu_total * 8))

  # ---- 合成建议值 ----
  # 1. 先夹到"实测推荐区间"的**上界**：纯 Little's Law 给出 480，
  #    但实测 400 以上不再带来吞吐收益，只会提高限速风险。
  # 2. 再受内存约束与硬上限影响，允许被压**低于**下界 ——
  #    内存紧张或目标吞吐很低时，压低并发是正确且必要的。
  #    区间下限只是"默认配置不该低于此"的经验值，不是硬性下限。
  low, high = RECOMMENDED_CONCURRENCY_RANGE
  suggested = min(max(needed, 16), high, by_memory, 4096)
  clamped_by_range = needed > high
  below_range = suggested < low

  return {
      "suggested_async_concurrency": suggested,
      "thread_safe_concurrency": thread_safe,
      "derivation": {
          "cpu_total": cpu_total,
          "cpu_role": "仅用于 threads 对照上限；IO 等待型负载不以 CPU 定并发",
          "little_law_needed": needed,
          "memory_cap": by_memory,
          "per_connection_mb": per_conn_mb,
          "memory_budget_mb": memory_budget_mb,
          "target_ops_per_sec": target_ops_per_sec,
          "effective_target_ops_per_sec": effective_target,
          "measured_throughput_ceiling_ops": MEASURED_THROUGHPUT_CEILING_OPS,
          "requested_exceeds_measured":
              target_ops_per_sec > MEASURED_THROUGHPUT_CEILING_OPS,
          "assumed_median_latency_ms": median_latency_ms,
          "recommended_range": list(RECOMMENDED_CONCURRENCY_RANGE),
          "clamped_by_range_ceiling": clamped_by_range,
          "below_recommended_range": below_range,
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
  # 有界队列：内存上限 = maxsize × 单条记录大小（约 2KB）
  write_queue: queue.Queue[Any] = queue.Queue(maxsize=max(1024, concurrency))
  write_error: list[BaseException] = []
  counts_lock = threading.Lock()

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
          # 计数与 ctx 都在写线程里改；但 pending() 在事件循环线程里
          # 累加 skipped_done，两者并发访问同一 dict，必须加锁。
          with counts_lock:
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
        with counts_lock:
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

  内存不是问题（实测 2000 线程仅占 5.0 MB 真实 RSS —— macOS 的线程栈
  是惰性分配，未触及的栈页不计入 RSS）。真正的约束是：
    - 线程调度抖动在高并发下会拉高尾延迟
    - 每个线程的生命周期管理开销（创建/销毁）
  在真实 DNS 查询下两者吞吐基本持平；选 async 作为默认是工程理由
  （阻塞调用会立刻暴露），不是性能理由。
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
        # (record, kind, plan) —— 断点与计数必须在**写盘成功之后**更新，
        # 否则写盘失败时进度已落库，该单元永远不会被重采。
        record, kind, plan = item
        try:
          writer.write(record)
          if progress is not None and plan is not None:
            progress.mark_done(plan.key(), kind)
          with lock:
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

  def bump(kind: str, *, observation: bool = False,
           error: bool = False) -> None:
    """只用于不进写队列的计数（如 skipped_done）。"""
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
      write_queue.put((
          records.error_record(ctx, domain=plan.domain, qtype=plan.qtype,
                               resolver=plan.resolver_dict(),
                               stage="probe", error=exc),
          "error", plan))
      return

    outcome = probe.get("outcome", "unknown")
    write_queue.put((
        records.observation_record(ctx, domain=plan.domain,
                                   qtype=plan.qtype,
                                   resolver=plan.resolver_dict(),
                                   probe=probe),
        outcome, plan))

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
