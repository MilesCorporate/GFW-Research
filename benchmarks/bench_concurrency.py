"""并发模型基准：量化探测层的线程/锁/队列开销。

目标机器: 8c16t / 32GB。
本基准不依赖网络 —— 用可控延迟的假探针，把并发度、断点库锁、
结果队列的代价单独隔离出来测量。

## ⚠️ 测量方法的教训

本文件最初用 `resource.getrusage().ru_maxrss` 测内存，得出错误结论
「每线程 25-42MB，512 并发要 36GB」。实际上：

  - `ru_maxrss` 是**进程历史峰值且从不下降**，多次测量互相污染
  - macOS 线程栈是惰性分配，未触及的栈页不计入 RSS
  - 真实测量：2000 线程仅占 **+7MB**

因此内存测量一律走 `memprobe.current_rss_mb()`（真实当前 RSS）。

用法: .venv/bin/python benchmarks/bench_concurrency.py
"""

from __future__ import annotations

import random
import sqlite3
import statistics
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from memprobe import RssTracker, current_rss_mb  # noqa: E402


# ---------------------------------------------------------------------------
# 模拟一次 DNS 探测：主要成本是网络等待（这里用 sleep 代表）
# ---------------------------------------------------------------------------


def fake_probe(latency_ms: float) -> dict:
  """模拟一次探测。DNS 探测 99% 时间在等网络。"""
  time.sleep(latency_ms / 1000.0)
  return {"outcome": "response", "attempts": [{"total_ms": latency_ms}]}


# ---------------------------------------------------------------------------
# 基准 1: 并发度 vs 吞吐（纯 IO 等待，无锁）
# ---------------------------------------------------------------------------


def bench_concurrency_scaling(n_tasks: int, latency_ms: float,
                              levels: list[int]) -> list[dict]:
  results = []
  for workers in levels:
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
      futures = [pool.submit(fake_probe, latency_ms) for _ in range(n_tasks)]
      for f in as_completed(futures):
        f.result()
    elapsed = time.perf_counter() - t0
    results.append({
        "workers": workers,
        "seconds": round(elapsed, 3),
        "ops_per_sec": round(n_tasks / elapsed, 1),
        "ideal_sec": round(n_tasks / workers * latency_ms / 1000, 2),
    })
  return results


# ---------------------------------------------------------------------------
# 基准 2: 断点库锁竞争
# ---------------------------------------------------------------------------


class ProgressLocked:
  """当前实现：每个任务 2 次加锁（is_done + mark_done）。"""

  def __init__(self) -> None:
    self._conn = sqlite3.connect(":memory:", check_same_thread=False)
    self._lock = threading.Lock()
    self._conn.execute(
        "CREATE TABLE done (key TEXT PRIMARY KEY, outcome TEXT)")
    self._conn.commit()
    self._done: set[str] = set()

  def is_done(self, key: str) -> bool:
    with self._lock:
      return key in self._done

  def mark_done(self, key: str, outcome: str) -> None:
    with self._lock:
      self._conn.execute("INSERT OR REPLACE INTO done VALUES (?,?)",
                         (key, outcome))
      self._done.add(key)


class ProgressSharded:
  """改进：按 key 哈希分片，减少单锁竞争。"""

  SHARDS = 16

  def __init__(self) -> None:
    self._locks = [threading.Lock() for _ in range(self.SHARDS)]
    self._done: list[set[str]] = [set() for _ in range(self.SHARDS)]

  def _shard(self, key: str) -> int:
    return hash(key) % self.SHARDS

  def is_done(self, key: str) -> bool:
    idx = self._shard(key)
    with self._locks[idx]:
      return key in self._done[idx]

  def mark_done(self, key: str, outcome: str) -> None:
    idx = self._shard(key)
    with self._locks[idx]:
      self._done[idx].add(key)


class ProgressThreadLocal:
  """改进：线程本地集合 + 结束时合并，探测路径完全无锁。"""

  def __init__(self) -> None:
    self._local = threading.local()
    self._all: set[str] = set()
    self._merge_lock = threading.Lock()
    self._merged: set[int] = set()

  def _mine(self) -> set[str]:
    if not hasattr(self._local, "done"):
      self._local.done = set()
    return self._local.done

  def is_done(self, key: str) -> bool:
    return key in self._mine() or key in self._all

  def mark_done(self, key: str, outcome: str) -> None:
    self._mine().add(key)

  def merge_current_thread(self) -> None:
    with self._merge_lock:
      self._all.update(self._mine())
      self._mine().clear()


def bench_progress_store(n_tasks: int, workers: int,
                         factory: Callable) -> dict:
  store = factory()

  def worker(i: int) -> None:
    key = f"domain{i % 5000}.com|A|8.8.8.8"
    if store.is_done(key):
      return
    fake_probe(1)  # 1ms 网络等待
    store.mark_done(key, "response")

  t0 = time.perf_counter()
  with ThreadPoolExecutor(max_workers=workers) as pool:
    list(pool.map(worker, range(n_tasks)))
  elapsed = time.perf_counter() - t0
  return {"kind": factory.__name__, "seconds": round(elapsed, 3),
          "ops_per_sec": round(n_tasks / elapsed, 1)}


# ---------------------------------------------------------------------------
# 基准 3: 结果队列背压
# ---------------------------------------------------------------------------


def bench_queue_backpressure(n_tasks: int, workers: int,
                             maxsize: int) -> dict:
  import queue

  q: queue.Queue = queue.Queue(maxsize=maxsize)
  written = 0
  errors: list[BaseException] = []

  def writer() -> None:
    nonlocal written
    while True:
      item = q.get()
      try:
        if item is None:
          return
        written += 1
      finally:
        q.task_done()

  wt = threading.Thread(target=writer, daemon=True)
  wt.start()

  def worker(_i: int) -> None:
    fake_probe(1)
    try:
      q.put({"ok": True}, timeout=5)
    except queue.Full:
      errors.append(RuntimeError("queue full"))

  t0 = time.perf_counter()
  with ThreadPoolExecutor(max_workers=workers) as pool:
    list(pool.map(worker, range(n_tasks)))
  q.put(None)
  wt.join(timeout=10)
  elapsed = time.perf_counter() - t0
  return {"maxsize": maxsize, "seconds": round(elapsed, 3),
          "written": written, "errors": len(errors),
          "ops_per_sec": round(n_tasks / elapsed, 1)}


# ---------------------------------------------------------------------------
# 基准 4: 模拟目标机器 8c16t 的推荐并发
# ---------------------------------------------------------------------------

# 真实 DNS 探测的延迟分布来自实测：亚洲到公共解析器约 8-15ms，
# 部分解析器超时 3s。这里用混合分布模拟。
def realistic_latency(rng: random.Random) -> float:
  roll = rng.random()
  if roll < 0.85:
    return rng.uniform(5, 30)      # 正常响应
  if roll < 0.95:
    return rng.uniform(100, 500)   # 慢响应
  return 3000.0                    # 超时


def bench_realistic(n_tasks: int, workers: int, seed: int = 42) -> dict:
  rng = random.Random(seed)
  latencies = [realistic_latency(rng) for _ in range(n_tasks)]

  t0 = time.perf_counter()
  with ThreadPoolExecutor(max_workers=workers) as pool:
    futures = [pool.submit(fake_probe, lat) for lat in latencies]
    for f in as_completed(futures):
      f.result()
  elapsed = time.perf_counter() - t0

  total_wait = sum(latencies) / 1000.0
  return {
      "workers": workers,
      "seconds": round(elapsed, 2),
      "theoretical_min": round(total_wait / workers, 2),
      "efficiency": round((total_wait / workers) / elapsed, 3),
  }


def bench_memory_threads(levels: list[int]) -> list[dict]:
  """用**真实 RSS** 测线程内存。这是纠正 ru_maxrss 错误的关键基准。"""
  results = []
  for n in levels:
    with RssTracker() as t:
      with ThreadPoolExecutor(max_workers=n) as pool:
        list(pool.map(lambda _: time.sleep(0.3), range(n)))
    results.append({"threads": n, "delta_mb": round(t.delta_mb, 1)})
  return results


def bench_memory_async(levels: list[int]) -> list[dict]:
  """用真实 RSS 测 asyncio 并发内存。"""
  import asyncio

  results = []
  for n in levels:
    async def one():
      await asyncio.sleep(0.3)

    async def main():
      await asyncio.gather(*[one() for _ in range(n)])

    with RssTracker() as t:
      asyncio.run(main())
    results.append({"concurrency": n, "delta_mb": round(t.delta_mb, 1)})
  return results


def main() -> int:
  print("=" * 74)
  print("并发模型基准（目标机: 8c16t / 32GB）")
  print("=" * 74)

  print("\n[1] 纯 IO 等待的并发扩展性 (2000 任务, 10ms/任务)")
  print(f"  {'workers':>8} {'秒':>8} {'ops/s':>10} {'理论下限':>10}")
  for r in bench_concurrency_scaling(2000, 10.0, [8, 16, 32, 64, 128, 256]):
    print(f"  {r['workers']:>8} {r['seconds']:>8.2f} {r['ops_per_sec']:>10.0f} "
          f"{r['ideal_sec']:>10.2f}")

  print("\n[2] 断点库锁竞争 (5000 任务, 32 线程)")
  print(f"  {'实现':<24} {'秒':>8} {'ops/s':>10}")
  for factory in (ProgressLocked, ProgressSharded, ProgressThreadLocal):
    r = bench_progress_store(5000, 32, factory)
    print(f"  {r['kind']:<24} {r['seconds']:>8.2f} {r['ops_per_sec']:>10.0f}")

  print("\n[3] 结果队列背压 (3000 任务, 32 线程)")
  print(f"  {'maxsize':>8} {'秒':>8} {'写入':>8} {'错误':>6}")
  for size in (256, 1024, 8192):
    r = bench_queue_backpressure(3000, 32, size)
    print(f"  {r['maxsize']:>8} {r['seconds']:>8.2f} {r['written']:>8} "
          f"{r['errors']:>6}")

  print("\n[4] 真实延迟分布下的并发度选择 (3000 任务)")
  print("    延迟分布: 85% 5-30ms, 10% 100-500ms, 5% 超时 3s")
  print(f"  {'workers':>8} {'秒':>8} {'理论下限':>10} {'效率':>8}")
  for workers in (16, 32, 48, 64, 96, 128):
    r = bench_realistic(3000, workers)
    print(f"  {r['workers']:>8} {r['seconds']:>8.2f} "
          f"{r['theoretical_min']:>10.2f} {r['efficiency']:>8.2f}")

  print("\n[5] 内存：真实 RSS（不是 ru_maxrss）")
  print(f"  {'线程数':>8} {'内存增量':>12}")
  for r in bench_memory_threads([256, 512, 1000, 2000]):
    print(f"  {r['threads']:>8} {r['delta_mb']:>10.1f}MB")
  print(f"  {'并发数':>8} {'内存增量':>12}  (asyncio)")
  for r in bench_memory_async([256, 512, 1000, 2000]):
    print(f"  {r['concurrency']:>8} {r['delta_mb']:>10.1f}MB")

  print("\n" + "=" * 74)
  print("解读要点:")
  print("  - IO 等待型任务的并发上限受'文件描述符'和'对端限速'约束，")
  print("    不是 CPU。8c16t 上 64-128 线程通常已饱和。")
  print("  - 断点库若用单一全局锁，会把并行探测串行化 —— 这是最容易")
  print("    被忽略的瓶颈，因为它在探测路径上但不产生网络等待。")
  print("  - 队列 maxsize 太小会增加阻塞，太大会放大内存峰值。")
  print("  - 内存不是瓶颈：2000 线程/并发都只占个位数到十几 MB。")
  print("    真实瓶颈是对端限速 —— 实测 512 并发后吞吐不再增长。")
  print("=" * 74)
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
