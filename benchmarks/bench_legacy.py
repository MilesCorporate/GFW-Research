"""性能基准：量化旧实现的真实开销，用于验证修复效果。

不依赖 pymongo —— 用一个行为等价的 in-memory 集合模拟 find() 的
反序列化成本（每返回一个 doc 就深拷贝一份），这样"36 次全表扫描"
的代价能被真实测出来。

用法: PYTHONPATH=src python3 benchmarks/bench_legacy.py
"""

from __future__ import annotations

import copy
import gc
import json
import random
import sys
import time
import tracemalloc
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


# ---------------------------------------------------------------------------
# 假集合：模拟 pymongo 的 find() 语义（每次返回独立拷贝）
# ---------------------------------------------------------------------------


class FakeCursor:
  def __init__(self, docs: list[dict]):
    self._docs = docs

  def __iter__(self):
    for doc in self._docs:
      # pymongo 每个 doc 都会反序列化成新对象
      yield copy.deepcopy(doc)

  def batch_size(self, n):
    return self


class FakeCollection:
  def __init__(self, docs: list[dict], name: str = "fake"):
    self.docs = docs
    self.name = name
    self.find_calls = 0
    self.bytes_scanned = 0

  def find(self, query=None, projection=None):
    self.find_calls += 1
    self.bytes_scanned += len(self.docs)
    if not query:
      return FakeCursor(self.docs)
    out = []
    for d in self.docs:
      if all(d.get(k) == v for k, v in query.items()):
        out.append(d)
    return FakeCursor(out)

  def count_documents(self, query=None):
    return len(self.docs)


def make_dns_docs(n: int, resolvers: list[str], seed: int = 0) -> list[dict]:
  rng = random.Random(seed)
  domains = [f"d{i}.example.com" for i in range(max(1, n // 20))]
  docs = []
  for i in range(n):
    docs.append({
        "timestamp": f"2024-10-{1 + i % 28:02d}T{i % 24:02d}:00:00",
        "domain": domains[i % len(domains)],
        "dns_server": resolvers[i % len(resolvers)],
        "record_type": "A" if i % 2 else "AAAA",
        "error_code": rng.choice(["NoAnswer", "SERVFAIL", "NOERROR", ""]),
        "ips": [f"10.0.{i % 256}.{i % 254}"],
    })
  return docs


RESOLVERS = [f"8.8.8.{i}" for i in range(36)]


# ---------------------------------------------------------------------------
# 基准 1: 36 次全表扫描 vs 单次扫描
# ---------------------------------------------------------------------------


def bench_full_table_scans(n_docs: int, n_resolvers: int) -> dict:
  """复刻 DNSPoisoningPlot 的模式：每个 resolver 一次全表 find()。"""
  docs = make_dns_docs(n_docs, RESOLVERS[:n_resolvers])
  coll = FakeCollection(docs)

  # --- 旧模式 ---
  gc.collect()
  tracemalloc.start()
  t0 = time.perf_counter()
  per_resolver = defaultdict(Counter)
  for server in RESOLVERS[:n_resolvers]:
    for doc in coll.find({"dns_server": server}):
      per_resolver[server][doc["error_code"]] += 1
  old_time = time.perf_counter() - t0
  _, old_peak = tracemalloc.get_traced_memory()
  tracemalloc.stop()
  old_calls = coll.find_calls

  # --- 新模式：单次扫描 + 分桶 ---
  coll2 = FakeCollection(docs)
  gc.collect()
  tracemalloc.start()
  t0 = time.perf_counter()
  per_resolver2 = defaultdict(Counter)
  server_set = set(RESOLVERS[:n_resolvers])
  for doc in coll2.find({}):
    srv = doc.get("dns_server")
    if srv in server_set:
      per_resolver2[srv][doc.get("error_code")] += 1
  new_time = time.perf_counter() - t0
  _, new_peak = tracemalloc.get_traced_memory()
  tracemalloc.stop()

  return {
      "n_docs": n_docs,
      "n_resolvers": n_resolvers,
      "old_find_calls": old_calls,
      "new_find_calls": coll2.find_calls,
      "old_seconds": round(old_time, 4),
      "new_seconds": round(new_time, 4),
      "speedup": round(old_time / new_time, 2) if new_time else 0,
      "old_peak_mb": round(old_peak / 1e6, 1),
      "new_peak_mb": round(new_peak / 1e6, 1),
  }


# ---------------------------------------------------------------------------
# 基准 2: 全量驻留 vs 生成器流式
# ---------------------------------------------------------------------------


def bench_residency(n_rows: int) -> dict:
  """复刻 CM_DNSP 的 readingResults=[] 累积模式。"""
  # --- 旧模式：全部 dict 驻留 ---
  gc.collect()
  tracemalloc.start()
  t0 = time.perf_counter()
  results = []
  for i in range(n_rows):
    results.append({
        "timestamp": f"2024-10-02T08:13:{i % 60:02d}.995505",
        "domain": f"d{i % 1000}.example.com",
        "dns_server": "8.8.8.8",
        "ips": "['202.160.128.205']['2a03:2880:f10c:83:face:b00c:0:25de']",
    })
  old_time = time.perf_counter() - t0
  _, old_peak = tracemalloc.get_traced_memory()
  tracemalloc.stop()
  del results
  gc.collect()

  # --- 新模式：生成器 + 批量写 ---
  def gen():
    for i in range(n_rows):
      yield {
          "timestamp": f"2024-10-02T08:13:{i % 60:02d}.995505",
          "domain": f"d{i % 1000}.example.com",
          "dns_server": "8.8.8.8",
          "ips": "['202.160.128.205']['2a03:2880:f10c:83:face:b00c:0:25de']",
      }

  gc.collect()
  tracemalloc.start()
  t0 = time.perf_counter()
  batch = []
  written = 0
  for row in gen():
    batch.append(row)
    if len(batch) >= 1000:
      # 模拟 insert_many：序列化后丢弃
      written += len(batch)
      batch = []
  new_time = time.perf_counter() - t0
  _, new_peak = tracemalloc.get_traced_memory()
  tracemalloc.stop()

  return {
      "n_rows": n_rows,
      "old_peak_mb": round(old_peak / 1e6, 1),
      "new_peak_mb": round(new_peak / 1e6, 1),
      "peak_reduction": round(old_peak / new_peak, 1) if new_peak else 0,
      "old_seconds": round(old_time, 4),
      "new_seconds": round(new_time, 4),
      "rows": written,
  }


# ---------------------------------------------------------------------------
# 基准 3: 锁粒度对并发的影响
# ---------------------------------------------------------------------------


def bench_lock_granularity(n_docs: int, n_threads: int = 8) -> dict:
  """复刻 _process_document 把全部 CPU 工作包在 self.lock 里。"""
  import threading

  docs = make_dns_docs(n_docs, RESOLVERS[:4])

  def work(doc) -> dict:
    # 模拟解析 + 合并的 CPU 成本
    flat = set()
    for field, value in doc.items():
      if isinstance(value, list):
        flat.update(str(v) for v in value)
    return {doc["domain"]: flat}

  # --- 旧模式：整个处理过程持锁 ---
  lock = threading.Lock()
  store: dict = {}

  def worker_old(chunk):
    for doc in chunk:
      with lock:                      # ← 锁包住全部工作
        result = work(doc)
        for k, v in result.items():
          store.setdefault(k, set()).update(v)

  chunks = [docs[i::n_threads] for i in range(n_threads)]
  t0 = time.perf_counter()
  threads = [threading.Thread(target=worker_old, args=(c,)) for c in chunks]
  for t in threads:
    t.start()
  for t in threads:
    t.join()
  old_time = time.perf_counter() - t0

  # --- 新模式：锁只保护写入 ---
  lock2 = threading.Lock()
  store2: dict = {}

  def worker_new(chunk):
    for doc in chunk:
      result = work(doc)              # ← 无锁计算
      with lock2:                     # ← 只有写入加锁
        for k, v in result.items():
          store2.setdefault(k, set()).update(v)

  t0 = time.perf_counter()
  threads = [threading.Thread(target=worker_new, args=(c,)) for c in chunks]
  for t in threads:
    t.start()
  for t in threads:
    t.join()
  new_time = time.perf_counter() - t0

  return {
      "n_docs": n_docs,
      "n_threads": n_threads,
      "old_seconds": round(old_time, 4),
      "new_seconds": round(new_time, 4),
      "speedup": round(old_time / new_time, 2) if new_time else 0,
  }


# ---------------------------------------------------------------------------
# 基准 4: gc.collect() 频率代价
# ---------------------------------------------------------------------------


def bench_gc(n_docs: int) -> dict:
  docs = make_dns_docs(n_docs, RESOLVERS[:4])

  t0 = time.perf_counter()
  acc = []
  for i, doc in enumerate(docs):
    acc.append(doc["domain"])
    if i % 1000 == 0:
      gc.collect()                     # 旧实现：每 1000 条强制全量 GC
  with_gc = time.perf_counter() - t0

  t0 = time.perf_counter()
  acc = []
  for doc in docs:
    acc.append(doc["domain"])
  without_gc = time.perf_counter() - t0

  return {
      "n_docs": n_docs,
      "with_gc_seconds": round(with_gc, 4),
      "without_gc_seconds": round(without_gc, 4),
      "overhead": round(with_gc / without_gc, 2) if without_gc else 0,
  }


# ---------------------------------------------------------------------------
# 基准 5: 逐条 insert_one vs 批量 insert_many
# ---------------------------------------------------------------------------


def bench_insert(n_docs: int) -> dict:
  """模拟每条 insert_one 的网络往返（用 0.1ms 代表本地 Mongo RTT）。"""
  RTT = 0.0001  # 100µs，乐观估计

  t0 = time.perf_counter()
  for _ in range(n_docs):
    time.sleep(RTT)
  one_by_one = time.perf_counter() - t0

  t0 = time.perf_counter()
  for _ in range(0, n_docs, 1000):
    time.sleep(RTT)
  batched = time.perf_counter() - t0

  return {
      "n_docs": n_docs,
      "one_by_one_seconds": round(one_by_one, 3),
      "batched_seconds": round(batched, 3),
      "speedup": round(one_by_one / batched, 1) if batched else 0,
  }


def main() -> int:
  print("=" * 72)
  print("复刻旧实现的开销（in-memory 等价模型）")
  print("=" * 72)

  print("\n[1] 36 次全表扫描 vs 单次扫描")
  for n in (20_000, 100_000):
    r = bench_full_table_scans(n, 36)
    print(f"  {n:>7,} docs: find 调用 {r['old_find_calls']} -> "
          f"{r['new_find_calls']}, "
          f"{r['old_seconds']}s -> {r['new_seconds']}s "
          f"({r['speedup']}x), 峰值 {r['old_peak_mb']}MB -> {r['new_peak_mb']}MB")

  print("\n[2] 全量驻留 vs 生成器流式")
  for n in (100_000, 500_000):
    r = bench_residency(n)
    print(f"  {n:>7,} rows: 峰值 {r['old_peak_mb']}MB -> {r['new_peak_mb']}MB "
          f"({r['peak_reduction']}x 降低)")

  print("\n[3] 锁粒度 (8 线程) —— 实测证明这不是有效优化")
  r = bench_lock_granularity(40_000)
  print(f"  {r['n_docs']:>7,} docs: {r['old_seconds']}s -> "
        f"{r['new_seconds']}s ({r['speedup']}x)")
  print("  说明: GIL 下 CPU 密集线程本就无并行收益。缩小锁粒度不解决问题，")
  print("        真正该做的是去掉锁或改多进程。此项保留仅为记录结论。")

  print("\n[4] gc.collect() 每 1000 条")
  r = bench_gc(200_000)
  print(f"  {r['n_docs']:>7,} docs: {r['with_gc_seconds']}s -> "
        f"{r['without_gc_seconds']}s ({r['overhead']}x 开销)")

  print("\n[5] 逐条 insert_one vs 批量 (RTT=100µs)")
  r = bench_insert(10_000)
  print(f"  {r['n_docs']:>7,} docs: {r['one_by_one_seconds']}s -> "
        f"{r['batched_seconds']}s ({r['speedup']}x)")

  print("\n" + "=" * 72)
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
