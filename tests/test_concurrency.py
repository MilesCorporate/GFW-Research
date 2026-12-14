"""多线程与并发模型的回归测试。

锁定两类问题：
  1. 两个执行引擎（async / threads）产出的记录结构必须一致
  2. 内存测量必须用真实 RSS 而非 ru_maxrss（后者会给出错误结论）
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmarks"))

from collect import records, scheduler
from collect.inventory import Resolver
from memprobe import RssTracker, current_rss_mb, peak_rss_mb


class TestConcurrencyRecommendation(unittest.TestCase):

  def test_returns_positive_values(self):
    rec = scheduler.recommend_concurrency()
    self.assertGreater(rec["suggested_async_concurrency"], 0)
    self.assertGreater(rec["thread_safe_concurrency"], 0)

  def test_derivation_is_auditable(self):
    """推荐值必须附带推导过程，不能是拍脑袋的魔数。"""
    rec = scheduler.recommend_concurrency()
    for key in ("cpu_total", "little_law_needed", "memory_cap",
                "per_connection_mb", "target_ops_per_sec"):
      self.assertIn(key, rec["derivation"])

  def test_higher_latency_needs_more_concurrency(self):
    """有效延迟越高，达到同样吞吐所需并发越大（Little's Law）。"""
    low = scheduler.recommend_concurrency(median_latency_ms=50)
    high = scheduler.recommend_concurrency(median_latency_ms=2000)
    self.assertLess(low["suggested_async_concurrency"],
                    high["suggested_async_concurrency"])

  def test_memory_budget_caps_concurrency(self):
    tight = scheduler.recommend_concurrency(memory_budget_mb=10)
    loose = scheduler.recommend_concurrency(memory_budget_mb=10000)
    self.assertLessEqual(tight["suggested_async_concurrency"],
                         loose["suggested_async_concurrency"])

  def test_note_does_not_claim_memory_is_bottleneck(self):
    """纠正前的错误结论说内存是瓶颈；现在必须明确否认。"""
    rec = scheduler.recommend_concurrency()
    self.assertIn("内存不是瓶颈", rec["note"])


class TestEngineEquivalence(unittest.TestCase):
  """两个引擎必须产出完全同构的记录。"""

  def _run(self, engine: str) -> list[dict]:
    with tempfile.TemporaryDirectory() as td:
      out = Path(td)
      ctx = records.RunContext.create(out, {}, {})
      r = Resolver(provider="X", region="Global", ipv4="127.0.0.1",
                   ipv6=None)
      plans = list(scheduler.iter_plan(["a.test", "b.test"], ["A"], [r]))
      scheduler.run_collection(ctx, plans, None, concurrency=2,
                               timeout=0.2, retries=0, engine=engine)
      return [x for x in records.iter_jsonl(ctx.out_file)
              if x["record_type"] in (records.REC_OBSERVATION,
                                      records.REC_ERROR)]

  def test_same_top_level_keys(self):
    a = self._run("async")
    t = self._run("threads")
    self.assertEqual(len(a), len(t))
    for rec_a, rec_t in zip(a, t):
      self.assertEqual(set(rec_a), set(rec_t))

  def test_same_probe_keys(self):
    a = self._run("async")[0]
    t = self._run("threads")[0]
    self.assertEqual(set(a["probe"]), set(t["probe"]))
    self.assertEqual(set(a["probe"]["attempts"][0]),
                     set(t["probe"]["attempts"][0]))

  def test_no_scheduler_errors_in_either_engine(self):
    for engine in ("async", "threads"):
      with tempfile.TemporaryDirectory() as td:
        ctx = records.RunContext.create(Path(td), {}, {})
        r = Resolver(provider="X", region="Global", ipv4="127.0.0.1",
                     ipv6=None)
        plans = list(scheduler.iter_plan(["x.test"], ["A"], [r]))
        counts = scheduler.run_collection(ctx, plans, None, concurrency=1,
                                          timeout=0.2, retries=0,
                                          engine=engine)
        self.assertNotIn("scheduler_error", counts, engine)

  def test_os_error_path_is_identical(self):
    """OSError 分支的字段必须逐字段一致。

    早期异步版刻意不写 `os_error`（注释却声称与同步版一致），
    两个引擎只在 connection-refused 路径相同；遇到 EACCES 等错误就分叉。
    这里直接用探针层对比，避免依赖真实网络。
    """
    import asyncio

    from collect import dns_probe, dns_probe_async

    # 255.255.255.255 在多数平台上给出 EACCES/ENETUNREACH
    sync = dns_probe.probe_dns("equiv.test", "A", "255.255.255.255",
                               timeout=0.2, retries=0)

    async def _run():
      return await dns_probe_async.probe_dns_async(
          "equiv.test", "A", "255.255.255.255", timeout=0.2, retries=0)

    async_result = asyncio.run(_run())

    self.assertEqual(sync["outcome"], async_result["outcome"])
    self.assertEqual(set(sync["attempts"][-1]),
                     set(async_result["attempts"][-1]),
                     "两个引擎的 attempt 字段集合不一致")

  def test_unknown_engine_raises(self):
    ctx = records.RunContext.create(Path("."), {}, {})
    with self.assertRaises(ValueError):
      scheduler.run_collection(ctx, [], None, engine="bogus")


class TestMemoryMeasurement(unittest.TestCase):
  """锁定正确的内存测量方法。

  这是回归测试：早期用 ru_maxrss 得出「每线程 25-42MB」的错误结论，
  差点导致不必要的架构改造。
  """

  def test_current_rss_is_bounded(self):
    rss = current_rss_mb()
    self.assertGreater(rss, 0)
    self.assertLess(rss, 10_000, "当前 RSS 异常大，可能有泄漏")

  def test_peak_rss_units_are_megabytes(self):
    """peak 与 current 必须同单位，否则"peak 不可用于增量"的论证失效。

    回归：macOS 的 `ru_maxrss` 是字节，早期实现除以 1e3（得到 KB）
    却当成 MB 返回，实测报 15908 "MB" 而 current 只有 15.5 MB。
    旧测试断言 `peak >= current * 0.5` 在这种量级错误下恒真。
    """
    peak = peak_rss_mb()
    current = current_rss_mb()
    self.assertGreater(peak, 0)
    self.assertLess(peak / current, 10,
                    f"peak({peak:.1f}MB) 与 current({current:.1f}MB) 量级不一致，"
                    "很可能是 ru_maxrss 单位换算错误")

  def test_peak_rss_is_not_usable_for_delta(self):
    """peak 是历史峰值，不会因为释放而下降 —— 文档化的差异。"""
    junk = [bytearray(50 * 1024 * 1024)]
    _ = junk[0][0]  # 触实内存
    peak_after = peak_rss_mb()
    del junk
    import gc

    gc.collect()
    current = current_rss_mb()
    # peak 不会因为释放而下降
    self.assertGreaterEqual(peak_after, current)

  def test_tracker_measures_real_delta(self):
    with RssTracker() as t:
      held = [bytearray(20 * 1024 * 1024)]  # 占用 20MB
      t.sample()
      self.assertGreater(t.peak_inside_mb, t.before_mb)
      del held
    # 分配后释放，delta 应远小于 20MB
    self.assertLess(t.delta_mb, 25)

  def test_many_threads_use_little_memory(self):
    """macOS 线程栈惰性分配，2000 线程也只占几 MB。

    这是对「每线程 25-42MB」错误结论的直接反驳。
    """
    import time

    from concurrent.futures import ThreadPoolExecutor

    with RssTracker() as t:
      with ThreadPoolExecutor(max_workers=256) as pool:
        list(pool.map(lambda _: time.sleep(0.05), range(256)))
    self.assertLess(t.delta_mb, 200,
                    f"256 线程占用 {t.delta_mb:.0f}MB，与惰性分配理论不符")


class TestAsyncProbeFields(unittest.TestCase):
  """异步探针的字段必须与同步版一致。"""

  def test_field_parity(self):
    from collect.dns_probe import probe_dns
    from collect.dns_probe_async import probe_dns_async
    import asyncio

    sync = probe_dns("example.invalid", "A", "127.0.0.1", timeout=0.2,
                     retries=0)
    asy = asyncio.run(
        probe_dns_async("example.invalid", "A", "127.0.0.1",
                        timeout=0.2, retries=0))
    self.assertEqual(set(sync), set(asy))
    self.assertEqual(set(sync["attempts"][0]), set(asy["attempts"][0]))
    self.assertEqual(sync["outcome"], asy["outcome"])


if __name__ == "__main__":
  unittest.main(verbosity=2)
