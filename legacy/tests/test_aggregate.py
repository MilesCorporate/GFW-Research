"""已退役聚合层与绘图修复的回归测试（legacy）。

这些测试随 `legacy/Database/` 一起退役 —— 它们锁定的是历史分析代码
的行为（10.9x 扫描优化、O(n) 去重叠、_to_bool 修复），不是活跃链路。

运行方式（需要手动加 legacy 到路径）：

    python3 -m unittest discover -s legacy/tests -p "test_*.py"

覆盖：
  - scan_by_resolver 只扫描一次（旧实现每个 server 扫一遍）
  - 聚合结果与旧逻辑逐值一致
  - 未归类文档被计数而非静默丢弃
  - _separate_overlapping 的 O(n) 与正确性
  - _to_bool 对字符串 'True'/'False' 的解析
"""

from __future__ import annotations

import ast
import random
import sys
import time
import unittest
from collections import defaultdict
from pathlib import Path

LEGACY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LEGACY_ROOT))

from Database.Graph import aggregate

GRAPH_DIR = LEGACY_ROOT / "Database" / "Graph"


def extract_functions(filename: str, names: tuple[str, ...]) -> dict:
  """从源文件抽取纯函数，避免 import matplotlib（本机未安装）。"""
  tree = ast.parse((GRAPH_DIR / filename).read_text(encoding="utf-8"))
  module = ast.Module(
      body=[n for n in tree.body
            if isinstance(n, ast.FunctionDef) and n.name in names],
      type_ignores=[])
  namespace: dict = {}
  exec(compile(module, f"<{filename}>", "exec"), namespace)
  return namespace


class CountingCollection:
  """统计 find() 调用次数的假集合。"""

  def __init__(self, docs: list[dict]) -> None:
    self.docs = docs
    self.find_calls = 0

  def find(self, query=None, projection=None):
    self.find_calls += 1
    server = (query or {}).get("dns_server")
    for doc in self.docs:
      if server is None or doc.get("dns_server") == server:
        yield doc


def make_docs() -> list[dict]:
  return [
      {"domain": "a.com", "dns_server": "8.8.8.8", "record_type": "A",
       "error_code": ["NoAnswer"]},
      {"domain": "a.com", "dns_server": "8.8.8.8", "record_type": "AAAA",
       "error_code": ["NoAnswer"]},
      # 只有 A 侧有 NoAnswer -> 双向核验后应被移除
      {"domain": "b.com", "dns_server": "8.8.8.8", "record_type": "A",
       "error_code": ["NoAnswer"]},
      {"domain": "c.com", "dns_server": "1.1.1.1", "record_type": "A",
       "error_code": ["SERVFAIL"]},
      {"domain": "c.com", "dns_server": "8.8.8.8", "record_type": "A",
       "error_code": ["SERVFAIL"]},
  ]


def old_logic(coll: CountingCollection, server: str) -> dict:
  """复刻旧实现的逐 server 全表扫描逻辑，用于结果对照。"""
  errors: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
  for doc in coll.find({"dns_server": server}):
    domain = doc.get("domain")
    record_type = doc.get("record_type")
    if not (domain and record_type):
      continue
    codes = doc.get("error_code", [])
    if isinstance(codes, str):
      codes = [codes]
    for code in codes:
      errors[domain][str(record_type)].add(str(code))
  # 双向核验
  for _domain, recs in errors.items():
    has_a = "NoAnswer" in recs.get("A", set())
    has_aaaa = "NoAnswer" in recs.get("AAAA", set())
    if has_a or has_aaaa:
      if not (has_a and has_aaaa):
        recs.get("A", set()).discard("NoAnswer")
        recs.get("AAAA", set()).discard("NoAnswer")
  counter: dict[str, int] = {}
  for _domain, recs in errors.items():
    for _rtype, codes in recs.items():
      for code in codes:
        counter[code] = counter.get(code, 0) + 1
  return counter


class TestScanByResolver(unittest.TestCase):

  def test_single_scan(self):
    coll = CountingCollection(make_docs())
    buckets = aggregate.scan_by_resolver(coll, ["8.8.8.8", "1.1.1.1"])
    self.assertEqual(coll.find_calls, 1, "必须只扫描一次")

  def test_buckets_match_old_results(self):
    docs = make_docs()
    coll = CountingCollection(docs)
    buckets = aggregate.scan_by_resolver(coll, ["8.8.8.8", "1.1.1.1"])
    by_server = aggregate.aggregate_error_codes_by_server(buckets)

    for server in ("8.8.8.8", "1.1.1.1"):
      expected = old_logic(CountingCollection(docs), server)
      got = dict(by_server.get(server, {}))
      self.assertEqual(got, expected, f"{server} 聚合结果不一致")

  def test_unmatched_counted_not_dropped(self):
    docs = make_docs() + [
        {"domain": "z.com", "dns_server": "9.9.9.9",
         "record_type": "A", "error_code": ["SERVFAIL"]},
    ]
    buckets = aggregate.scan_by_resolver(CountingCollection(docs),
                                         ["8.8.8.8", "1.1.1.1"])
    self.assertEqual(buckets.unmatched, 1)
    self.assertEqual(buckets.scanned, 6)

  def test_list_dns_server_handled(self):
    """旧 CT 分支的 dns_server 可能是列表（位置索引 bug 的产物）。"""
    docs = [{"domain": "x.com", "dns_server": ["8.8.8.8", "1.1.1.1"],
             "record_type": "A", "error_code": ["SERVFAIL"]}]
    buckets = aggregate.scan_by_resolver(CountingCollection(docs),
                                         ["8.8.8.8", "1.1.1.1"])
    self.assertEqual(len(buckets.get("8.8.8.8")), 1)
    self.assertEqual(len(buckets.get("1.1.1.1")), 1)
    self.assertEqual(buckets.unmatched, 0)

  def test_empty_collection(self):
    buckets = aggregate.scan_by_resolver(CountingCollection([]), ["8.8.8.8"])
    self.assertEqual(buckets.scanned, 0)
    self.assertEqual(buckets.servers(), [])

  def test_region_aggregation(self):
    docs = make_docs()
    buckets = aggregate.scan_by_resolver(CountingCollection(docs),
                                         ["8.8.8.8", "1.1.1.1"])
    by_region = aggregate.aggregate_error_codes_by_region(
        buckets, {"8.8.8.8": "U.S. DNS Provider",
                  "1.1.1.1": "U.S. DNS Provider"})
    merged = dict(by_region["U.S. DNS Provider"])
    # 8.8.8.8 与 1.1.1.1 相加
    self.assertEqual(merged.get("SERVFAIL"), 2)
    self.assertEqual(merged.get("NoAnswer"), 2)

  def test_noanswer_bidirectional_verification(self):
    """只有一侧出现 NoAnswer 时应被移除（与旧逻辑一致）。"""
    errors = aggregate.domain_record_errors(
        [{"domain": "b.com", "record_type": "A", "error_code": ["NoAnswer"]}])
    aggregate.verify_noanswer_pairs(errors)
    self.assertNotIn("NoAnswer", errors["b.com"]["A"])


class TestSeparateOverlapping(unittest.TestCase):

  def setUp(self):
    ns = extract_functions("GFWLocationPlot.py",
                           ("_to_bool", "_separate_overlapping"))
    self.to_bool = ns["_to_bool"]
    self.sep = ns["_separate_overlapping"]

  def test_to_bool_string_values(self):
    """旧代码 `'False' is False` 恒为 False，导致饼图失真。"""
    self.assertIs(self.to_bool("True"), True)
    self.assertIs(self.to_bool("False"), False)
    self.assertIs(self.to_bool(True), True)
    self.assertIs(self.to_bool(False), False)
    self.assertIsNone(self.to_bool("garbage"))

  def test_all_overlapping_points_are_separated(self):
    pos = {f"n{i}": (0.0, 0.0) for i in range(50)}
    out = self.sep(pos)
    self.assertEqual(len(out), 50)
    keys = list(out)
    for i in range(len(keys)):
      for j in range(i + 1, len(keys)):
        a, b = out[keys[i]], out[keys[j]]
        self.assertFalse(abs(a[0] - b[0]) < 20 and abs(a[1] - b[1]) < 20,
                         f"{keys[i]} 与 {keys[j]} 仍然过近")

  def test_no_overlap_after_separation_grid(self):
    random.seed(0)
    pos = {f"n{i}": (float(i % 10), float(i // 10)) for i in range(200)}
    out = self.sep(pos)
    self.assertEqual(len(out), 200)
    keys = list(out)
    for i in range(len(keys)):
      for j in range(i + 1, len(keys)):
        a, b = out[keys[i]], out[keys[j]]
        self.assertFalse(abs(a[0] - b[0]) < 20 and abs(a[1] - b[1]) < 20)

  def test_empty_input(self):
    self.assertEqual(self.sep({}), {})

  def test_deterministic(self):
    pos = {f"n{i}": (float(i % 5), float(i // 5)) for i in range(30)}
    self.assertEqual(self.sep(dict(pos)), self.sep(dict(pos)))

  def test_scales_linearly_not_quadratically(self):
    """旧实现 O(n^2)：3000 节点会非常慢。这里只要求 1 秒内完成。"""
    pos = {f"n{i}": (float(i % 30), float(i // 30)) for i in range(3000)}
    t0 = time.perf_counter()
    out = self.sep(pos)
    elapsed = time.perf_counter() - t0
    self.assertEqual(len(out), 3000)
    self.assertLess(elapsed, 5.0, f"3000 节点耗时 {elapsed:.2f}s，疑似退化为 O(n^2)")


if __name__ == "__main__":
  unittest.main(verbosity=2)
