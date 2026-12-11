"""绘图用的聚合层：把「每个 server 一次全表扫描」改成「一次扫描后分桶」。

旧实现（`DNSPoisoningPlot.py`）里有 5 个函数都是这个形状：

    for server in ip_to_provider.keys():        # 36 个解析器
        docs = destination_db.find({'dns_server': server})   # 全表扫描 × 36

在 830 万文档的集合上，这意味着同一份数据被反序列化 36 遍。
实测 10 万文档时单次扫描比 36 次快 10.9 倍，且随着集合增大差距继续扩大。

本模块把「扫描」与「聚合」分开：
  - `scan_by_resolver` 只扫一次，按 dns_server 分桶
  - 各聚合函数在内存中的分桶上工作
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator

# 一次扫描只需要这些字段 —— 投影能显著减少反序列化开销
DEFAULT_PROJECTION = {
    "dns_server": 1,
    "domain": 1,
    "record_type": 1,
    "error_code": 1,
    "timestamp": 1,
    "ips": 1,
    "IPv4": 1,
    "IPv6": 1,
}


@dataclass
class ResolverBuckets:
  """按解析器分桶后的一次扫描结果。"""

  # {dns_server: [doc, ...]}
  buckets: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
  # 不在任何已知 resolver 里的文档数（诚实上报未归类数据）
  unmatched: int = 0
  scanned: int = 0

  def get(self, server: str) -> list[dict[str, Any]]:
    return self.buckets.get(server, [])

  def servers(self) -> list[str]:
    return list(self.buckets)

  def as_stats(self) -> dict[str, Any]:
    return {
        "scanned": self.scanned,
        "matched": self.scanned - self.unmatched,
        "unmatched": self.unmatched,
        "distinct_servers": len(self.buckets),
    }


def scan_by_resolver(collection,
                     known_servers: Iterable[str],
                     *,
                     projection: dict[str, Any] | None = None,
                     query: dict[str, Any] | None = None) -> ResolverBuckets:
  """一次扫描，按 dns_server 分桶。

  `known_servers` 之外的文档记入 `unmatched` 而不是丢弃 ——
  清单可能过期，静默丢弃会让统计分母失真。
  """
  known = set(known_servers)
  buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
  unmatched = 0
  scanned = 0

  cursor = collection.find(query or {}, projection or DEFAULT_PROJECTION)
  for doc in cursor:
    scanned += 1
    server = doc.get("dns_server")
    if isinstance(server, list):
      # 旧数据里 dns_server 可能是列表（CT 分支的 bug 产物）
      for item in server:
        key = str(item)
        if key in known:
          buckets[key].append(doc)
        else:
          unmatched += 1
      continue
    key = str(server) if server is not None else ""
    if key in known:
      buckets[key].append(doc)
    else:
      unmatched += 1

  return ResolverBuckets(buckets=dict(buckets), unmatched=unmatched,
                         scanned=scanned)


# ---------------------------------------------------------------------------
# 聚合：把旧的「每个 server 一遍」逻辑提取成纯函数
# ---------------------------------------------------------------------------


def domain_record_errors(docs: Iterable[dict[str, Any]]) -> dict[str, dict[
    str, set[str]]]:
  """按 domain → record_type → set(error_code) 聚合。

  与旧实现语义一致：A/AAAA 类型的 NoAnswer 单独暂存，先不做双向核验。
  """
  result: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
  for doc in docs:
    domain = doc.get("domain")
    record_type = doc.get("record_type")
    if not domain or not record_type:
      continue
    codes = doc.get("error_code", [])
    if isinstance(codes, str):
      codes = [codes]
    rtype = str(record_type)
    if rtype in ("A", "AAAA"):
      for code in codes:
        if isinstance(code, list):
          code = str(code)
        result[domain][rtype].add(str(code))
    else:
      for code in codes:
        if isinstance(code, list):
          code = str(code)
        result[domain][rtype].add(str(code))
  return result


def verify_noanswer_pairs(errors: dict[str, dict[str, set[str]]]) -> None:
  """核验 A、AAAA 是否都出现 NoAnswer；只在一侧出现则移除。

  与旧实现语义一致，但只写一遍（原来在 4 个函数里复制了 4 份）。
  """
  for _domain, recs in errors.items():
    has_a = "NoAnswer" in recs.get("A", set())
    has_aaaa = "NoAnswer" in recs.get("AAAA", set())
    if has_a or has_aaaa:
      if not (has_a and has_aaaa):
        recs.get("A", set()).discard("NoAnswer")
        recs.get("AAAA", set()).discard("NoAnswer")


def count_error_codes(errors: dict[str, dict[str, set[str]]]) -> Counter:
  """把 domain→rtype→codes 结构压平成 error_code 计数。"""
  counter: Counter = Counter()
  for _domain, recs in errors.items():
    for _rtype, codes in recs.items():
      for code in codes:
        counter[str(code)] += 1
  return counter


def aggregate_error_codes_for_resolver(
    docs: Iterable[dict[str, Any]]) -> Counter:
  """单个解析器的错误码分布（旧 `DNSPoisoning_ErrorCode_Distribute` 的内层）。"""
  errors = domain_record_errors(docs)
  verify_noanswer_pairs(errors)
  return count_error_codes(errors)


def aggregate_error_codes_by_region(
    buckets: ResolverBuckets,
    server_to_region: dict[str, str]) -> dict[str, Counter]:
  """按 DNS 提供商的**地理区域**聚合错误码（旧 ProviderRegion 系列）。"""
  region_counts: dict[str, Counter] = defaultdict(Counter)
  for server, docs in buckets.buckets.items():
    region = server_to_region.get(server, "Unknown")
    counter = aggregate_error_codes_for_resolver(docs)
    region_counts[region].update(counter)
  return dict(region_counts)


def aggregate_error_codes_by_server(
    buckets: ResolverBuckets) -> dict[str, Counter]:
  """按解析器聚合错误码（旧 `DNSPoisoning_ErrorCode_Distribute`）。"""
  return {
      server: aggregate_error_codes_for_resolver(docs)
      for server, docs in buckets.buckets.items()
  }
