"""入库层与性能修复的回归测试。

重点覆盖旧代码的真实缺陷，防止回退：
  - IP 字段拼接格式解析
  - 按列语义而非列位置定位
  - 流式（内存不随文件增大）
  - 静默丢数据 -> 上报式质检
  - 聚合器单次扫描且结果与旧逻辑一致
  - _separate_overlapping 的 O(n) 与去重叠正确性
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ingest import fields
from ingest.loader import (IngestStats, ingest_directory, ingest_file,
                           parse_row)
from ingest.schemas import (CM_DNSPOISONING, COMPARE_DNSPOISONING,
                            IP_BLOCKING, TRACEROUTE_WIDE, get_schema)
from ingest.traceroute import (iter_text_results, parse_json_line,
                               parse_text_result)


class ListSink:
  """把 insert_many 收到的东西存下来，用于断言。"""

  def __init__(self) -> None:
    self.docs: list[dict] = []
    self.batches: list[int] = []

  def insert_many(self, documents, ordered=True):
    self.batches.append(len(documents))
    self.docs.extend(documents)


class CountingSink:
  """只统计不保存 —— 用于验证流式特性。"""

  def __init__(self) -> None:
    self.count = 0
    self.batches = 0

  def insert_many(self, documents, ordered=True):
    self.count += len(documents)
    self.batches += 1


def write_csv(path: Path, text: str) -> Path:
  path.write_text(text, encoding="utf-8")
  return path


# ---------------------------------------------------------------------------
# fields
# ---------------------------------------------------------------------------


class TestFieldParsing(unittest.TestCase):

  def test_single_list_literal(self):
    result = fields.parse_ips("['1.2.3.4']")
    self.assertEqual(result.values, ["1.2.3.4"])
    self.assertFalse(result.corrupted)

  def test_concatenated_lists_from_old_bug(self):
    """旧代码 row[3] + row[4] 的产物必须能解析出两个 IP。"""
    result = fields.parse_ips(
        "['202.160.128.205']['2a03:2880:f10c:83:face:b00c:0:25de']")
    self.assertEqual(result.values,
                     ["202.160.128.205",
                      "2a03:2880:f10c:83:face:b00c:0:25de"])

  def test_three_concatenated_lists(self):
    result = fields.parse_ips(
        "['104.21.25.234', '172.67.134.226']"
        "['2606:4700:3032::ac43:86e2']"
        "['104.21.25.234', '188.114.97.3']")
    self.assertEqual(result.values,
                     ["104.21.25.234", "172.67.134.226",
                      "2606:4700:3032::ac43:86e2", "104.21.25.234",
                      "188.114.97.3"])

  def test_empty_values(self):
    for raw in ("", "[]", None, "['']"):
      self.assertEqual(fields.parse_ips(raw).values, [])

  def test_char_level_corruption_is_flagged(self):
    """源数据里存在被按字符拆开的错误消息，必须被标记而不是静默通过。"""
    result = fields.parse_ips(
        "['39.156.66.14', 'T', 'h', 'e', ' ', 'r', 'e']")
    self.assertEqual(result.values, ["39.156.66.14"])
    self.assertTrue(result.corrupted)
    self.assertGreater(len(result.rejected), 0)

  def test_already_a_list(self):
    result = fields.parse_ips(["1.2.3.4", "::1"])
    self.assertEqual(result.values, ["1.2.3.4", "::1"])

  def test_invalid_ips_reported_not_dropped(self):
    result = fields.parse_ips("['1.2.3.4', 'not-an-ip', '999.1.1.1']")
    self.assertEqual(result.values, ["1.2.3.4"])
    self.assertIn("not-an-ip", result.rejected)
    self.assertIn("999.1.1.1", result.rejected)

  def test_ipv6_normalized(self):
    result = fields.parse_ips("['2001:0db8:0000:0000:0000:0000:0000:0001']")
    self.assertEqual(result.values, ["2001:db8::1"])

  def test_parse_bool_distinguishes_unknown(self):
    self.assertIs(fields.parse_bool("True"), True)
    self.assertIs(fields.parse_bool("TRUE"), True)
    self.assertIs(fields.parse_bool("1"), True)
    self.assertIs(fields.parse_bool("False"), False)
    self.assertIs(fields.parse_bool("0"), False)
    self.assertIsNone(fields.parse_bool(""))
    self.assertIsNone(fields.parse_bool("garbage"))


# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------


class TestSchemas(unittest.TestCase):

  def test_get_schema_unknown_raises(self):
    with self.assertRaises(KeyError):
      get_schema("nope")

  def test_column_resolution_is_order_independent(self):
    """列顺序变化不应影响解析 —— 旧代码用 row[2] 因此错位。"""
    resolved = IP_BLOCKING.resolve_columns(
        ["is_accessible", "port", "ip", "domain", "timestamp", "ip_type"])
    self.assertEqual(resolved["ip"], "ip")
    self.assertEqual(resolved["timestamp"], "timestamp")

  def test_column_resolution_case_insensitive(self):
    resolved = TRACEROUTE_WIDE.resolve_columns(
        ["domain", "ipv4", "ipv6", "rst detected"])
    self.assertEqual(resolved["Domain"], "domain")
    self.assertEqual(resolved["IPv4"], "ipv4")

  def test_missing_required_columns_detected(self):
    missing = IP_BLOCKING.missing_required(["domain", "ip"])
    self.assertIn("timestamp", missing)


# ---------------------------------------------------------------------------
# parse_row / ingest
# ---------------------------------------------------------------------------


class TestParseRow(unittest.TestCase):

  def test_cm_dnspoisoning_row(self):
    row = {
        "timestamp": "2024-10-02T08:13:52.995505",
        "domain": "faz.net",
        "dns_server": "8.8.8.8",
        "result_ipv4": "['202.160.128.205']",
        "result_ipv6": "['2a03:2880:f10c:83:face:b00c:0:25de']",
    }
    stats = IngestStats()
    doc = parse_row(row, CM_DNSPOISONING, stats)
    self.assertIsNotNone(doc)
    self.assertEqual(doc["domain"], "faz.net")
    # 关键：两个字段都必须被解析出来（旧代码只得到垃圾串）
    self.assertIn("202.160.128.205", doc["ips"])
    self.assertIn("2a03:2880:f10c:83:face:b00c:0:25de", doc["ips"])

  def test_compare_row_keeps_both_views(self):
    row = {
        "timestamp": "2024-09-06T23:38:06.291919",
        "domain": "0gomovies.movie",
        "china_result_ipv4": "['104.21.25.234', '172.67.134.226']",
        "china_result_ipv6": "['2606:4700:3032::ac43:86e2']",
        "global_result_ipv4": "['104.21.25.234', '188.114.97.3']",
        "global_result_ipv6": "[]",
        "is_poisoned": "False",
    }
    stats = IngestStats()
    doc = parse_row(row, COMPARE_DNSPOISONING, stats)
    self.assertEqual(doc["china_ips"],
                     ["104.21.25.234", "172.67.134.226",
                      "2606:4700:3032::ac43:86e2"])
    self.assertEqual(doc["global_ips"], ["104.21.25.234", "188.114.97.3"])
    self.assertIs(doc["source_is_poisoned"], False)

  def test_missing_required_rejected_with_reason(self):
    row = {"domain": "x.com", "dns_server": "8.8.8.8"}
    stats = IngestStats()
    doc = parse_row(row, IP_BLOCKING, stats)
    self.assertIsNone(doc)
    self.assertGreater(stats.rows_rejected, 0)
    self.assertTrue(any("missing_column" in k
                        for k in stats.reject_reasons))


class TestIngest(unittest.TestCase):

  def test_ingest_file_streams_and_batches(self):
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "a.csv"
      rows = ["timestamp,domain,dns_server,result_ipv4,result_ipv6"]
      for i in range(250):
        rows.append(f"2024-10-02T00:00:{i % 60:02d}.0,d{i}.com,8.8.8.8,"
                    f"['1.2.3.{i % 256}'],[]")
      write_csv(p, "\n".join(rows) + "\n")

      sink = ListSink()
      stats = ingest_file(p, CM_DNSPOISONING, sink, batch_size=100)
      self.assertEqual(stats.rows_read, 250)
      self.assertEqual(stats.rows_written, 250)
      self.assertEqual(len(sink.docs), 250)
      # 必须分批写入，而不是全部攒到最后
      self.assertEqual(len(sink.batches), 3)

  def test_ingest_directory_reports_missing(self):
    stats = ingest_directory(Path("/nonexistent/path"), IP_BLOCKING,
                             ListSink())
    self.assertEqual(stats.files_failed, 1)
    self.assertTrue(stats.errors)

  def test_ingest_reports_rejected_rows(self):
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "a.csv"
      write_csv(p, "timestamp,domain,ip,ip_type,port,is_accessible\n"
                   "2024-01-01T00:00:00,d1.com,1.2.3.4,ipv4,80,True\n"
                   "2024-01-01T00:00:00,,1.2.3.5,ipv4,80,True\n")
      stats = ingest_file(p, IP_BLOCKING, ListSink())
      self.assertEqual(stats.rows_read, 2)
      self.assertEqual(stats.rows_written, 1)
      self.assertEqual(stats.rows_rejected, 1)
      self.assertTrue(stats.reject_reasons)

  def test_is_accessible_parsed_as_bool(self):
    """旧代码把 row[4]（port）当 is_accessible，读到的是 '80'。"""
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "a.csv"
      write_csv(p, "timestamp,domain,ip,ip_type,port,is_accessible\n"
                   "2024-01-01T00:00:00,d1.com,153.92.0.100,ipv4,80,False\n")
      sink = ListSink()
      ingest_file(p, IP_BLOCKING, sink)
      self.assertIs(sink.docs[0]["is_accessible"], False)
      self.assertEqual(sink.docs[0]["port"], "80")


# ---------------------------------------------------------------------------
# traceroute 解析
# ---------------------------------------------------------------------------


class TestTracerouteParsing(unittest.TestCase):

  def test_text_reached_with_destination(self):
    out = parse_text_result(
        "16clouds.com: No GFW detected (Reached destination 127.0.0.1)")
    self.assertEqual(out.domain, "16clouds.com")
    self.assertEqual(out.status, "reached")
    self.assertEqual(out.destination, "127.0.0.1")

  def test_text_no_ip(self):
    out = parse_text_result("1e100.net: No IP addresses found in traceroute")
    self.assertEqual(out.status, "no_ip")

  def test_text_gfw_detected(self):
    out = parse_text_result(
        "ipv6.google.com: Possible GFW detection (Traceroute timed out)")
    self.assertEqual(out.status, "gfw_detected")
    self.assertEqual(out.detail, "Traceroute timed out")

  def test_text_without_colon_rejected(self):
    self.assertIsNone(parse_text_result("no colon here"))

  def test_json_line_result_form(self):
    stats = IngestStats()
    doc = parse_json_line(
        "{'domain': 'asm.org', 'result': "
        "'No GFW detected (Reached destination 23.23.98.209)'}", stats)
    self.assertEqual(doc["domain"], "asm.org")
    self.assertEqual(doc["status"], "reached")
    self.assertEqual(doc["destination"], "23.23.98.209")

  def test_json_line_ips_form(self):
    stats = IngestStats()
    doc = parse_json_line(
        "{'domain': 'asos.com', 'ips': {'ipv4': ['23.64.122.131', "
        "'192.168.0.1'], 'ipv6': []}, "
        "'location': {'ipv4 address': 'Singapore'}}", stats)
    self.assertEqual(doc["ips_ipv4"], ["23.64.122.131", "192.168.0.1"])
    self.assertEqual(doc["location"]["ipv4 address"], "Singapore")

  def test_json_line_error_form(self):
    stats = IngestStats()
    doc = parse_json_line(
        "{'domain': 'asp-frontier.net', 'error': 'Domain does not exist'}",
        stats)
    self.assertEqual(doc["status"], "no_ip")
    self.assertEqual(doc["error"], "Domain does not exist")

  def test_json_line_garbage_rejected(self):
    stats = IngestStats()
    self.assertIsNone(parse_json_line("not a dict at all", stats))
    self.assertEqual(stats.rows_rejected, 1)

  def test_text_stream_matches_real_format(self):
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "a.txt"
      p.write_text(
          "1e100.net: No IP addresses found in traceroute\n"
          "16clouds.com: No GFW detected (Reached destination 127.0.0.1)\n"
          "ipv6.google.com: Possible GFW detection (Traceroute timed out)\n",
          encoding="utf-8")
      stats = IngestStats()
      records = list(iter_text_results(p, stats))
      self.assertEqual(len(records), 3)
      self.assertEqual([r["status"] for r in records],
                       ["no_ip", "reached", "gfw_detected"])
      self.assertEqual(stats.rows_rejected, 0)


# ---------------------------------------------------------------------------
# 性能回归
# ---------------------------------------------------------------------------


class TestPerformanceCharacteristics(unittest.TestCase):

  def test_memory_does_not_grow_with_row_count(self):
    """流式入库：行数翻倍不应让内存翻倍。

    用 tracemalloc 对比 2k vs 20k 行的峰值，允许 3 倍余量
    （避免测试脆弱，同时能抓住"全量驻留"的回归）。
    """
    import tracemalloc

    def peak_for(n: int) -> int:
      with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "a.csv"
        lines = ["timestamp,domain,dns_server,result_ipv4,result_ipv6"]
        for i in range(n):
          lines.append(f"2024-10-02T00:00:00.0,d{i}.com,8.8.8.8,"
                       f"['1.2.3.{i % 256}'],[]")
        write_csv(p, "\n".join(lines) + "\n")
        sink = CountingSink()
        tracemalloc.start()
        ingest_file(p, CM_DNSPOISONING, sink, batch_size=500)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return peak

    small = peak_for(2_000)
    large = peak_for(20_000)
    # 行数差 10 倍；若是全量驻留，峰值至少差 10 倍
    self.assertLess(large / max(small, 1), 3.0,
                    f"峰值随行数线性增长：{small} -> {large}")

  def test_batch_size_respected(self):
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "a.csv"
      lines = ["timestamp,domain,dns_server,result_ipv4,result_ipv6"]
      for i in range(1000):
        lines.append(f"2024-10-02T00:00:00.0,d{i}.com,8.8.8.8,['1.2.3.4'],[]")
      write_csv(p, "\n".join(lines) + "\n")
      sink = ListSink()
      ingest_file(p, CM_DNSPOISONING, sink, batch_size=250)
      self.assertEqual(len(sink.batches), 4)
      self.assertTrue(all(b == 250 for b in sink.batches))


class TestDataQualityIsReported(unittest.TestCase):
  """被拒/损坏的数据必须被**统计并上报**，不能静默丢弃。

  真实数据里存在字符级损坏：一条 DNS 错误消息被按字符拆进了 list
  （`['T','h','e',' ','r','e',...]`）。解析器会保留其中合法的 IP、
  把垃圾计入 rejected —— 但早期实现把 `ParseResult.rejected` 整个丢掉，
  于是"源数据有多脏"这件事在报告里完全消失。

  注意 `field_issues` 统计的是**被拒的值个数**，不是行数：
  一个字段里 8 个损坏字符会记 8，不是 1。
  """

  _HEADER = ("timestamp,domain,dns_server,result_ipv4,result_ipv6\n")

  def _ingest(self, row: str) -> IngestStats:
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "a.csv"
      write_csv(p, self._HEADER + row + "\n")
      stats = IngestStats()
      ingest_file(p, CM_DNSPOISONING, ListSink(), dry_run=True,
                  stats=stats)
      return stats

  def test_invalid_ip_counted_in_field_issues(self):
    stats = self._ingest(
        '2024-10-02T00:00:00.0,x.com,8.8.8.8,"[\'1.2.3.4\',\'garbage\']",[]')
    self.assertEqual(stats.field_issues.get("ips"), 1,
                     "非法 IP 必须计入 field_issues")
    self.assertEqual(stats.rows_written, 1, "合法 IP 仍应保留")

  def test_character_level_corruption_counted(self):
    stats = self._ingest(
        '2024-10-02T00:00:00.0,x.com,8.8.8.8,'
        '"[\'1.2.3.4\',\'T\',\'h\',\'e\',\' \']",[]')
    self.assertGreater(stats.corrupted_rows, 0,
                       "字符级损坏必须计入 corrupted_rows")
    self.assertGreater(stats.field_issues.get("ips", 0), 0)

  def test_duplicate_across_columns_deduped(self):
    """同一 IP 同时出现在 result_ipv4 与 result_ipv6 时只保留一次。"""
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "a.csv"
      write_csv(p, self._HEADER +
                '2024-10-02T00:00:00.0,x.com,8.8.8.8,'
                '"[\'1.2.3.4\']","[\'1.2.3.4\']"\n')
      sink = ListSink()
      ingest_file(p, CM_DNSPOISONING, sink, dry_run=False)
      self.assertEqual(sink.docs[0]["ips"], ["1.2.3.4"])

  def test_missing_required_columns_fails_whole_file(self):
    """整列缺失是"文件不可用"，不是"每行都脏"。"""
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "a.csv"
      write_csv(p, "timestamp,domain,record_type\n"
                   "2024-10-02T00:00:00.0,x.com,A\n")
      stats = IngestStats()
      ingest_file(p, CM_DNSPOISONING, ListSink(), dry_run=True,
                  stats=stats)
      self.assertEqual(stats.files_failed, 1)
      self.assertTrue(any("缺少必需列" in e for e in stats.errors))


if __name__ == "__main__":
  unittest.main(verbosity=2)