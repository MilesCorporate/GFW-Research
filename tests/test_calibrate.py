"""域名列表构建与校准基准的测试。

重点防回归：
  - 构造域名识别不能误杀合法域名（上一版把 speedtest.net 等误杀了）
  - JSON 列表格式与加载
  - 基准的地址分类（黑池/环回 vs 公网）
  - GeoDNS 分歧与审查信号的区分
  - 共识质量分级
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from calibrate import domains as D
from calibrate.build_baseline import (DomainAnswer, classify_ip, split_public,
                                      _regional_view)
from collect.inventory import is_valid_domain, load_domains


class TestDomainCandidateFilter(unittest.TestCase):

  def test_dga_hash_is_junk(self):
    rows = [(1, "f66bb40e63ff29fa38e44455664927a3.com"),
            (2, "ffbbbdc6d3c353211fe2ba39c9f744cd.com")]
    junk = D.find_junk_domains(rows)
    self.assertEqual(len(junk), 2)

  def test_reserved_domains_are_junk(self):
    rows = [(1, "example.com"), (2, "example.org"), (3, "test.com")]
    junk = D.find_junk_domains(rows)
    self.assertEqual(junk, {"example.com", "example.org", "test.com"})

  def test_real_domains_with_test_infix_are_kept(self):
    """这些是真实站点，不能因为名字含 'test' 就被删。

    上一版判据用 `"test." in domain`，把它们全误杀了。
    """
    rows = [(1, "speedtest.net"), (2, "pingtest.net"),
            (3, "typingtest.com"), (4, "geetest.com"),
            (5, "steamconnecttest.com"), (6, "youtest.me")]
    junk = D.find_junk_domains(rows)
    self.assertEqual(junk, set(), f"误杀: {junk}")

  def test_short_hex_and_numeric_domains_kept(self):
    """163.com / 360.cn / 4f8a3c.com 是真实的，不该被当 DGA。"""
    rows = [(1, "163.com"), (2, "360.cn"), (3, "4f8a3c.com"),
            (4, "10086.cn"), (5, "126.net")]
    junk = D.find_junk_domains(rows)
    self.assertEqual(junk, set(), f"误杀: {junk}")

  def test_long_numeric_label_is_junk(self):
    """纯数字标签 >= 8 位视为占位；6 位以下保留（可能是真实站点）。

    `182682.xyz` 是 6 位，按判据**不**排除 —— 这是有意的，
    短数字域名（163.com / 360.cn / 182682.xyz）确实存在。
    """
    rows = [(1, "01234567891.com"), (2, "0123456789.com")]
    junk = D.find_junk_domains(rows)
    self.assertEqual(len(junk), 2)

  def test_short_numeric_label_not_junk(self):
    rows = [(1, "182682.xyz"), (2, "163.com"), (3, "360.cn")]
    junk = D.find_junk_domains(rows)
    self.assertEqual(junk, set(), f"误杀: {junk}")


class TestClassifyGroups(unittest.TestCase):

  def test_china_tld(self):
    self.assertIn("china_tld", D.classify_groups("sina.com.cn", 500))
    self.assertIn("china_tld", D.classify_groups("1688.cn", 500))

  def test_cdn(self):
    self.assertIn("cdn", D.classify_groups("akamaiedge.net", 100))
    self.assertIn("cdn", D.classify_groups("cloudfront.net", 100))

  def test_top_rank(self):
    self.assertIn("top1k", D.classify_groups("google.com", 1))
    self.assertIn("top10k", D.classify_groups("x.com", 5000))

  def test_general_fallback(self):
    groups = D.classify_groups("randomsite.example.net", 500_000)
    self.assertIn("general", groups)


class TestBuildList(unittest.TestCase):

  def test_build_list_basic(self):
    rows = [(i, f"site{i}.com") for i in range(1, 101)]
    result = D.build_list(rows, target=50)
    self.assertEqual(result["schema"], D.LIST_SCHEMA)
    self.assertEqual(result["count"], 50)
    self.assertEqual(len(result["domains"]), 50)
    self.assertIn("generated_at", result)
    self.assertEqual(result["domains"][0]["domain"], "site1.com")

  def test_build_list_excludes_junk(self):
    rows = [(1, "keep.com"), (2, "f66bb40e63ff29fa38e44455664927a3.com")]
    result = D.build_list(rows, target=10,
                          exclude=D.find_junk_domains(rows))
    names = [d["domain"] for d in result["domains"]]
    self.assertEqual(names, ["keep.com"])

  def test_build_list_respects_min_rank(self):
    rows = [(1, "a.com"), (1000, "b.com"), (2000, "c.com")]
    result = D.build_list(rows, target=10, min_rank=1000)
    names = [d["domain"] for d in result["domains"]]
    self.assertEqual(names, ["b.com", "c.com"])

  def test_build_list_reports_stats(self):
    rows = [(i, f"s{i}.com") for i in range(1, 21)]
    result = D.build_list(rows, target=20)
    self.assertIn("groups", result["stats"])
    self.assertIn("distinct_tlds", result["stats"])


class TestJsonListLoading(unittest.TestCase):

  def test_load_domains_from_json(self):
    payload = {
        "schema": D.LIST_SCHEMA,
        "domains": [
            {"domain": "a.com", "rank": 1, "groups": ["top1k"]},
            {"domain": "b.com", "rank": 2},
            {"domain": "A.com", "rank": 3},  # 重复（大小写）
            {"domain": "", "rank": 4},
            {"domain": "bad domain", "rank": 5},
        ],
    }
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "d.json"
      p.write_text(json.dumps(payload), encoding="utf-8")
      accepted, rejected = load_domains(p)
    self.assertEqual(accepted, ["a.com", "b.com"])
    reasons = [r[2] for r in rejected]
    self.assertIn("duplicate", reasons)
    self.assertIn("empty domain", reasons)
    self.assertIn("invalid domain syntax", reasons)

  def test_load_domains_from_csv_still_works(self):
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "d.csv"
      p.write_text("domain\na.com\nb.com\n", encoding="utf-8")
      accepted, rejected = load_domains(p)
    self.assertEqual(accepted, ["a.com", "b.com"])
    self.assertEqual([r[2] for r in rejected], ["treated as header"])


class TestAddressClassification(unittest.TestCase):

  def test_blackhole(self):
    self.assertEqual(classify_ip("0.0.0.0"), "blackhole")
    self.assertEqual(classify_ip("::"), "blackhole")

  def test_loopback(self):
    self.assertEqual(classify_ip("127.0.0.1"), "loopback")
    self.assertEqual(classify_ip("::1"), "loopback")

  def test_public(self):
    self.assertEqual(classify_ip("8.8.8.8"), "public")
    self.assertEqual(classify_ip("2001:4860::8888"), "public")

  def test_private(self):
    self.assertEqual(classify_ip("192.168.1.1"), "private")
    self.assertEqual(classify_ip("10.0.0.1"), "private")

  def test_invalid(self):
    self.assertEqual(classify_ip("not-an-ip"), "invalid")

  def test_split_public(self):
    public, flagged = split_public(["8.8.8.8", "0.0.0.0", "127.0.0.1"])
    self.assertEqual(public, ["8.8.8.8"])
    self.assertEqual(len(flagged), 2)
    classes = {f["class"] for f in flagged}
    self.assertEqual(classes, {"blackhole", "loopback"})


class TestDomainAnswerConsensus(unittest.TestCase):

  def _answer(self, mapping):
    a = DomainAnswer(domain="x.com", qtype="A")
    for ip, data in mapping.items():
      a.per_resolver[ip] = data
    return a

  def test_consensus_strict_majority(self):
    a = self._answer({
        "1.1.1.1": {"rcode": "NOERROR", "ips": ["1.2.3.4"]},
        "8.8.8.8": {"rcode": "NOERROR", "ips": ["1.2.3.4"]},
        "9.9.9.9": {"rcode": "NOERROR", "ips": ["1.2.3.4"]},
        "4.4.4.4": {"rcode": "NOERROR", "ips": ["5.6.7.8"]},
    })
    region = {ip: "Global" for ip in a.per_resolver}
    ips, support, total = a.consensus(region, "Global")
    self.assertEqual(ips, {"1.2.3.4"})
    self.assertEqual((support, total), (3, 4))

  def test_no_majority_returns_empty(self):
    a = self._answer({
        "1.1.1.1": {"rcode": "NOERROR", "ips": ["1.2.3.4"]},
        "8.8.8.8": {"rcode": "NOERROR", "ips": ["5.6.7.8"]},
    })
    region = {ip: "Global" for ip in a.per_resolver}
    ips, _support, _total = a.consensus(region, "Global")
    self.assertEqual(ips, set())

  def test_health_filter_excludes_flaky_resolvers(self):
    a = self._answer({
        "1.1.1.1": {"rcode": "NOERROR", "ips": ["1.2.3.4"]},
        "8.8.8.8": {"rcode": "NOERROR", "ips": ["1.2.3.4"]},
        "9.9.9.9": {"rcode": "NOERROR", "ips": ["5.6.7.8"]},
        "4.4.4.4": {"rcode": "NOERROR", "ips": ["6.6.6.6"]},
    })
    region = {ip: "Global" for ip in a.per_resolver}
    # 9.9.9.9 与 4.4.4.4 失败率过高，应被排除
    health = {ip: {"failure_rate": 0.99} for ip in ("9.9.9.9", "4.4.4.4")}
    ips, support, total = a.consensus(region, "Global", health)
    self.assertEqual(ips, {"1.2.3.4"})
    self.assertEqual((support, total), (2, 2))

  def test_outcome_breakdown_distinguishes_failure_types(self):
    a = self._answer({
        "1.1.1.1": {"rcode": "NOERROR", "ips": []},        # 无 A 记录
        "8.8.8.8": {"rcode": "NXDOMAIN", "ips": []},       # 不存在
        "9.9.9.9": {"rcode": "timeout", "ips": []},        # 超时
        "4.4.4.4": {"rcode": "NOERROR", "ips": ["1.2.3.4"]},
    })
    b = a.outcome_breakdown()
    self.assertEqual(b["noerror_nodata"], 1)
    self.assertEqual(b["nxdomain"], 1)
    self.assertEqual(b["failure"], 1)
    self.assertEqual(b["noerror_with_data"], 1)

  def test_consensus_quality_grading(self):
    a = DomainAnswer(domain="x", qtype="A")
    self.assertEqual(a.consensus_quality(20, 20), "strong")
    self.assertEqual(a.consensus_quality(15, 20), "moderate")
    self.assertEqual(a.consensus_quality(12, 20), "weak")
    self.assertEqual(a.consensus_quality(2, 2), "insufficient_support")
    self.assertEqual(a.consensus_quality(0, 0), "none")


class TestRegionalView(unittest.TestCase):
  """_regional_view 决定能否识别"中国解析器一致返回黑洞"这类信号。"""

  def _answer(self, mapping):
    a = DomainAnswer(domain="rfa.org", qtype="A")
    for ip, (region, rcode, ips) in mapping.items():
      a.per_resolver[ip] = {"rcode": rcode, "ips": ips,
                            "_region": region}
    return a

  def test_uses_consensus_when_available(self):
    a = self._answer({
        "1.1.1.1": ("Global", "NOERROR", ["1.2.3.4"]),
        "8.8.8.8": ("Global", "NOERROR", ["1.2.3.4"]),
    })
    region = {ip: v["_region"] for ip, v in a.per_resolver.items()}
    view, src = _regional_view(a, region, "Global", {"1.2.3.4"}, {})
    self.assertEqual(view, {"1.2.3.4"})
    self.assertEqual(src, "consensus")

  def test_falls_back_to_majority_for_blackhole(self):
    """4/8 一致返回 0.0.0.0 未过半，但仍应识别为中国视角的代表答案。"""
    a = self._answer({
        "1.1.1.1": ("China", "NOERROR", ["0.0.0.0"]),
        "2.2.2.2": ("China", "NOERROR", ["0.0.0.0"]),
        "3.3.3.3": ("China", "NOERROR", ["0.0.0.0"]),
        "4.4.4.4": ("China", "NOERROR", ["0.0.0.0"]),
        "5.5.5.5": ("China", "timeout", []),
        "6.6.6.6": ("China", "timeout", []),
    })
    region = {ip: v["_region"] for ip, v in a.per_resolver.items()}
    view, src = _regional_view(a, region, "China", set(), {})
    self.assertEqual(view, {"0.0.0.0"})
    self.assertEqual(src, "majority")

  def test_returns_none_for_single_sample(self):
    a = self._answer({"1.1.1.1": ("China", "NOERROR", ["1.2.3.4"])})
    region = {ip: v["_region"] for ip, v in a.per_resolver.items()}
    view, src = _regional_view(a, region, "China", set(), {})
    self.assertEqual(view, set())
    self.assertEqual(src, "none")


if __name__ == "__main__":
  unittest.main(verbosity=2)
