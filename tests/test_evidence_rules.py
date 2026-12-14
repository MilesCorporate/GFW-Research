"""群体规则 (R6/R7) 的测试。

这些规则是整个"诚实判定"最容易出偏差的地方 —— 它们必须
在样本不足、境外视角本身不一致、或只是 CDN 子集时保持沉默。
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from collect import evidence


def obs(domain="example.com", qtype="A", resolver="8.8.8.8",
        region="Global", provider="Google", ips=("1.2.3.4",),
        outcome="response", rcode=0, ttl=300):
  return evidence.Observation(
      run_id="r1", observed_at="2026-01-01T00:00:00Z", domain=domain,
      qtype=qtype, resolver_ip=resolver, provider=provider, region=region,
      outcome=outcome, rcode=rcode,
      rcode_name="NOERROR" if rcode == 0 else "SERVFAIL",
      flags={"aa": 0, "tc": 0},
      answers=[{"name": domain, "type": "A", "ttl": ttl, "data": ip}
               for ip in ips],
      authority=[], echo={}, attempts=1, total_ms=5.0)


class TestR6CrossResolverSplit(unittest.TestCase):

  def test_fires_on_clean_split(self):
    obs_list = [
        obs(resolver="8.8.8.8", region="Global", ips=("1.1.1.1",)),
        obs(resolver="1.1.1.1", region="Global", ips=("1.1.1.1",)),
        obs(resolver="9.9.9.9", region="Global", ips=("1.1.1.1",)),
        obs(resolver="114.114.114.114", region="China", ips=("9.9.9.9",)),
        obs(resolver="223.5.5.5", region="China", ips=("9.9.9.9",)),
    ]
    sigs = evidence.rule_r6_cross_resolver_split(obs_list)
    self.assertEqual(len(sigs), 2)
    self.assertEqual(sigs[0].rule, "R6.cross_resolver_split")
    self.assertEqual(sigs[0].evidence["global_consensus"], ["1.1.1.1"])
    self.assertEqual(sigs[0].evidence["china_answer"], ["9.9.9.9"])

  def test_silent_when_global_view_is_inconsistent(self):
    """境外视角自己就不一致 -> 更可能是 GeoDNS，不该报。"""
    obs_list = [
        obs(resolver="8.8.8.8", region="Global", ips=("1.1.1.1",)),
        obs(resolver="1.1.1.1", region="Global", ips=("2.2.2.2",)),
        obs(resolver="9.9.9.9", region="Global", ips=("3.3.3.3",)),
        obs(resolver="114.114.114.114", region="China", ips=("9.9.9.9",)),
        obs(resolver="223.5.5.5", region="China", ips=("9.9.9.9",)),
    ]
    self.assertEqual(evidence.rule_r6_cross_resolver_split(obs_list), [])

  def test_silent_when_china_is_subset(self):
    """境内答案是境外的子集 -> CDN 就近返回，不报。"""
    obs_list = [
        obs(resolver="8.8.8.8", region="Global", ips=("1.1.1.1", "2.2.2.2")),
        obs(resolver="1.1.1.1", region="Global", ips=("1.1.1.1", "2.2.2.2")),
        obs(resolver="9.9.9.9", region="Global", ips=("1.1.1.1", "2.2.2.2")),
        obs(resolver="114.114.114.114", region="China", ips=("1.1.1.1",)),
        obs(resolver="223.5.5.5", region="China", ips=("2.2.2.2",)),
    ]
    self.assertEqual(evidence.rule_r6_cross_resolver_split(obs_list), [])

  def test_silent_insufficient_samples(self):
    obs_list = [
        obs(resolver="8.8.8.8", region="Global", ips=("1.1.1.1",)),
        obs(resolver="114.114.114.114", region="China", ips=("9.9.9.9",)),
    ]
    self.assertEqual(evidence.rule_r6_cross_resolver_split(obs_list), [])

  def test_ignores_failed_observations(self):
    obs_list = [
        obs(resolver="8.8.8.8", region="Global", ips=("1.1.1.1",)),
        obs(resolver="1.1.1.1", region="Global", ips=("1.1.1.1",)),
        obs(resolver="9.9.9.9", region="Global", ips=("1.1.1.1",)),
        obs(resolver="114.114.114.114", region="China", ips=("9.9.9.9",)),
        obs(resolver="223.5.5.5", region="China", ips=("9.9.9.9",)),
        obs(resolver="114.114.115.115", region="China", outcome="timeout",
            rcode=None),
    ]
    sigs = evidence.rule_r6_cross_resolver_split(obs_list)
    self.assertEqual(len(sigs), 2)  # 失败的那条不产生额外信号

  def test_limitations_mention_geodns(self):
    obs_list = [
        obs(resolver="8.8.8.8", region="Global", ips=("1.1.1.1",)),
        obs(resolver="1.1.1.1", region="Global", ips=("1.1.1.1",)),
        obs(resolver="9.9.9.9", region="Global", ips=("1.1.1.1",)),
        obs(resolver="114.114.114.114", region="China", ips=("9.9.9.9",)),
        obs(resolver="223.5.5.5", region="China", ips=("9.9.9.9",)),
    ]
    sigs = evidence.rule_r6_cross_resolver_split(obs_list)
    self.assertTrue(any("GeoDNS" in lim or "CDN" in lim
                        for lim in sigs[0].limitations))


class TestR7TemporalInstability(unittest.TestCase):

  def test_fires_on_varying_answers(self):
    obs_list = [
        obs(ips=("1.1.1.1",), ttl=0),
        obs(ips=("2.2.2.2",), ttl=0),
        obs(ips=("3.3.3.3",), ttl=0),
    ]
    sigs = evidence.rule_r7_temporal_instability(obs_list)
    self.assertEqual(len(sigs), 1)
    self.assertEqual(sigs[0].rule, "R7.temporal_instability")
    self.assertTrue(sigs[0].evidence["zero_ttl_seen"])
    self.assertEqual(len(sigs[0].evidence["distinct_answers"]), 3)

  def test_silent_when_stable(self):
    obs_list = [obs(ips=("1.1.1.1",)) for _ in range(5)]
    self.assertEqual(evidence.rule_r7_temporal_instability(obs_list), [])

  def test_silent_insufficient_samples(self):
    obs_list = [obs(ips=("1.1.1.1",)), obs(ips=("2.2.2.2",))]
    self.assertEqual(evidence.rule_r7_temporal_instability(obs_list), [])

  def test_limitations_mention_loadbalancing(self):
    obs_list = [obs(ips=("1.1.1.1",)), obs(ips=("2.2.2.2",)),
                obs(ips=("3.3.3.3",))]
    sigs = evidence.rule_r7_temporal_instability(obs_list)
    self.assertTrue(any("负载均衡" in lim for lim in sigs[0].limitations))


class TestEvaluateIntegration(unittest.TestCase):

  def test_evaluate_runs_group_rules(self):
    obs_list = [
        obs(resolver="8.8.8.8", region="Global", ips=("1.1.1.1",)),
        obs(resolver="1.1.1.1", region="Global", ips=("1.1.1.1",)),
        obs(resolver="9.9.9.9", region="Global", ips=("1.1.1.1",)),
        obs(resolver="114.114.114.114", region="China", ips=("9.9.9.9",)),
        obs(resolver="223.5.5.5", region="China", ips=("9.9.9.9",)),
    ]
    sigs = evidence.evaluate(obs_list)
    rules = {s.rule for s in sigs}
    self.assertIn("R6.cross_resolver_split", rules)

  def test_evaluate_without_baseline_skips_r1(self):
    obs_list = [obs(ips=("1.1.1.1",))]
    sigs = evidence.evaluate(obs_list, baseline=None)
    self.assertNotIn("R1.answer_divergence", {s.rule for s in sigs})

  def test_evaluate_with_baseline_fires_r1(self):
    obs_list = [obs(ips=("1.1.1.1",))]
    baseline = {"8.8.8.8": {("example.com", "A"): {"9.9.9.9"}}}
    sigs = evidence.evaluate(obs_list, baseline=baseline)
    self.assertIn("R1.answer_divergence", {s.rule for s in sigs})


if __name__ == "__main__":
  unittest.main(verbosity=2)
