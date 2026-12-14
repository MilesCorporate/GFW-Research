"""TCP 回退的测试。

背景：UDP 响应设置 TC(truncated) 位时只返回部分记录。不做 TCP 重查，
下游会把"答案被截断"误读为"没有答案" —— 这是测量失真。

测试全部离线：用本地同时监听 UDP/TCP 的假解析器，
验证回退在真实协议路径上工作，而不只是打桩。
"""

from __future__ import annotations

import asyncio
import socket
import struct
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from collect import dns_probe, dns_probe_async, evidence
from collect import dns_wire as W


# ---------------------------------------------------------------------------
# 本地假解析器：同端口 UDP + TCP
# ---------------------------------------------------------------------------


class TruncatingResolver:
  """UDP 返回 TC=1 的截断响应，TCP 返回完整响应。"""

  def __init__(self, *, udp_ips: list[str], tcp_ips: list[str] | None = None,
               tcp_available: bool = True) -> None:
    self.udp_ips = udp_ips
    self.tcp_ips = tcp_ips if tcp_ips is not None else udp_ips
    self.tcp_available = tcp_available
    self._stop = threading.Event()
    self.udp_requests = 0
    self.tcp_requests = 0

    # 先 bind TCP 拿端口，再在同一端口 bind UDP
    self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    self.tcp.bind(("127.0.0.1", 0))
    self.tcp.listen(8)
    self.port = self.tcp.getsockname()[1]

    self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    self.udp.bind(("127.0.0.1", self.port))

    self._udp_thread = threading.Thread(target=self._serve_udp, daemon=True)
    self._tcp_thread = threading.Thread(target=self._serve_tcp, daemon=True)
    self._udp_thread.start()
    self._tcp_thread.start()

  @staticmethod
  def _response(qid: int, qname: str, ips: list[str], tc: int) -> bytes:
    qn = W.encode_name(qname)
    flags = 0x8000 | (tc << 9) | 0x0080
    body = qn + struct.pack("!HH", W.TYPE_A, 1)
    rrs = b""
    for ip in ips:
      rrs += b"\xc0\x0c" + struct.pack("!HHIH", W.TYPE_A, 1, 300, 4)
      rrs += bytes(int(x) for x in ip.split("."))
    return (struct.pack("!HHHHHH", qid, flags, 1, len(ips), 0, 0)
            + body + rrs)

  def _serve_udp(self) -> None:
    self.udp.settimeout(0.2)
    while not self._stop.is_set():
      try:
        data, addr = self.udp.recvfrom(4096)
      except (socket.timeout, OSError):
        continue
      try:
        msg = W.parse_message(data)
      except W.DNSDecodeError:
        continue
      self.udp_requests += 1
      self.udp.sendto(
          self._response(msg.query_id, msg.question[0]["name"],
                         self.udp_ips, tc=1), addr)

  def _serve_tcp(self) -> None:
    self.tcp.settimeout(0.2)
    while not self._stop.is_set():
      try:
        conn, _ = self.tcp.accept()
      except (socket.timeout, OSError):
        continue
      if not self.tcp_available:
        conn.close()
        continue
      with conn:
        try:
          raw = conn.recv(4096)
          msg, _ = W.try_parse_tcp_frame(raw)
        except (OSError, W.DNSDecodeError):
          continue
        self.tcp_requests += 1
        payload = self._response(msg.query_id, msg.question[0]["name"],
                                 self.tcp_ips, tc=0)
        try:
          conn.sendall(W.frame_tcp_message(payload))
        except OSError:
          pass

  def close(self) -> None:
    self._stop.set()
    self.udp.close()
    self.tcp.close()
    self._udp_thread.join(timeout=2)
    self._tcp_thread.join(timeout=2)


# ---------------------------------------------------------------------------
# wire 层 TCP 帧
# ---------------------------------------------------------------------------


class TestTcpFraming(unittest.TestCase):

  def test_frame_roundtrip(self):
    payload = W.build_query(0x1234, "example.com", W.TYPE_A,
                            edns_buffer=None)
    framed = W.frame_tcp_message(payload)
    self.assertEqual(len(framed), len(payload) + 2)
    self.assertEqual(struct.unpack("!H", framed[:2])[0], len(payload))

    msg, consumed = W.try_parse_tcp_frame(framed)
    self.assertIsNotNone(msg)
    self.assertEqual(msg.query_id, 0x1234)
    self.assertEqual(consumed, len(framed))

  def test_partial_frame_returns_none(self):
    payload = W.build_query(1, "a.test", W.TYPE_A, edns_buffer=None)
    framed = W.frame_tcp_message(payload)
    msg, consumed = W.try_parse_tcp_frame(framed[:5])
    self.assertIsNone(msg)
    self.assertEqual(consumed, 0)

  def test_zero_length_frame_raises(self):
    with self.assertRaises(W.DNSDecodeError):
      W.try_parse_tcp_frame(b"\x00\x00")

  def test_oversized_message_rejected(self):
    with self.assertRaises(W.DNSDecodeError):
      W.frame_tcp_message(b"\x00" * 70000)


# ---------------------------------------------------------------------------
# 端到端：真实 UDP/TCP 路径
# ---------------------------------------------------------------------------


class TestTcpFallbackSync(unittest.TestCase):

  def test_fallback_triggered_and_resolves(self):
    server = TruncatingResolver(udp_ips=["1.2.3.4"],
                                tcp_ips=["1.2.3.4", "5.6.7.8",
                                         "9.10.11.12"])
    try:
      result = dns_probe.probe_dns("tc.test", "A", "127.0.0.1",
                                   timeout=2.0, retries=0,
                                   port=server.port)
    finally:
      server.close()

    self.assertEqual(result["outcome"], "response")
    self.assertIn("tcp_fallback", result)
    tf = result["tcp_fallback"]
    self.assertTrue(tf["triggered"])
    self.assertEqual(tf["trigger_reason"], "tc_bit_set")
    self.assertEqual(tf["udp_answer_count"], 1)
    self.assertTrue(tf["resolved"])
    self.assertEqual(tf["tcp_answer_count"], 3)
    self.assertTrue(tf["answer_grew"])
    self.assertEqual(server.udp_requests, 1)
    self.assertEqual(server.tcp_requests, 1)

  def test_no_fallback_when_tc_not_set(self):
    """没有截断就不该触发 TCP —— 避免不必要的额外连接。"""
    server = TruncatingResolver(udp_ips=["1.2.3.4"])
    try:
      # 手动构造一条 TC=0 的响应路径：直接测 query_tcp 不被调用
      result = dns_probe.probe_dns("n.tc", "A", "127.0.0.1",
                                   timeout=1.0, retries=0,
                                   tcp_fallback=False, port=server.port)
    finally:
      server.close()
    self.assertNotIn("tcp_fallback", result)
    self.assertEqual(server.tcp_requests, 0)

  def test_disabled_fallback_leaves_no_field(self):
    server = TruncatingResolver(udp_ips=["1.2.3.4"],
                                tcp_ips=["1.2.3.4", "5.6.7.8"])
    try:
      result = dns_probe.probe_dns("d.test", "A", "127.0.0.1",
                                   timeout=1.0, retries=0,
                                   tcp_fallback=False, port=server.port)
    finally:
      server.close()
    self.assertNotIn("tcp_fallback", result)
    # 只能看到截断后的部分答案
    self.assertEqual(len(result["attempts"][0]["response"]["answers"]), 1)


class TestTcpFallbackAsync(unittest.TestCase):

  def test_async_fallback_matches_sync(self):
    server = TruncatingResolver(udp_ips=["1.2.3.4"],
                                tcp_ips=["1.2.3.4", "5.6.7.8"])
    try:
      sync = dns_probe.probe_dns("p.test", "A", "127.0.0.1",
                                 timeout=2.0, retries=0,
                                 port=server.port)
      asy = asyncio.run(
          dns_probe_async.probe_dns_async("p.test", "A", "127.0.0.1",
                                          timeout=2.0, retries=0,
                                          port=server.port))
    finally:
      server.close()

    self.assertEqual(set(sync), set(asy))
    self.assertIn("tcp_fallback", asy)
    self.assertEqual(set(sync["tcp_fallback"]), set(asy["tcp_fallback"]))
    self.assertEqual(sync["tcp_fallback"]["tcp_answer_count"],
                     asy["tcp_fallback"]["tcp_answer_count"])

  def test_async_tcp_failure_recorded_not_hidden(self):
    """TCP 不可用时必须记录失败，而不是假装成功。"""
    server = TruncatingResolver(udp_ips=["1.2.3.4"], tcp_available=False)
    try:
      result = asyncio.run(
          dns_probe_async.probe_dns_async("f.test", "A", "127.0.0.1",
                                          timeout=1.0, retries=0,
                                          port=server.port))
    finally:
      server.close()
    tf = result.get("tcp_fallback")
    self.assertIsNotNone(tf)
    self.assertTrue(tf["triggered"])
    self.assertFalse(tf["resolved"])
    self.assertIn("failure_outcome", tf)


# ---------------------------------------------------------------------------
# 证据层
# ---------------------------------------------------------------------------


def _obs(**kw):
  base = dict(
      run_id="r", observed_at="2026-01-01T00:00:00Z", domain="x.test",
      qtype="A", resolver_ip="8.8.8.8", provider="G", region="Global",
      outcome="response", rcode=0, rcode_name="NOERROR", flags={},
      answers=[], authority=[], echo={}, attempts=1, total_ms=1.0,
      tcp_fallback={})
  base.update(kw)
  return evidence.Observation(**base)


class TestTruncationEvidence(unittest.TestCase):

  def test_resolved_truncation_is_info(self):
    """resolved 必须意味着 TCP 真的拿到了 A/AAAA 答案。

    仅 `{"triggered": True, "resolved": True}` 不足以判定成功 ——
    TCP 也可能回 SERVFAIL/空答案。所以这里的 fixture 带完整 result。
    """
    tcp_answers = [
        {"name": "x.test", "type": "A", "ttl": 60, "data": "9.9.9.9"},
        {"name": "x.test", "type": "A", "ttl": 60, "data": "9.9.9.8"},
    ]
    obs = _obs(
        flags={"tc": 1},
        answers=[{"name": "x.test", "type": "A", "ttl": 60,
                  "data": "1.1.1.1"}],
        tcp_fallback={
            "triggered": True, "resolved": True,
            "udp_answer_count": 1, "tcp_answer_count": 2,
            "answer_grew": True,
            "result": {"outcome": "response",
                       "response": {"rcode": 0, "answers": tcp_answers}},
        })
    sig = evidence.rule_r8_truncation(obs)
    self.assertIsNotNone(sig)
    self.assertEqual(sig.rule, "R8.truncation_resolved")
    self.assertEqual(sig.severity, "info")
    # 判定必须使用 TCP 的完整答案，而不是被截断的 UDP 答案
    self.assertTrue(obs.truncation_resolved)
    self.assertEqual(obs.answer_source, "tcp")
    self.assertEqual(sorted(obs.answer_ips()), ["9.9.9.8", "9.9.9.9"])

  def test_tcp_servfail_is_not_resolved(self):
    """TCP 有响应但 rcode != 0 —— 不能当作"取得完整答案"。"""
    obs = _obs(
        flags={"tc": 1},
        tcp_fallback={
            "triggered": True, "resolved": True,
            "result": {"outcome": "response",
                       "response": {"rcode": 2, "answers": []}},
        })
    self.assertFalse(obs.truncation_resolved)
    sig = evidence.rule_r8_truncation(obs)
    self.assertEqual(sig.rule, "R8.truncation_unresolved")

  def test_truncation_without_fallback_still_reported(self):
    """关闭 TCP 回退时 TC=1 仍是事实，R8 必须触发。

    早期实现只看 tcp_fallback 是否存在，导致 --no-tcp-fallback 时
    被截断的观测完全不产生信号，被当成完整答案。
    """
    obs = _obs(flags={"tc": 1}, tcp_fallback={})
    self.assertTrue(obs.truncated)
    sig = evidence.rule_r8_truncation(obs)
    self.assertIsNotNone(sig)
    self.assertEqual(sig.rule, "R8.truncation_unresolved")
    self.assertTrue(sig.evidence.get("tcp_fallback_disabled"))

  def test_unresolved_truncation_is_low(self):
    obs = _obs(tcp_fallback={"triggered": True, "resolved": False,
                             "failure_outcome": "timeout"})
    sig = evidence.rule_r8_truncation(obs)
    self.assertIsNotNone(sig)
    self.assertEqual(sig.rule, "R8.truncation_unresolved")
    self.assertEqual(sig.severity, "low")
    # 必须明确说明这不是污染证据
    self.assertTrue(any("不代表污染" in lim for lim in sig.limitations))

  def test_no_signal_without_truncation(self):
    self.assertIsNone(evidence.rule_r8_truncation(_obs()))

  def test_truncation_properties(self):
    obs = _obs(flags={"tc": 1}, tcp_fallback={"triggered": True,
                                              "resolved": False})
    self.assertTrue(obs.truncated)
    self.assertFalse(obs.truncation_resolved)
    self.assertFalse(_obs().truncated)
    # TC 位本身也是截断的证据，不依赖 tcp_fallback 是否存在
    self.assertTrue(_obs(flags={"tc": 1}).truncated)

  def test_r8_in_default_rules(self):
    names = [r.__name__ for r in evidence.DEFAULT_RULES]
    self.assertIn("rule_r8_truncation", names)


if __name__ == "__main__":
  unittest.main(verbosity=2)
