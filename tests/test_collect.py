"""采集层离线测试。全部不联网：用本地 UDP 假解析器验证端到端路径。

运行: python3 -m pytest tests/ -q      (若有 pytest)
或:   python3 tests/test_collect.py     (纯标准库 unittest)
"""

from __future__ import annotations

import json
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from collect import dns_wire as W
from collect import dns_probe, evidence, records, reachability, scheduler
from collect.dns_wire import DNSDecodeError
from collect.inventory import (Resolver, is_valid_domain, load_inventory)


# ---------------------------------------------------------------------------
# 工具：构造响应报文
# ---------------------------------------------------------------------------


def make_a_response(qid: int, qname: str, ips: list[str], *,
                    rcode: int = 0, aa: int = 0, tc: int = 0,
                    echo_name: str | None = None,
                    ttl: int = 300) -> bytes:
  """构造一条合法的 DNS 响应。`echo_name` 用于模拟问题段被改写。"""
  qn = W.encode_name(echo_name if echo_name is not None else qname)
  flags = 0x8000 | (aa << 10) | (tc << 9) | 0x0080 | rcode
  body = qn + struct.pack("!HH", W.TYPE_A, 1)
  rrs = b""
  for ip in ips:
    rrs += b"\xc0\x0c" + struct.pack("!HHIH", W.TYPE_A, 1, ttl, 4)
    rrs += bytes(int(x) for x in ip.split("."))
  header = struct.pack("!HHHHHH", qid, flags, 1, len(ips), 0, 0)
  return header + body + rrs


class FakeResolver:
  """本地 UDP 假解析器，可编程返回不同响应，用于离线端到端测试。"""

  def __init__(self, responder) -> None:
    self.responder = responder
    self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    self.sock.bind(("127.0.0.1", 0))
    self.port = self.sock.getsockname()[1]
    self.requests: list[tuple[str, int]] = []
    self._stop = threading.Event()
    self._thread = threading.Thread(target=self._serve, daemon=True)
    self._thread.start()

  def _serve(self) -> None:
    self.sock.settimeout(0.2)
    while not self._stop.is_set():
      try:
        data, addr = self.sock.recvfrom(65535)
      except socket.timeout:
        continue
      except OSError:
        return
      try:
        msg = W.parse_message(data)
      except DNSDecodeError:
        continue
      q = msg.question[0]
      self.requests.append((q["name"], q["type_code"]))
      payload = self.responder(msg)
      if payload is not None:
        self.sock.sendto(payload, addr)

  def close(self) -> None:
    self._stop.set()
    self._thread.join(timeout=2)
    self.sock.close()


# ---------------------------------------------------------------------------
# dns_wire
# ---------------------------------------------------------------------------


class TestDnsWire(unittest.TestCase):

  def test_encode_name_basic(self):
    self.assertEqual(W.encode_name("a.bc"), b"\x01a\x02bc\x00")
    self.assertEqual(W.encode_name("."), b"\x00")
    self.assertEqual(W.encode_name(""), b"\x00")

  def test_encode_name_rejects_long_label(self):
    with self.assertRaises(DNSDecodeError):
      W.encode_name("a" * 64 + ".com")

  def test_build_query_structure(self):
    q = W.build_query(0xABCD, "example.com", W.TYPE_A, edns_buffer=4096)
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", q[:12])
    self.assertEqual(qid, 0xABCD)
    self.assertEqual(flags & 0x0100, 0x0100)   # RD
    self.assertEqual((qd, an, ns, ar), (1, 0, 0, 1))  # EDNS 产生 1 条 AR

  def test_build_query_without_edns(self):
    q = W.build_query(1, "example.com", W.TYPE_A)
    _, _, qd, an, ns, ar = struct.unpack("!HHHHHH", q[:12])
    self.assertEqual((qd, an, ns, ar), (1, 0, 0, 0))

  def test_parse_a_response(self):
    payload = make_a_response(0x1234, "Example.COM", ["1.2.3.4", "5.6.7.8"])
    msg = W.parse_message(payload)
    self.assertEqual(msg.query_id, 0x1234)
    self.assertEqual(msg.rcode_name, "NOERROR")
    self.assertEqual(msg.question[0]["name"], "Example.COM")  # 大小写保留
    self.assertEqual(msg.a_records(), ["1.2.3.4", "5.6.7.8"])

  def test_parse_flags(self):
    payload = make_a_response(1, "a.test", [], rcode=3)
    msg = W.parse_message(payload)
    self.assertEqual(msg.rcode, 3)
    self.assertEqual(msg.rcode_name, "NXDOMAIN")
    self.assertEqual(msg.qr, 1)

  def test_parse_truncated_header(self):
    with self.assertRaises(DNSDecodeError):
      W.parse_message(b"\x00\x01")

  def test_parse_pointer_loop(self):
    bad = struct.pack("!HHHHHH", 1, 0x8180, 1, 0, 0, 0) \
        + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    with self.assertRaises(DNSDecodeError):
      W.parse_message(bad)

  def test_parse_compressed_name(self):
    # 问题段的 name 用指针指向自己之前的位置 —— 合法压缩
    header = struct.pack("!HHHHHH", 7, 0x8180, 1, 1, 0, 0)
    qname = W.encode_name("x.test")
    body = qname + struct.pack("!HH", W.TYPE_A, 1)
    rr = b"\xc0\x0c" + struct.pack("!HHIH", W.TYPE_A, 1, 60, 4) \
        + bytes([9, 9, 9, 9])
    msg = W.parse_message(header + body + rr)
    self.assertEqual(msg.answers[0].name, "x.test")
    self.assertEqual(msg.answers[0].data, "9.9.9.9")

  def test_parse_aaaa(self):
    header = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0)
    qname = W.encode_name("v6.test")
    body = qname + struct.pack("!HH", W.TYPE_AAAA, 1)
    rd = bytes.fromhex("2409688c006c2110" "4f0000ffb03f3ae0".replace("4f", "4f"))
    rd = bytes.fromhex("2409" + "688c" + "006c" + "2110" + "4f00" + "00ff" +
                       "b03f" + "3ae0")
    rr = b"\xc0\x0c" + struct.pack("!HHIH", W.TYPE_AAAA, 1, 60, 16) + rd
    msg = W.parse_message(header + body + rr)
    self.assertEqual(msg.answers[0].type_name, "AAAA")
    self.assertIn(":", msg.answers[0].data)

  def test_edns_info(self):
    q = W.build_query(1, "a.test", W.TYPE_A, edns_buffer=1232)
    msg = W.parse_message(q)   # 查询报文本身也能解析
    self.assertEqual(msg.question[0]["name"], "a.test")

  def test_unknown_rtype_keeps_raw(self):
    header = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0)
    qname = W.encode_name("weird.test")
    body = qname + struct.pack("!HH", 999, 1)
    rr = b"\xc0\x0c" + struct.pack("!HHIH", 999, 1, 60, 3) + b"\xde\xad\xbe"
    msg = W.parse_message(header + body + rr)
    self.assertEqual(msg.answers[0].type_name, "TYPE999")
    self.assertEqual(msg.answers[0].data, None)  # 原始字节保留在 rdata_raw
    self.assertEqual(msg.answers[0].rdata_raw, b"\xde\xad\xbe")


# ---------------------------------------------------------------------------
# inventory
# ---------------------------------------------------------------------------


class TestInventory(unittest.TestCase):

  def test_valid_domain(self):
    for d in ("example.com", "a.b.c.co.uk", "xn--fiqs8s.test"):
      self.assertTrue(is_valid_domain(d), d)
    for d in ("", "localhost", "domain", "a" * 300, "-bad.com"):
      self.assertFalse(is_valid_domain(d), d)

  def test_load_domains_skips_header_and_dedupes(self):
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "d.csv"
      p.write_text("domain\nexample.com\nEXAMPLE.com\nbad domain\nfoo.net\n",
                   encoding="utf-8")
      domains, rejected = __import__(
          "collect.inventory", fromlist=["load_domains"]).load_domains(p)
      self.assertEqual(domains, ["example.com", "foo.net"])
      reasons = [r[2] for r in rejected]
      self.assertIn("treated as header", reasons)
      self.assertIn("duplicate", reasons)
      self.assertIn("invalid domain syntax", reasons)

  def test_load_resolvers_by_column_name(self):
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "r.csv"
      p.write_text(
          "Region,IPV4,IPV6,Provider\n"
          'Global,8.8.8.8,2001:4860::8888,Google\n'
          "China,114.114.114.114,,114DNS\n"
          "Global,,,NoAddress\n", encoding="utf-8")
      from collect.inventory import load_resolvers
      resolvers, rejected = load_resolvers(p)
      self.assertEqual(len(resolvers), 2)
      self.assertEqual(resolvers[0].primary, "8.8.8.8")
      self.assertEqual(resolvers[0].region, "Global")
      self.assertEqual(resolvers[1].primary, "114.114.114.114")
      self.assertEqual(len(rejected), 1)
      self.assertIn("no usable address", rejected[0][2])

  def test_load_resolvers_column_order_independent(self):
    """列顺序变化不应影响解析 —— 原代码按位置取列会错。"""
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "r.csv"
      p.write_text("Provider,Region,IPV6,IPV4\nGoogle,Global,,8.8.8.8\n",
                   encoding="utf-8")
      from collect.inventory import load_resolvers
      resolvers, _ = load_resolvers(p)
      self.assertEqual(resolvers[0].ipv4, "8.8.8.8")
      self.assertEqual(resolvers[0].provider, "Google")

  def test_real_inventory_files(self):
    inv = load_inventory(
        Path(__file__).resolve().parents[1] / "src" / "Import" /
        "domains_list.csv",
        Path(__file__).resolve().parents[1] / "src" / "Import" /
        "dns_servers.csv")
    self.assertEqual(len(inv.domains), 10000)
    self.assertEqual(len(inv.resolvers), 35)
    self.assertEqual(len(inv.resolvers_by_region("China")), 15)
    # 表头必须被识别为 header 而不是域名
    self.assertNotIn("domain", inv.domains)


# ---------------------------------------------------------------------------
# dns_probe 端到端（本地假解析器）
# ---------------------------------------------------------------------------


class TestDnsProbe(unittest.TestCase):

  def test_probe_end_to_end_through_probe_dns(self):
    """真正端到端：调用 probe_dns，把其 socket 目标端口重定向到假解析器。

    用 unittest.mock 替换 socket.connect/send 太侵入；这里改为给
    probe_dns 打一个"端口覆盖"补丁，其余代码路径完全真实。
    """
    holder: dict[str, FakeResolver] = {}

    def responder(msg):
      q = msg.question[0]
      return make_a_response(msg.query_id, q["name"], ["93.184.216.34"])

    fake = FakeResolver(responder)
    original_connect = socket.socket.connect

    def connect_to_fake(sock, addr, *a, **k):
      # 只改写发往 127.0.0.1:53 的连接，其余保持原样
      if isinstance(addr, tuple) and addr[:2] == ("127.0.0.1", 53):
        addr = ("127.0.0.1", fake.port)
      return original_connect(sock, addr, *a, **k)

    import unittest.mock as mock
    try:
      with mock.patch.object(socket.socket, "connect", connect_to_fake):
        result = dns_probe.probe_dns("example.com", "A", "127.0.0.1",
                                     timeout=3.0, retries=0)
    finally:
      fake.close()

    self.assertEqual(result["outcome"], "response")
    attempt = result["attempts"][0]
    self.assertEqual(attempt["response"]["rcode"], 0)
    self.assertEqual([rr["data"] for rr in attempt["response"]["answers"]],
                     ["93.184.216.34"])
    self.assertTrue(attempt["echo"]["id_match"])
    self.assertTrue(attempt["echo"]["name_match"])
    # 0x20: 线上 qname 应是大小写混合，但小写形式等于原域名
    self.assertEqual(attempt["wire_qname"].lower(), "example.com")
    self.assertIn("query_sha256", attempt)
    self.assertIn("response_sha256", attempt)

  def test_probe_records_malformed_response(self):
    """解析器返回截断报文时，应记为 malformed_response 而不是崩溃。"""
    fake = FakeResolver(lambda msg: b"\x00\x01")
    original_connect = socket.socket.connect

    def connect_to_fake(sock, addr, *a, **k):
      if isinstance(addr, tuple) and addr[:2] == ("127.0.0.1", 53):
        addr = ("127.0.0.1", fake.port)
      return original_connect(sock, addr, *a, **k)

    import unittest.mock as mock
    try:
      with mock.patch.object(socket.socket, "connect", connect_to_fake):
        result = dns_probe.probe_dns("example.com", "A", "127.0.0.1",
                                     timeout=1.0, retries=0)
    finally:
      fake.close()

    self.assertEqual(result["outcome"], "malformed_response")
    self.assertIn("decode_error", result["attempts"][0])

  def test_probe_detects_truncation_flag(self):
    """TC=1 必须被原样记录 —— 它决定下游是否要改用 TCP 重查。"""
    def responder(msg):
      q = msg.question[0]
      return make_a_response(msg.query_id, q["name"], [], tc=1)

    fake = FakeResolver(responder)
    original_connect = socket.socket.connect

    def connect_to_fake(sock, addr, *a, **k):
      if isinstance(addr, tuple) and addr[:2] == ("127.0.0.1", 53):
        addr = ("127.0.0.1", fake.port)
      return original_connect(sock, addr, *a, **k)

    import unittest.mock as mock
    try:
      with mock.patch.object(socket.socket, "connect", connect_to_fake):
        result = dns_probe.probe_dns("example.com", "A", "127.0.0.1",
                                     timeout=1.0, retries=0)
    finally:
      fake.close()

    self.assertEqual(result["outcome"], "response")
    self.assertEqual(result["attempts"][0]["response"]["flags"]["tc"], 1)

  def test_0x20_randomization_is_case_only(self):
    import random
    rng = random.Random(7)
    out = dns_probe.randomize_case("example.com", rng)
    self.assertEqual(out.lower(), "example.com")
    self.assertNotEqual(out, "example.com")

  def test_timeout_recorded_as_fact(self):
    """无响应的服务器应返回 outcome=timeout，而不是抛异常。"""
    # 用一个绑定后立即关闭的 UDP 端口，确保没有服务在监听
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()

    result = dns_probe.probe_dns("example.com", "A", "127.0.0.1",
                                timeout=0.15, retries=0) if port == 53 else None
    # 端口 53 大概率无监听；无论 timeout 还是 refused，都必须是"事实"而非异常
    if result is None:
      original_connect = socket.socket.connect

      def connect_to_port(sock, addr, *a, **k):
        if isinstance(addr, tuple) and addr[:2] == ("127.0.0.1", 53):
          addr = ("127.0.0.1", port)
        return original_connect(sock, addr, *a, **k)

      import unittest.mock as mock
      with mock.patch.object(socket.socket, "connect", connect_to_port):
        result = dns_probe.probe_dns("example.com", "A", "127.0.0.1",
                                      timeout=0.2, retries=0)

    self.assertIn(result["outcome"],
                  ("timeout", "connection_refused", "os_error_22"))
    self.assertTrue(result["attempts"])

  def test_bad_qtype_raises(self):
    with self.assertRaises(ValueError):
      dns_probe.probe_dns("example.com", "BOGUS", "127.0.0.1")

  def test_check_echo_detects_name_rewrite(self):
    """问题段被第三方改写时，name_match 必须为 False。"""
    qid = 4321
    payload = make_a_response(qid, "example.com", ["1.1.1.1"],
                              echo_name="attacker.example")
    msg = W.parse_message(payload)
    echo = dns_probe._check_echo(msg, qid, "example.com", W.TYPE_A)
    self.assertFalse(echo["name_match"])
    self.assertEqual(echo["qname_echoed"], "attacker.example")

  def test_check_echo_detects_id_mismatch(self):
    payload = make_a_response(999, "example.com", ["1.1.1.1"])
    msg = W.parse_message(payload)
    echo = dns_probe._check_echo(msg, 111, "example.com", W.TYPE_A)
    self.assertFalse(echo["id_match"])

  def test_connection_refused_classified(self):
    """向本机一个确定没有监听的端口发查询，应得到稳定分类。"""
    # 先占一个端口再关掉，保证没有监听
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    r = reachability.tcp_connect_probe("127.0.0.1", port, timeout=0.5)
    self.assertEqual(r["outcome"], "connection_refused")


# ---------------------------------------------------------------------------
# records / 持久化
# ---------------------------------------------------------------------------


class TestRecords(unittest.TestCase):

  def test_jsonl_roundtrip_and_resume(self):
    with tempfile.TemporaryDirectory() as td:
      out = Path(td)
      ctx = records.RunContext.create(
          out, {"k": "v"}, {"qtypes": ["A"], "expected_units": 3})
      writer = records.JsonlWriter(ctx.out_file)
      writer.write(records.run_start_record(ctx))
      for i in range(3):
        writer.write(records.observation_record(
            ctx, domain=f"d{i}.test", qtype="A",
            resolver={"queried_ip": "8.8.8.8"},
            probe={"outcome": "response", "attempts": []}))
      writer.write(records.run_end_record(ctx))
      writer.close()

      recs = list(records.iter_jsonl(ctx.out_file))
      self.assertEqual(len(recs), 5)
      self.assertEqual(recs[0]["record_type"], records.REC_RUN_START)
      self.assertEqual(recs[-1]["record_type"], records.REC_RUN_END)
      self.assertEqual(recs[0]["params"]["expected_units"], 3)

  def test_corrupt_line_isolated(self):
    with tempfile.TemporaryDirectory() as td:
      p = Path(td) / "a.jsonl"
      p.write_text('{"a":1}\nnot json\n{"b":2}\n', encoding="utf-8")
      recs = list(records.iter_jsonl(p))
      self.assertEqual(len(recs), 3)
      self.assertIn("_corrupt_line", recs[1])

  def test_error_record_keeps_traceback_type(self):
    ctx = records.RunContext.create(Path("."),
                                    {}, {})
    rec = records.error_record(ctx, domain="x.test", qtype="A",
                               resolver={}, stage="probe",
                               error=RuntimeError("boom"))
    self.assertEqual(rec["error"]["type"], "RuntimeError")
    self.assertEqual(rec["error"]["message"], "boom")


# ---------------------------------------------------------------------------
# scheduler
# ---------------------------------------------------------------------------


class TestScheduler(unittest.TestCase):

  def test_progress_store_roundtrip(self):
    with tempfile.TemporaryDirectory() as td:
      store = scheduler.ProgressStore(Path(td) / "p.sqlite")
      key = store.make_key("a.test", "A", "8.8.8.8")
      self.assertFalse(store.is_done(key))
      store.mark_done(key, "response")
      self.assertTrue(store.is_done(key))
      self.assertEqual(store.completed_count(), 1)
      store.close()

  def test_plan_expansion_order(self):
    r = Resolver(provider="X", region="Global", ipv4="1.1.1.1", ipv6=None)
    plans = list(scheduler.iter_plan(["a.test", "b.test"], ["A"],
                                     [r]))
    self.assertEqual([p.domain for p in plans], ["a.test", "b.test"])
    self.assertEqual(scheduler.plan_size(2, 1, 1), 2)

  def test_run_collection_writes_records_and_counts(self):
    with tempfile.TemporaryDirectory() as td:
      out = Path(td)
      ctx = records.RunContext.create(out, {}, {"expected_units": 2})
      r = Resolver(provider="Blackhole", region="Global",
                   ipv4="127.0.0.1", ipv6=None)
      plans = list(scheduler.iter_plan(["x.test", "y.test"], ["A"], [r]))
      counts = scheduler.run_collection(
          ctx, plans, None, concurrency=2, timeout=0.2, retries=0)
      recs = list(records.iter_jsonl(ctx.out_file))
      types = [x["record_type"] for x in recs]
      self.assertEqual(types[0], records.REC_RUN_START)
      self.assertEqual(types[-1], records.REC_RUN_END)
      # 无论成功失败，每个 plan 都必须产生一条记录（不丢数据）
      body = [t for t in types if t in (records.REC_OBSERVATION,
                                        records.REC_ERROR)]
      self.assertEqual(len(body), 2)

  def test_no_scheduler_errors(self):
    """scheduler_error 意味着调度器内部崩了，绝不该出现在正常路径。

    这个断言是为了抓住「记录构造时参数传错」这类静默失败 ——
    它曾经让线程引擎的 136 个任务全部变成 scheduler_error，
    而只检查记录条数的测试仍然通过。
    """
    for engine in ("async", "threads"):
      with tempfile.TemporaryDirectory() as td:
        out = Path(td)
        ctx = records.RunContext.create(out, {}, {"expected_units": 2})
        r = Resolver(provider="X", region="Global", ipv4="127.0.0.1",
                     ipv6=None)
        plans = list(scheduler.iter_plan(["a.test", "b.test"], ["A"], [r]))
        counts = scheduler.run_collection(
            ctx, plans, None, concurrency=2, timeout=0.2, retries=0,
            engine=engine)
        self.assertNotIn("scheduler_error", counts,
                         f"{engine} 引擎出现 scheduler_error: {counts}")
        recs = list(records.iter_jsonl(ctx.out_file))
        body = [x for x in recs
                if x["record_type"] in (records.REC_OBSERVATION,
                                        records.REC_ERROR)]
        self.assertEqual(len(body), 2, f"{engine}: 每个 plan 应有且仅有 1 条记录")

  def test_async_and_thread_engines_produce_same_schema(self):
    """两个引擎产出的记录结构必须一致，否则下游无法统一处理。"""
    outputs = {}
    for engine in ("async", "threads"):
      with tempfile.TemporaryDirectory() as td:
        out = Path(td)
        ctx = records.RunContext.create(out, {}, {})
        r = Resolver(provider="X", region="Global", ipv4="127.0.0.1",
                     ipv6=None)
        plans = list(scheduler.iter_plan(["one.test"], ["A"], [r]))
        scheduler.run_collection(ctx, plans, None, concurrency=1,
                                 timeout=0.2, retries=0, engine=engine)
        recs = [x for x in records.iter_jsonl(ctx.out_file)
                if x["record_type"] == records.REC_OBSERVATION]
        self.assertEqual(len(recs), 1, engine)
        outputs[engine] = recs[0]
    async_rec, thread_rec = outputs["async"], outputs["threads"]
    self.assertEqual(set(async_rec), set(thread_rec))
    self.assertEqual(set(async_rec["probe"]), set(thread_rec["probe"]))
    att_a = async_rec["probe"]["attempts"]
    att_t = thread_rec["probe"]["attempts"]
    self.assertEqual(len(att_a), len(att_t))
    if att_a and att_t:
      self.assertEqual(set(att_a[0]), set(att_t[0]))

  def test_resume_skips_completed(self):
    with tempfile.TemporaryDirectory() as td:
      out = Path(td)
      store = scheduler.ProgressStore(out / "p.sqlite")
      r = Resolver(provider="X", region="Global", ipv4="127.0.0.1",
                   ipv6=None)
      plans = list(scheduler.iter_plan(["a.test"], ["A"], [r]))
      store.mark_done(plans[0].key(), "response")

      ctx = records.RunContext.create(out, {}, {})
      counts = scheduler.run_collection(ctx, plans, store,
                                        concurrency=1, timeout=0.1,
                                        retries=0)
      self.assertEqual(counts.get("skipped_done"), 1)
      self.assertEqual(ctx.counter, 0)
      store.close()


# ---------------------------------------------------------------------------
# evidence
# ---------------------------------------------------------------------------


def _obs(**kw):
  base = dict(
      run_id="r1", observed_at="2026-01-01T00:00:00Z", domain="example.com",
      qtype="A", resolver_ip="8.8.8.8", provider="Google", region="Global",
      outcome="response", rcode=0, rcode_name="NOERROR",
      flags={"aa": 0, "tc": 0}, answers=[], authority=[], echo={},
      attempts=1, total_ms=10.0)
  base.update(kw)
  return evidence.Observation(**base)


def _a(ip, ttl=300):
  return {"name": "example.com", "type": "A", "ttl": ttl, "data": ip}


class TestEvidence(unittest.TestCase):

  def test_classify_address(self):
    self.assertEqual(evidence.classify_address("8.8.8.8"), "public")
    self.assertEqual(evidence.classify_address("192.168.1.1"), "private")
    self.assertEqual(evidence.classify_address("127.0.0.1"), "loopback")
    # CGNAT 是 shared address space，不是 RFC1918 private，归为 reserved
    self.assertEqual(evidence.classify_address("100.64.0.1"), "reserved")
    self.assertEqual(evidence.classify_address("not-an-ip"), "invalid")
    self.assertEqual(evidence.classify_address("2001:4860::8888"), "public")
    # 跨版本判定不能抛 TypeError（原代码 is_private_ip 的隐患）
    # 0.0.0.0 是"未指定地址"，在审查语境下是 DNS 黑洞信号，
    # 语义上与普通保留段不同，因此单列为 blackhole。
    self.assertEqual(evidence.classify_address("0.0.0.0"), "blackhole")
    self.assertEqual(evidence.classify_address("::"), "blackhole")

  def test_classification_is_shared_with_calibrate(self):
    """两个模块必须用同一套分类规则。

    回归：evidence 与 build_baseline 曾各有一份保留段列表，
    后者缺 RFC 5737 文档段，导致同一地址在一处是 public、
    在另一处是 reserved —— 文档段因此可能混进 consensus。
    """
    from calibrate import build_baseline as BB

    samples = [
        "8.8.8.8", "2001:4860::8888", "10.0.0.1", "192.168.1.1",
        "127.0.0.1", "0.0.0.0", "100.64.0.1", "not-an-ip",
        "192.0.2.1", "198.51.100.7", "203.0.113.9", "2001:db8::1",
    ]
    for ip in samples:
      with self.subTest(ip=ip):
        self.assertEqual(evidence.classify_address(ip), BB.classify_ip(ip))

  def test_r1_divergence_fires(self):
    obs = _obs(answers=[_a("9.9.9.9")])
    baseline = {"8.8.8.8": {("example.com", "A"): {"1.2.3.4"}}}
    sig = evidence.rule_r1_answer_divergence(obs, baseline["8.8.8.8"])
    self.assertIsNotNone(sig)
    self.assertEqual(sig.rule, "R1.answer_divergence")
    self.assertIn("limitations", sig.as_dict())

  def test_r1_silent_when_overlap(self):
    obs = _obs(answers=[_a("1.2.3.4"), _a("5.6.7.8")])
    baseline = {"8.8.8.8": {("example.com", "A"): {"5.6.7.8"}}}
    self.assertIsNone(
        evidence.rule_r1_answer_divergence(obs, baseline["8.8.8.8"]))

  def test_r1_silent_without_baseline(self):
    obs = _obs(answers=[_a("9.9.9.9")])
    self.assertIsNone(evidence.rule_r1_answer_divergence(obs, {}))

  def test_r2_private_answer_fires(self):
    obs = _obs(answers=[_a("192.168.1.1")])
    sig = evidence.rule_r2_non_public_answer(obs)
    self.assertIsNotNone(sig)
    self.assertEqual(sig.severity, "high")

  def test_r2_silent_on_public(self):
    obs = _obs(answers=[_a("1.2.3.4")])
    self.assertIsNone(evidence.rule_r2_non_public_answer(obs))

  def test_r3_echo_mismatch_fires(self):
    obs = _obs(echo={"id_match": False, "name_match": True,
                     "type_match": True, "question_count": 1})
    sig = evidence.rule_r3_echo_mismatch(obs)
    self.assertIsNotNone(sig)
    self.assertIn("transaction id mismatch", sig.evidence["problems"])

  def test_r3_case_fold_is_medium(self):
    obs = _obs(echo={"id_match": True, "name_match": False,
                     "type_match": True, "question_count": 1,
                     "case_folded": True})
    sig = evidence.rule_r3_echo_mismatch(obs)
    self.assertIsNotNone(sig)
    self.assertEqual(sig.severity, "medium")
    self.assertIn("0x20 case folded (non-compliant middlebox)",
                  sig.evidence["problems"])

  def test_r4_is_info_not_verdict(self):
    obs = _obs(rcode=2, rcode_name="SERVFAIL")
    sig = evidence.rule_r4_servfail_cluster(obs)
    self.assertIsNotNone(sig)
    self.assertEqual(sig.severity, "info")
    self.assertEqual(sig.confidence, "low")

  def test_r5_timeout_is_info(self):
    obs = _obs(outcome="timeout", rcode=None, rcode_name=None)
    sig = evidence.rule_r5_unreachable(obs)
    self.assertIsNotNone(sig)
    self.assertEqual(sig.severity, "info")

  def test_summarize_has_no_single_poisoned_metric(self):
    sig = evidence.rule_r2_non_public_answer(
        _obs(answers=[_a("10.0.0.1")]))
    s = evidence.summarize([sig])
    self.assertIn("rules_version", s)
    self.assertNotIn("poisoned", json.dumps(s))
    self.assertEqual(s["by_severity"].get("high"), 1)

  def test_observations_from_records(self):
    ctx = records.RunContext.create(Path("."), {}, {})
    rec = records.observation_record(
        ctx, domain="a.test", qtype="A",
        resolver={"queried_ip": "8.8.8.8", "provider": "Google",
                  "region": "Global"},
        probe={"outcome": "response",
               "attempts": [{"echo": {"id_match": True},
                             "response": {"rcode": 0, "rcode_name": "NOERROR",
                                          "flags": {}, "answers": [_a("1.2.3.4")],
                                          "authority": []},
                             "total_ms": 5.0}]})
    obs = evidence.observations_from_records([rec])
    self.assertEqual(len(obs), 1)
    self.assertEqual(obs[0].answer_ips(), ["1.2.3.4"])
    self.assertEqual(obs[0].resolver_ip, "8.8.8.8")


# ---------------------------------------------------------------------------
# reachability
# ---------------------------------------------------------------------------


class TestReachability(unittest.TestCase):

  def test_tcp_probe_refused(self):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    r = reachability.tcp_connect_probe("127.0.0.1", port, timeout=0.5)
    self.assertEqual(r["outcome"], "connection_refused")
    self.assertIn("elapsed_ms", r)

  def test_tcp_probe_connected(self):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
      r = reachability.tcp_connect_probe("127.0.0.1", port, timeout=1.0)
      self.assertEqual(r["outcome"], "connected")
      self.assertEqual(r["peer"], "127.0.0.1")
    finally:
      listener.close()

  def test_resolve_host_records_failure(self):
    r = reachability.resolve_host("this-host-does-not-exist.invalid")
    self.assertIn(r["outcome"], ("resolution_failed", "os_error"))
    self.assertIn("elapsed_ms", r)

  def test_icmp_support_reports_honestly(self):
    info = reachability.probe_icmp_support()
    self.assertIn("supported", info)
    if not info["supported"]:
      self.assertIn("reason", info)

  def test_inventory_probe_is_offline(self):
    """清单探测只能打本机回环，不得访问真实解析器。

    这条测试锁定"测试不联网"的约束：把清单换成回环地址，
    验证汇总结构正确，而不是依赖外网状态。
    """
    with tempfile.TemporaryDirectory() as td:
      inv = Path(td) / "resolvers.csv"
      # 起一个本地监听端口，用一个真实可连的地址
      listener = socket.socket()
      listener.bind(("127.0.0.1", 0))
      listener.listen(1)
      port = listener.getsockname()[1]
      inv.write_text(
          "Region,IPV4,IPV6,Provider\n"
          f"Global,127.0.0.1,,Local\n",
          encoding="utf-8")
      try:
        report = reachability._probe_resolver_inventory(
            inv, port=port, timeout=1.0, concurrency=2)
      finally:
        listener.close()
      self.assertEqual(report["targets"], 1)
      self.assertEqual(report["by_outcome"], {"connected": 1})
      self.assertIn("Global", report["by_region"])
      self.assertIn("icmp", report)

  def test_inventory_probe_counts_unreachable(self):
    with tempfile.TemporaryDirectory() as td:
      inv = Path(td) / "resolvers.csv"
      # 绑定后立即关闭 -> 端口上无人监听，connect 会立刻被拒
      s = socket.socket()
      s.bind(("127.0.0.1", 0))
      dead_port = s.getsockname()[1]
      s.close()
      inv.write_text(
          "Region,IPV4,IPV6,Provider\nGlobal,127.0.0.1,,Local\n",
          encoding="utf-8")
      report = reachability._probe_resolver_inventory(
          inv, port=dead_port, timeout=1.0, concurrency=2)
      self.assertEqual(report["by_outcome"], {"connection_refused": 1})


if __name__ == "__main__":
  unittest.main(verbosity=2)
