"""活跃链路的入口与契约测试。

这里锁定的是**曾经真实坏掉、且现有测试没覆盖**的行为：

  1. CLI 的 `--domains` / `--resolvers` 覆盖：`CollectConfig` 早期把这两个
     字段声明为 `init=False`，`dataclasses.replace()` 直接抛 TypeError ——
     也就是文档里教用户用的参数 100% 崩溃，而 166 个测试没有一个发现。
  2. `run_start` 记录的参数必须等于**实际执行**的参数。早期版本在推导
     并发度之前就冻结了 params，记录 concurrency=512 而实际跑推导值，
     记录的 retries 也来自配置默认值而不是 CLI 值。
  3. 核心三层不引入任何第三方依赖（否则"零依赖"是可复现性谎言）。
  4. 异步引擎的峰值内存必须与**并发度**成正比，而不是与计划总量成正比。
"""

from __future__ import annotations

import ast
import asyncio
import json
import sys
import tempfile
import tracemalloc
import unittest
from dataclasses import replace
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from collect import config as C
from collect import dns_probe_async
from collect.collect_dns import build_parser, resolve_config


class TestConfigOverrides(unittest.TestCase):
  """CLI 覆盖必须真的生效。"""

  def test_override_domains_file(self):
    cfg = resolve_config(build_parser().parse_args(
        ["--domains", "src/Import/domains_list.csv"]))
    self.assertEqual(cfg.domains_file,
                     Path("src/Import/domains_list.csv"))

  def test_override_resolvers_file(self):
    cfg = resolve_config(build_parser().parse_args(
        ["--resolvers", "src/Import/dns_servers.csv"]))
    self.assertEqual(cfg.resolvers_file,
                     Path("src/Import/dns_servers.csv"))

  def test_override_all_paths_together(self):
    """回归：同一组覆盖一起传时过去会抛 TypeError。"""
    cfg = resolve_config(build_parser().parse_args([
        "--domains", "src/Import/domains_list.csv",
        "--resolvers", "src/Import/dns_servers.csv",
        "--out", "/tmp/out",
        "--concurrency", "32",
        "--timeout", "5",
        "--retries", "3",
    ]))
    self.assertEqual(cfg.out_dir, Path("/tmp/out"))
    self.assertEqual(cfg.concurrency, 32)
    self.assertEqual((cfg.timeout, cfg.retries), (5.0, 3))

  def test_dataclasses_replace_works_on_every_field(self):
    """所有字段都必须可 init；否则 replace() 会静默变成地雷。"""
    cfg = C.default_config()
    for name in cfg.__dataclass_fields__:
      with self.subTest(field=name):
        replace(cfg, **{name: getattr(cfg, name)})

  def test_default_domains_file_falls_back_to_seed_csv(self):
    """没有校准 JSON 时必须回退到仓库内置 CSV，而不是指向不存在的路径。"""
    with tempfile.TemporaryDirectory() as td:
      root = Path(td)
      (root / "src" / "Import").mkdir(parents=True)
      seed = root / "src" / "Import" / "domains_list.csv"
      seed.write_text("domain\nexample.com\n", encoding="utf-8")
      cfg = C.CollectConfig(root=root)
      self.assertEqual(cfg.domains_file, seed)

  def test_default_domains_file_prefers_calibrated_json(self):
    with tempfile.TemporaryDirectory() as td:
      root = Path(td)
      (root / "src" / "Import").mkdir(parents=True)
      (root / "src" / "Import" / "domains_list.csv").write_text(
          "domain\nexample.com\n", encoding="utf-8")
      (root / "data").mkdir(parents=True)
      calibrated = root / "data" / "domains_list.json"
      calibrated.write_text('{"domains": []}', encoding="utf-8")
      cfg = C.CollectConfig(root=root)
      self.assertEqual(cfg.domains_file, calibrated)


class TestRecordedParamsMatchExecution(unittest.TestCase):
  """run_start 里记的必须是实际跑的。"""

  def test_concurrency_is_resolved_before_params_freeze(self):
    src = (REPO / "src" / "collect" / "collect_dns.py").read_text(
        encoding="utf-8")
    i_derive = src.index("recommend_concurrency")
    i_params = src.index('"concurrency": concurrency')
    i_create = src.index("RunContext.create")
    self.assertLess(i_derive, i_params,
                    "并发度必须在写 params 之前确定")
    self.assertLess(i_params, i_create,
                    "params 必须在创建 run 上下文之前定稿")

  def test_params_record_cli_retries_not_config_default(self):
    """配置默认 retries=1 与 CLI 默认可能不同，记录必须取实际值。"""
    args = build_parser().parse_args(["--retries", "7"])
    cfg = resolve_config(args)
    self.assertEqual(cfg.retries, 7)
    self.assertEqual(args.retries, 7)


class TestCoreHasNoRequiredThirdPartyImports(unittest.TestCase):
  """核心三层的**必需**依赖只有标准库。

  唯一的例外是 `ingest_cli` 里延迟导入的 `pymongo` —— 它只在真实入库
  （非 `--dry-run`）时才被 import，函数内部 import，模块顶层不引入。
  这个例外必须被显式列出，而不是靠"看起来像标准库"蒙混过去。
  """

  CORE_DIRS = ("collect", "calibrate", "ingest")
  # (相对路径, 允许的第三方包) —— 仅限函数内延迟导入的可选依赖
  ALLOWED = {("src/ingest/ingest_cli.py", "pymongo")}

  def _classify(self, path: Path) -> tuple[set[str], set[str]]:
    """返回 (顶层第三方导入, 函数内延迟导入的第三方)。"""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    stdlib = set(sys.stdlib_module_names)
    local = set(self.CORE_DIRS) | {"__future__"}
    deferred: set[str] = set()

    # 收集所有函数体内的 import 节点，它们属于延迟导入
    nested: set[int] = set()
    for node in ast.walk(tree):
      if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for sub in ast.walk(node):
          if isinstance(sub, (ast.Import, ast.ImportFrom)):
            nested.add(id(sub))

    def names_of(node: ast.AST) -> set[str]:
      out: set[str] = set()
      if isinstance(node, ast.Import):
        for alias in node.names:
          out.add(alias.name.split(".")[0])
      elif isinstance(node, ast.ImportFrom):
        if node.level == 0 and node.module:
          out.add(node.module.split(".")[0])
      return out - stdlib - local

    top: set[str] = set()
    for node in ast.walk(tree):
      if isinstance(node, (ast.Import, ast.ImportFrom)):
        found = names_of(node)
        if id(node) in nested:
          deferred |= found
        else:
          top |= found
    return top, deferred

  def test_no_required_third_party_imports(self):
    offenders: dict[str, list[str]] = {}
    for pkg in self.CORE_DIRS:
      for path in sorted((REPO / "src" / pkg).glob("*.py")):
        top, _deferred = self._classify(path)
        if top:
          offenders[str(path.relative_to(REPO))] = sorted(top)
    self.assertEqual(offenders, {},
                     f"核心层顶层引入了非标准库依赖: {offenders}")

  def test_deferred_imports_are_allowlisted(self):
    """延迟导入的第三方包只能在白名单里，防止依赖悄悄扩散。"""
    allowed_pairs = self.ALLOWED
    allowed_by_file: dict[str, set[str]] = {}
    for rel, pkg in allowed_pairs:
      allowed_by_file.setdefault(rel, set()).add(pkg)

    violations: list[str] = []
    for pkg in self.CORE_DIRS:
      for path in sorted((REPO / "src" / pkg).glob("*.py")):
        rel = str(path.relative_to(REPO))
        _top, deferred = self._classify(path)
        extra = deferred - allowed_by_file.get(rel, set())
        if extra:
          violations.append(f"{rel}: {sorted(extra)}")
    self.assertEqual(violations, [],
                     f"出现未登记的延迟导入依赖: {violations}")


class _FakePlan:
  """最小的采集计划替身（不联网）。"""

  class _Resolver:
    primary = "127.0.0.1"

  def __init__(self, idx: int) -> None:
    self.domain = f"d{idx}.example"
    self.qtype = "A"
    self.resolver = self._Resolver()

  def key(self) -> str:
    return f"{self.domain}|{self.qtype}"


class TestNonAsciiLabels(unittest.TestCase):
  """非 ASCII 标签不能被误判成"路径改写"。

  `dns_wire` 把名字解码成 str 时，非 ASCII 标签只能替换成 U+FFFD。
  这种名字与线上 qname 必然不等 —— 但那是我们表示能力的限制，
  不是中间盒改写的证据。若不显式标记，R3 会对所有 IDN 域名
  报 severity=high 的"存在路径改写迹象"。
  """

  def _message_with_non_ascii_qname(self):
    import struct

    from collect import dns_wire as W

    label = "bücher".encode("utf-8")
    qname = bytes([len(label)]) + label + b"\x03com\x00"
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    question = qname + struct.pack("!HH", 1, 1)
    answer = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
              + bytes([1, 2, 3, 4]))
    return W.parse_message(header + question + answer)

  def test_decoder_flags_non_ascii(self):
    msg = self._message_with_non_ascii_qname()
    self.assertTrue(msg.question[0].get("non_ascii_label"))
    self.assertTrue(msg.answers[0].non_ascii_label)

  def test_r3_does_not_fire_on_non_ascii(self):
    from collect import dns_probe, evidence

    msg = self._message_with_non_ascii_qname()
    name = msg.question[0]["name"]
    echo = dns_probe._check_echo(msg, 0x1234, name, 1)
    self.assertTrue(echo["non_ascii_label"])
    obs = evidence.Observation(
        run_id="r", observed_at="t", domain=name, qtype="A",
        resolver_ip="8.8.8.8", provider="G", region="Global",
        outcome="response", rcode=0, rcode_name="NOERROR", flags={},
        answers=[rr.as_dict() for rr in msg.answers], authority=[],
        echo=echo, attempts=1, total_ms=1.0)
    self.assertIsNone(evidence.rule_r3_echo_mismatch(obs))

  def test_ascii_echo_mismatch_still_fires(self):
    """标记只针对非 ASCII；真正的回显不一致必须继续报。"""
    from collect import evidence

    obs = evidence.Observation(
        run_id="r", observed_at="t", domain="a.test", qtype="A",
        resolver_ip="8.8.8.8", provider="G", region="Global",
        outcome="response", rcode=0, rcode_name="NOERROR", flags={},
        answers=[], authority=[],
        echo={"id_match": False, "name_match": False, "type_match": True,
              "non_ascii_label": False, "case_folded": False,
              "question_count": 1},
        attempts=1, total_ms=1.0)
    sig = evidence.rule_r3_echo_mismatch(obs)
    self.assertIsNotNone(sig)
    self.assertEqual(sig.severity, "high")


class TestBaselineFormats(unittest.TestCase):
  """两种基线格式都必须可加载，且键带 qtype。

  回归：`load_baseline()` 曾无条件用 `csv.DictReader` 解析，
  喂 calibrate 产出的 `baseline.json` 会抛 ValueError ——
  多解析器基准因此**没有任何消费方**，只有 8.8.8.8 单点快照参与判定。
  """

  def test_csv_baseline_keyed_by_qtype(self):
    import tempfile

    from collect.inventory import load_baseline

    with tempfile.TemporaryDirectory() as td:
      csv_path = Path(td) / "b.csv"
      csv_path.write_text(
          "Domain,DNS Server,IP Address,Type\n"
          "a.com,8.8.8.8,1.2.3.4,IPv4\n"
          "a.com,8.8.8.8,2001:db8::1,IPv6\n",
          encoding="utf-8")
      baseline, source = load_baseline(csv_path)
      self.assertIn("CorrectIPResult", source)
      entries = baseline["8.8.8.8"]
      self.assertEqual(entries[("a.com", "A")], {"1.2.3.4"})
      self.assertEqual(entries[("a.com", "AAAA")], {"2001:db8::1"})

  def test_json_baseline_loads(self):
    import json
    import tempfile

    from collect.inventory import load_baseline

    payload = {
        "schema": "calibration.baseline.v1",
        "resolvers": [{"ip": "8.8.8.8", "provider": "Google",
                       "region": "Global"}],
        "entries": {
            "a.com|A": {
                "domain": "a.com", "qtype": "A", "status": "consensus",
                "resolvers": {"8.8.8.8": {"ips": ["1.2.3.4"]}},
            },
            "b.com|A": {
                "domain": "b.com", "qtype": "A", "status": "unresolvable",
            },
        },
    }
    with tempfile.TemporaryDirectory() as td:
      json_path = Path(td) / "baseline.json"
      json_path.write_text(json.dumps(payload), encoding="utf-8")
      baseline, source = load_baseline(json_path)
      self.assertIn("calibration.baseline", source)
      self.assertEqual(baseline["8.8.8.8"][("a.com", "A")], {"1.2.3.4"})
      # 不可解析的条目不是可比答案，不应进入基线
      self.assertNotIn(("b.com", "A"), baseline["8.8.8.8"])

  def test_json_baseline_rejects_wrong_schema(self):
    import json
    import tempfile

    from collect.inventory import load_baseline

    with tempfile.TemporaryDirectory() as td:
      json_path = Path(td) / "baseline.json"
      json_path.write_text(json.dumps({"schema": "something.else"}),
                           encoding="utf-8")
      with self.assertRaises(ValueError):
        load_baseline(json_path)

  def test_project_baseline_json_is_usable(self):
    """仓库里真实存在的 data/baseline.json 必须能被消费。"""
    from collect.inventory import load_baseline

    path = REPO / "data" / "baseline.json"
    if not path.exists():
      self.skipTest("data/baseline.json 不存在（gitignored，属正常）")
    baseline, source = load_baseline(path)
    self.assertIn("calibration.baseline", source)
    self.assertGreaterEqual(len(baseline), 20,
                            "多解析器基准应覆盖 20+ 个解析器")


class TestResumeSemantics(unittest.TestCase):
  """断点语义必须是"可复现结论才跳过"，而不是"试过就跳过"。

  两条独立的错误都曾存在：
    1. 所有 outcome 都写入断点 —— 一次瞬时超时就让该单元永远不再采集；
    2. 断点键不含参数 —— 改 timeout/tcp_fallback 后仍错误跳过旧单元。
  """

  def test_transient_failure_is_not_skipped_forever(self):
    import tempfile

    from collect.scheduler import ProgressStore

    with tempfile.TemporaryDirectory() as td:
      store = ProgressStore(Path(td) / "p.sqlite")
      try:
        store.mark_done("a", "timeout")
        store.mark_done("b", "response")
        store.flush()
        self.assertFalse(store.is_done("a"),
                         "瞬态超时不应导致永久跳过")
        self.assertTrue(store.is_done("b"),
                        "拿到响应是真实结论，应跳过")
      finally:
        store.close()

  def test_key_includes_params_fingerprint(self):
    from collect.scheduler import ProgressStore, iter_plan

    from collect.inventory import Resolver

    resolver = Resolver(provider="X", region="Global",
                        ipv4="127.0.0.1", ipv6=None)
    base = {"qtypes": ["A"], "retries": 1, "use_0x20": True,
            "edns_buffer": 4096, "tcp_fallback": True}
    fp_fast = ProgressStore.fingerprint({**base, "timeout": 3.0})
    fp_slow = ProgressStore.fingerprint({**base, "timeout": 10.0})
    self.assertNotEqual(fp_fast, fp_slow,
                        "不同 timeout 必须得到不同指纹")
    self.assertNotEqual(
        next(iter_plan(["a.com"], ["A"], [resolver],
                       fingerprint=fp_fast)).key(),
        next(iter_plan(["a.com"], ["A"], [resolver],
                       fingerprint=fp_slow)).key())


class TestEvidenceUsesTcpAnswers(unittest.TestCase):
  """TCP 回退拿到的完整答案必须被后续判定使用。

  早期 R1/R2/R6/R7 一律用 UDP 的 `attempts[-1]`，TCP 已经取得的记录
  被丢弃 —— 与 R8 声称"已取得完整答案"自相矛盾。
  """

  def _obs(self, **kw):
    from collect import evidence

    base = dict(
        run_id="r", observed_at="2026-01-01T00:00:00Z", domain="x.test",
        qtype="A", resolver_ip="8.8.8.8", provider="G", region="Global",
        outcome="response", rcode=0, rcode_name="NOERROR", flags={},
        answers=[], authority=[], echo={}, attempts=1, total_ms=1.0,
        tcp_fallback={})
    base.update(kw)
    return evidence.Observation(**base)

  def test_effective_answers_prefer_tcp(self):
    tcp_answers = [{"name": "x.test", "type": "A", "ttl": 60,
                    "data": "9.9.9.9"}]
    obs = self._obs(
        flags={"tc": 1},
        answers=[{"name": "x.test", "type": "CNAME", "ttl": 60,
                  "data": "c.x.test"}],
        tcp_fallback={
            "triggered": True, "resolved": True,
            "result": {"outcome": "response",
                       "response": {"rcode": 0, "answers": tcp_answers}},
        })
    self.assertEqual(obs.answer_ips(), ["9.9.9.9"])
    self.assertEqual(obs.answer_source, "tcp")

  def test_tc_bit_alone_marks_truncation(self):
    """关闭 TCP 回退时 TC=1 仍是事实，不能因为 tcp_fallback 为空就忽略。"""
    obs = self._obs(flags={"tc": 1}, tcp_fallback={})
    self.assertTrue(obs.truncated)

  def test_r1_ignores_other_family(self):
    """IPv4 基线不能用来判 AAAA 答案，否则每条 AAAA 都"完全不相交"。"""
    from collect import evidence

    obs = self._obs(
        qtype="AAAA",
        answers=[{"name": "x.test", "type": "AAAA", "ttl": 60,
                  "data": "2606:2800:220:1:248:1893:25c8:1946"}])
    signal = evidence.rule_r1_answer_divergence(
        obs, {"x.test": {"93.184.216.34"}}, baseline_source="test")
    self.assertIsNone(signal, "不同地址族不应触发 R1")


class TestAsyncEngineMemoryIsBounded(unittest.TestCase):
  """峰值内存必须随并发度增长，而不是随计划总量增长。

  早期实现把所有计划一次性 `ensure_future`：实测 20 万个待执行 task
  占 233 MiB，而一份全量计划是 70 万单元 —— 约 800 MiB 纯 task 开销，
  完全违背了"内存与并发解耦"的设计声明。
  """

  def _run(self, n_plans: int, concurrency: int) -> float:
    """返回采样期间的内存增量（MiB）。"""

    async def scenario() -> float:
      plans = (_FakePlan(i) for i in range(n_plans))
      seen = 0

      def on_result(*_args) -> None:
        nonlocal seen
        seen += 1

      tracemalloc.start()
      try:
        base = tracemalloc.get_traced_memory()[0]
        task = asyncio.ensure_future(
            dns_probe_async.collect_async(
                plans, on_result, concurrency=concurrency,
                timeout=0.0001, retries=0))
        await asyncio.sleep(0.05)
        peak = tracemalloc.get_traced_memory()[1]
        task.cancel()
        try:
          await task
        except BaseException:  # noqa: BLE001 - 取消即可
          pass
        return (peak - base) / (1024 * 1024)
      finally:
        tracemalloc.stop()

    return asyncio.run(scenario())

  def test_memory_independent_of_plan_size(self):
    small = self._run(2_000, concurrency=8)
    large = self._run(50_000, concurrency=8)
    # 计划数放大 25 倍，内存不应跟着放大。留 8 MiB 的宽松余量。
    self.assertLess(large - small, 8.0,
                    f"计划数增长导致内存暴涨: {small:.2f} -> {large:.2f} MiB")

  def test_engine_processes_every_plan_once(self):
    async def scenario() -> list[str]:
      done: list[str] = []

      def on_result(plan, _probe, _error) -> None:
        done.append(plan.key())

      await dns_probe_async.collect_async(
          (_FakePlan(i) for i in range(60)), on_result,
          concurrency=4, timeout=0.0001, retries=0)
      return done

    done = asyncio.run(scenario())
    # 每次探测都会以 timeout 结束，但每个计划必须恰好被回调一次。
    self.assertEqual(len(done), 60)
    self.assertEqual(len(set(done)), 60)


if __name__ == "__main__":
  unittest.main(verbosity=2)
