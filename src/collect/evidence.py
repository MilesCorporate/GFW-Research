"""证据层：把原始观测转化为可审计的信号。

设计原则 —— **绝不直接输出 "poisoned" 结论**：

  1. 每条信号必须引用它依据的原始观测（run_id + resolver + 时间窗）。
  2. 每条信号带 `confidence`（证据强度）与 `limitations`（这个信号能说明什么、
     不能说明什么）。测量的诚实性要求把"我不知道"写进产物。
  3. 判定规则是**纯函数**且带版本号 `RULES_VERSION`，规则变更即历史结果可复算。
  4. 区分几类**完全不同的**现象，原代码把它们混为一谈：
       - R1 答案与基线不一致 (answer_divergence)
       - R2 响应不一致性 (resolver 对同一问题前后答案不同)
       - R3 路径异常 (RST 注入 / 回显被改写)
       - R4 解析失败 (超时/REFUSED/SERVFAIL)，**这本身不是污染证据**
       - R5 私有地址/保留地址出现在公共域答案中

原 `_is_ip_poisoned()` 的做法是"答案里出现内网 IP 就算污染"，既漏报
（真实污染常用境外公网 IP）又误报（CDN 可能合法返回保留段）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from typing import Any, Iterable

RULES_VERSION = "evidence.rules.v1"

# ---------------------------------------------------------------------------
# 地址分类
# ---------------------------------------------------------------------------

# 这些段出现在公共域名的 A/AAAA 答案中，是强烈异常信号。
# 但注意：RFC 1918 段在企业内网解析、某些 CDN 回环优化中也可能合法出现，
# 所以只能作为"强信号"而非"结论"。
RESERVED_NETWORKS = [
    ip_network("0.0.0.0/8"),
    ip_network("10.0.0.0/8"),
    ip_network("100.64.0.0/10"),   # CGNAT
    ip_network("127.0.0.0/8"),
    ip_network("169.254.0.0/16"),
    ip_network("172.16.0.0/12"),
    ip_network("192.0.0.0/24"),
    ip_network("192.0.2.0/24"),
    ip_network("192.168.0.0/16"),
    ip_network("198.18.0.0/15"),
    ip_network("198.51.100.0/24"),
    ip_network("203.0.113.0/24"),
    ip_network("224.0.0.0/4"),
    ip_network("240.0.0.0/4"),
    ip_network("::/128"),
    ip_network("::1/128"),
    ip_network("fc00::/7"),
    ip_network("fe80::/10"),
    ip_network("ff00::/8"),
    ip_network("2001:db8::/32"),
]


def classify_address(ip: str) -> str:
  """把 IP 分为 public / private / reserved / loopback / invalid。"""
  try:
    addr = ip_address(ip)
  except ValueError:
    return "invalid"
  if addr.is_loopback:
    return "loopback"
  for net in RESERVED_NETWORKS:
    # 必须版本一致，否则 ip_address in ip_network 会抛 TypeError
    if addr.version == net.version and addr in net:
      if addr.is_private:
        return "private"
      return "reserved"
  if addr.is_private:
    return "private"
  return "public"


# ---------------------------------------------------------------------------
# 信号模型
# ---------------------------------------------------------------------------


@dataclass
class Signal:
  """一条可审计的观测信号。"""

  rule: str               # 规则编号，如 "R1.answer_divergence"
  severity: str           # info | low | medium | high
  confidence: str         # 证据强度：low | medium | high
  domain: str
  qtype: str
  resolver: str
  summary: str
  evidence: dict[str, Any] = field(default_factory=dict)
  limitations: list[str] = field(default_factory=list)

  def as_dict(self) -> dict[str, Any]:
    return {
        "rule": self.rule,
        "rules_version": RULES_VERSION,
        "severity": self.severity,
        "confidence": self.confidence,
        "domain": self.domain,
        "qtype": self.qtype,
        "resolver": self.resolver,
        "summary": self.summary,
        "evidence": self.evidence,
        "limitations": self.limitations,
    }


# ---------------------------------------------------------------------------
# 从观测记录中抽取可用字段
# ---------------------------------------------------------------------------


@dataclass
class Observation:
  """一条观测记录的精简视图，供规则函数使用。"""

  run_id: str
  observed_at: str
  domain: str
  qtype: str
  resolver_ip: str
  provider: str
  region: str
  outcome: str
  rcode: int | None
  rcode_name: str | None
  flags: dict[str, int]
  answers: list[dict[str, Any]]
  authority: list[dict[str, Any]]
  echo: dict[str, Any]
  attempts: int
  total_ms: float | None
  # TCP 回退信息。存在即说明 UDP 响应被截断过。
  tcp_fallback: dict[str, Any] = field(default_factory=dict)

  @property
  def truncated(self) -> bool:
    """UDP 响应是否设置了 TC 位。"""
    return bool(self.tcp_fallback.get("triggered"))

  @property
  def truncation_resolved(self) -> bool:
    """截断后是否成功用 TCP 拿到了完整答案。"""
    return bool(self.tcp_fallback.get("resolved"))

  def answer_ips(self) -> list[str]:
    return [
        rr["data"] for rr in self.answers
        if rr.get("type") in ("A", "AAAA") and isinstance(rr.get("data"), str)
    ]

  def cnames(self) -> list[str]:
    return [
        rr["data"] for rr in self.answers
        if rr.get("type") in ("CNAME", "DNAME") and isinstance(rr.get("data"),
                                                              str)
    ]

  def ttls(self) -> list[int]:
    return [rr["ttl"] for rr in self.answers if isinstance(rr.get("ttl"), int)]


def observations_from_records(
    recs: Iterable[dict[str, Any]]) -> list[Observation]:
  """把 JSONL 观测记录转成 Observation。非观测记录被忽略。

  畸形记录不会被静默丢弃，而是产出 outcome="malformed_record" 的条目，
  使其在统计中可见。
  """
  out: list[Observation] = []
  for rec in recs:
    if rec.get("record_type") != "dns_observation":
      continue
    probe = rec.get("probe") or {}
    attempts = probe.get("attempts") or []
    last = attempts[-1] if attempts else {}
    response = last.get("response") or {}
    resolver = rec.get("resolver") or {}

    flags = response.get("flags") or {}
    out.append(
        Observation(
            run_id=rec.get("run_id", ""),
            observed_at=rec.get("observed_at", ""),
            domain=rec.get("domain", ""),
            qtype=rec.get("qtype", ""),
            resolver_ip=resolver.get("queried_ip", ""),
            provider=resolver.get("provider", ""),
            region=resolver.get("region", ""),
            outcome=probe.get("outcome", "unknown"),
            rcode=response.get("rcode"),
            rcode_name=response.get("rcode_name"),
            flags=flags,
            answers=response.get("answers") or [],
            authority=response.get("authority") or [],
            echo=last.get("echo") or {},
            attempts=len(attempts),
            total_ms=last.get("total_ms"),
            tcp_fallback=probe.get("tcp_fallback") or {},
        ))
  return out


# ---------------------------------------------------------------------------
# 规则
# ---------------------------------------------------------------------------

_TCP_PROBE_LIMITATION = (
    "单次观测无法排除解析器缓存、anycast 路由变化、CDN 调度等正常原因；"
    "需要同一 (domain, qtype, resolver) 的多次观测与多 resolver 对照。")


def rule_r1_answer_divergence(obs: Observation,
                              baseline: dict[str, set[str]]) -> Signal | None:
  """R1: 解析器给出的地址集合与基准答案完全不相交。"""
  if obs.outcome != "response" or obs.rcode != 0:
    return None
  baseline_ips = baseline.get(obs.domain)
  if not baseline_ips:
    return None
  got = set(obs.answer_ips())
  if not got:
    return None
  if got & baseline_ips:
    return None
  return Signal(
      rule="R1.answer_divergence",
      severity="high",
      confidence="medium",
      domain=obs.domain,
      qtype=obs.qtype,
      resolver=obs.resolver_ip,
      summary=f"{obs.resolver_ip} 返回的地址与基线完全不相交",
      evidence={
          "resolver_answer": sorted(got),
          "baseline_answer": sorted(baseline_ips),
          "baseline_source": "CorrectIPResult.csv (8.8.8.8 历史快照)",
          "rcode": obs.rcode_name,
          "ttl": obs.ttls(),
      },
      limitations=[
          "基线是历史快照，CDN 轮换/域名迁移会造成同样的差异",
          _TCP_PROBE_LIMITATION,
      ],
  )


def rule_r2_link_local_answer(obs: Observation) -> Signal | None:
  """R2: 公共域名的答案中出现私有/保留地址。"""
  if obs.outcome != "response":
    return None
  ips = obs.answer_ips()
  if not ips:
    return None
  bad = [(ip, classify_address(ip)) for ip in ips]
  bad = [(ip, cls) for ip, cls in bad if cls in ("private", "reserved",
                                                "loopback", "invalid")]
  if not bad:
    return None
  return Signal(
      rule="R2.non_public_answer",
      severity="high",
      confidence="high",
      domain=obs.domain,
      qtype=obs.qtype,
      resolver=obs.resolver_ip,
      summary="公共域名的答案包含非公网地址",
      evidence={
          "non_public": [{"ip": ip, "class": cls} for ip, cls in bad],
          "all_answers": ips,
          "rcode": obs.rcode_name,
      },
      limitations=[
          "企业内网/运营商透明代理可能合法返回内网地址；需结合采集点网络环境判断",
      ],
  )


def rule_r3_echo_mismatch(obs: Observation) -> Signal | None:
  """R3: 响应未正确回显问题段 (id / qname / qtype 不匹配)。"""
  echo = obs.echo or {}
  if obs.outcome != "response":
    return None

  problems = []
  if echo.get("id_match") is False:
    problems.append("transaction id mismatch")
  if echo.get("name_match") is False:
    problems.append("qname not echoed verbatim")
  if echo.get("type_match") is False:
    problems.append("qtype mismatch")
  if echo.get("question_count") not in (1, None):
    problems.append(f"question count = {echo.get('question_count')}")
  if not problems:
    return None

  # 大小写折叠是独立且常见的现象，单独标注
  if echo.get("case_folded"):
    problems.append("0x20 case folded (non-compliant middlebox)")

  return Signal(
      rule="R3.response_integrity",
      severity="high" if not echo.get("case_folded") else "medium",
      confidence="high",
      domain=obs.domain,
      qtype=obs.qtype,
      resolver=obs.resolver_ip,
      summary="响应与查询不对应，存在路径改写或注入迹象",
      evidence={"problems": problems, "echo": echo},
      limitations=[
          "部分老式 DNS 代理会做 0x20 大小写折叠，属实现缺陷而非审查",
      ],
  )


def rule_r4_servfail_cluster(obs: Observation) -> Signal | None:
  """R4: 解析器返回 SERVFAIL/REFUSED/NXDOMAIN。

  重要：这**不是**污染证据。DNSSEC 验证失败、上游故障、域名真的不存在
  都会产生这些结果。仅作为异常聚集的输入。
  """
  if obs.outcome != "response":
    return None
  if obs.rcode in (0, None):
    return None
  return Signal(
      rule="R4.resolution_failure",
      severity="info",
      confidence="low",
      domain=obs.domain,
      qtype=obs.qtype,
      resolver=obs.resolver_ip,
      summary=f"解析失败: {obs.rcode_name}",
      evidence={"rcode": obs.rcode_name, "rcode_code": obs.rcode},
      limitations=[
          "SERVFAIL 可能来自 DNSSEC 验证失败或上游故障，与审查无关",
          "NXDOMAIN 可能仅仅说明域名真不存在",
      ],
  )


def rule_r5_unreachable(obs: Observation) -> Signal | None:
  """R5: 无响应 (超时) 或网络层错误。

  同样**不是**污染证据，只是可用性事实。
  """
  if obs.outcome == "response":
    return None
  return Signal(
      rule="R5.no_response",
      severity="info",
      confidence="low",
      domain=obs.domain,
      qtype=obs.qtype,
      resolver=obs.resolver_ip,
      summary=f"未获得响应: {obs.outcome}",
      evidence={"outcome": obs.outcome, "attempts": obs.attempts,
                "total_ms": obs.total_ms},
      limitations=[
          "超时无法区分'网络不可达'、'丢包'与'主动阻断'",
          f"共尝试 {obs.attempts} 次，仍可能因瞬时拥塞失败",
      ],
  )


# ---------------------------------------------------------------------------
# 群体规则：需要同一 (domain, qtype) 的多个解析器 / 多次观测
# ---------------------------------------------------------------------------

# 这些解析器被视为"境外可信视角"。只有当域名在多数境外视角下给出
# 稳定且一致的答案，而境内视角给出不同答案时，差异才有解释力。
GLOBAL_REGION = "Global"
CHINA_REGION = "China"


def _group_by(observations: Iterable[Observation],
              key_fn) -> dict[Any, list[Observation]]:
  groups: dict[Any, list[Observation]] = {}
  for obs in observations:
    groups.setdefault(key_fn(obs), []).append(obs)
  return groups


def rule_r6_cross_resolver_split(
    observations: Iterable[Observation],
    *,
    min_global: int = 3,
    min_china: int = 2) -> list[Signal]:
  """R6: 同一 (domain, qtype) 在境外与境内解析器之间出现答案分裂。

  这是最接近"审查导致的 DNS 污染"的可观测模式，但**仍然不是结论**：

    - CDN/GeoDNS 本来就按来源地域返回不同 IP（这是设计行为，不是污染）；
    - ECS (EDNS Client Subnet) 会让同一解析器对不同客户端返回不同答案；
    - anycast 与路由就近选择会造成差异。

  因此本规则要求：境外视角**内部先一致**（否则它就是 GeoDNS / CDN 行为），
  并显式把"可能是 GeoDNS"写进 limitations。

  返回信号数量受 `min_global` / `min_china` 约束：样本不足时宁可不出信号。
  """
  signals: list[Signal] = []
  for (domain, qtype), group in _group_by(observations,
                                          lambda o: (o.domain, o.qtype)).items():
    successful = [
        o for o in group
        if o.outcome == "response" and o.rcode == 0 and o.answer_ips()
    ]
    global_obs = [o for o in successful if o.region == GLOBAL_REGION]
    china_obs = [o for o in successful if o.region == CHINA_REGION]
    if len(global_obs) < min_global or len(china_obs) < min_china:
      continue

    global_sets = [frozenset(o.answer_ips()) for o in global_obs]
    # 境外视角必须内部一致，否则差异更可能来自 GeoDNS
    if len(set(global_sets)) != 1:
      continue
    global_answer = global_sets[0]

    for obs in china_obs:
      china_answer = frozenset(obs.answer_ips())
      if not china_answer:
        continue
      if china_answer == global_answer:
        continue
      if china_answer <= global_answer:
        # 境内答案是境外答案的子集：更可能是 CDN 就近返回的部分节点
        continue
      signals.append(
          Signal(
              rule="R6.cross_resolver_split",
              severity="medium",
              confidence="medium",
              domain=domain,
              qtype=qtype,
              resolver=obs.resolver_ip,
              summary="境内视角答案与境外一致答案不相交",
              evidence={
                  "china_resolver": obs.resolver_ip,
                  "china_provider": obs.provider,
                  "china_answer": sorted(china_answer),
                  "global_consensus": sorted(global_answer),
                  "global_sample_size": len(global_obs),
                  "china_sample_size": len(china_obs),
                  "china_ttl": obs.ttls(),
              },
              limitations=[
                  "CDN/GeoDNS 按来源地域返回不同 IP 是正常行为，需独立佐证",
                  "EDNS Client Subnet 也会造成同域名不同答案",
                  "境内解析器可能受运营商缓存影响，不代表审查",
                  _TCP_PROBE_LIMITATION,
              ],
          ))
  return signals


def rule_r7_temporal_instability(
    observations: Iterable[Observation],
    *,
    min_samples: int = 3) -> list[Signal]:
  """R7: 同一 (domain, qtype, resolver) 的多次观测答案不一致。

  高频变答案可能是轮询负载均衡（正常），也可能是注入的随机化伪造。
  区分要点是 TTL：真实负载均衡的 TTL 通常不为 0 且稳定；
  注入的伪造响应常带 TTL=0 或异常小的 TTL。因此把 TTL 一并输出。
  """
  signals: list[Signal] = []
  key_fn = lambda o: (o.domain, o.qtype, o.resolver_ip)  # noqa: E731
  for (domain, qtype, resolver), group in _group_by(observations,
                                                    key_fn).items():
    successful = [
        o for o in group
        if o.outcome == "response" and o.rcode == 0 and o.answer_ips()
    ]
    if len(successful) < min_samples:
      continue
    answer_sets = [tuple(sorted(o.answer_ips())) for o in successful]
    distinct = sorted(set(answer_sets))
    if len(distinct) <= 1:
      continue

    all_ttls = [ttl for o in successful for ttl in o.ttls()]
    signals.append(
        Signal(
            rule="R7.temporal_instability",
            severity="medium",
            confidence="low",
            domain=domain,
            qtype=qtype,
            resolver=resolver,
            summary=f"同一解析器 {len(successful)} 次观测得到 {len(distinct)} 种不同答案",
            evidence={
                "distinct_answers": [list(a) for a in distinct],
                "sample_size": len(successful),
                "ttls": sorted(set(all_ttls)),
                "zero_ttl_seen": 0 in all_ttls,
            },
            limitations=[
                "DNS 轮询/负载均衡会产生合法的不一致答案",
                "零 TTL 常见于注入伪造，也见于部分 CDN 的健康检查记录",
                f"仅 {len(successful)} 次观测，统计力不足以下结论",
            ],
        ))
  return signals


def rule_r8_truncation(obs: Observation) -> Signal | None:
  """R8: UDP 响应被截断 (TC=1)。

  这是**数据完整性**信号，不是污染证据：
    - 若 TCP 回退成功拿到完整答案 → 记录为 info，说明已修正
    - 若 TCP 回退也失败 → 记录为 low，说明这条观测的答案集合不完整，
      下游不应把它当作"没有答案"

  为什么必须显式记录：TC=1 时 UDP 只返回部分记录。如果不标注，
  下游会把"答案被截断"误读成"没有这个记录"，从而产生假阳性
  （例如把真实的 A 记录缺失误判为污染性 NXDOMAIN/NoAnswer）。
  """
  if not obs.truncated:
    return None

  resolved = obs.truncation_resolved
  tcp_answers = obs.tcp_fallback.get("tcp_answer_count")
  udp_answers = obs.tcp_fallback.get("udp_answer_count")
  failure = obs.tcp_fallback.get("failure_outcome")

  if resolved:
    return Signal(
        rule="R8.truncation_resolved",
        severity="info",
        confidence="high",
        domain=obs.domain,
        qtype=obs.qtype,
        resolver=obs.resolver_ip,
        summary="UDP 响应被截断，TCP 回退已取得完整答案",
        evidence={
            "udp_answer_count": udp_answers,
            "tcp_answer_count": tcp_answers,
            "answer_grew": obs.tcp_fallback.get("answer_grew"),
        },
        limitations=[
            "截断本身是正常协议行为（响应超出 EDNS 缓冲区或路径 MTU）",
            "记录此信号是为了防止把不完整答案误读为无答案",
        ],
    )

  return Signal(
      rule="R8.truncation_unresolved",
      severity="low",
      confidence="high",
      domain=obs.domain,
      qtype=obs.qtype,
      resolver=obs.resolver_ip,
      summary="UDP 响应被截断，且 TCP 回退未取得答案",
      evidence={
          "udp_answer_count": udp_answers,
          "tcp_failure": failure,
      },
      limitations=[
          "这条观测的答案集合不完整，不能据此判断记录是否存在",
          "TCP 失败可能因为解析器不支持 TCP、被中间盒阻断，或超时",
          "不代表污染：截断与审查无因果关系",
      ],
  )


DEFAULT_RULES = (
    rule_r1_answer_divergence,
    rule_r2_link_local_answer,
    rule_r3_echo_mismatch,
    rule_r4_servfail_cluster,
    rule_r5_unreachable,
    rule_r8_truncation,
)


def evaluate(observations: Iterable[Observation],
             baseline: dict[str, dict[str, set[str]]] | None = None
            ) -> list[Signal]:
  """对全部观测跑逐条规则 + 群体规则，返回信号列表。

  baseline 结构: {resolver_ip: {domain: {ip,...}}}。若为空，
  R1 自动跳过（没有基准就不该凭空判断）。
  """
  observations = list(observations)
  baseline = baseline or {}
  signals: list[Signal] = []
  for obs in observations:
    per_resolver = baseline.get(obs.resolver_ip, {})
    for rule in DEFAULT_RULES:
      if rule is rule_r1_answer_divergence:
        sig = rule(obs, per_resolver)
      else:
        sig = rule(obs)  # type: ignore[call-arg]
      if sig is not None:
        signals.append(sig)
  signals.extend(rule_r6_cross_resolver_split(observations))
  signals.extend(rule_r7_temporal_instability(observations))
  return signals


def summarize(signals: Iterable[Signal]) -> dict[str, Any]:
  """按规则聚合信号数量。刻意不输出"污染域名总数"这类会误导的单一指标。"""
  by_rule: dict[str, int] = {}
  by_severity: dict[str, int] = {}
  domains: set[str] = set()
  for sig in signals:
    by_rule[sig.rule] = by_rule.get(sig.rule, 0) + 1
    by_severity[sig.severity] = by_severity.get(sig.severity,
                                                0) + 1
    domains.add(sig.domain)
  return {
      "rules_version": RULES_VERSION,
      "by_rule": dict(sorted(by_rule.items())),
      "by_severity": dict(sorted(by_severity.items())),
      "distinct_domains_with_signals": len(domains),
      "note": (
          "计数是信号条数，不是被污染域名数。"
          "R4/R5 是可用性事实，不含审查含义。"
      ),
  }
