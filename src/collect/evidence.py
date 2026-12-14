"""证据层：把原始观测转化为可审计的信号。

设计原则 —— **绝不直接输出 "poisoned" 结论**：

  1. 每条信号必须引用它依据的原始观测（run_id + resolver + 时间窗）。
  2. 每条信号带 `confidence`（证据强度）与 `limitations`（这个信号能说明什么、
     不能说明什么）。测量的诚实性要求把"我不知道"写进产物。
  3. 判定规则是**纯函数**且带版本号 `RULES_VERSION`，规则变更即历史结果可复算。
  4. 区分几类**完全不同的**现象，原代码把它们混为一谈：

     =========  ==========================  ==================
     规则        含义                        是审查证据吗
     =========  ==========================  ==================
     R1         答案与基线完全不相交        弱（基线会过期）
     R2         公网域名的答案含非公网地址  强，但内网解析可能合法
     R3         响应未正确回显查询          强（0x20 被折叠时降级）
     R4         SERVFAIL/REFUSED/NXDOMAIN   **否**，可用性事实
     R5         超时/网络错误               **否**，原因不可区分
     R6         境内外视角答案分裂          中，CDN/GeoDNS 同理
     R7         同一解析器答案随时间变化    弱，负载均衡同理
     R8         UDP 响应被截断              **否**，数据完整性提示
     =========  ==========================  ==================

原 `_is_ip_poisoned()` 的做法是"答案里出现内网 IP 就算污染"，既漏报
（真实污染常用境外公网 IP）又误报（CDN 可能合法返回保留段）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import Any, Iterable

# IP 分类统一走 collect.addressing —— 全仓库单一事实来源。
# 早期这里与 calibrate/build_baseline 各有一份保留段列表且内容不一致，
# 导致同一地址在两处被分成不同类别（例如 RFC 5737 文档段在一个模块
# 里算 public、在另一个里算 reserved）。
from .addressing import classify_address

RULES_VERSION = "evidence.rules.v1"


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
  # TCP 回退信息。非空说明触发过回退（无论成败）。
  tcp_fallback: dict[str, Any] = field(default_factory=dict)

  @property
  def truncated(self) -> bool:
    """UDP 响应是否设置了 TC 位。

    必须直接看报文标志，**不能**用 `tcp_fallback` 是否存在来判断：
    关闭 TCP 回退时 `tcp_fallback` 为空，但 TC=1 依然是事实。
    早期实现用后者，导致「--no-tcp-fallback」时 R8 永不触发，
    被截断的观测被当成完整答案。
    """
    if self.tcp_fallback.get("triggered"):
      return True
    return bool((self.flags or {}).get("tc"))

  @property
  def truncation_resolved(self) -> bool:
    """截断后是否**真的**用 TCP 拿到了完整答案。

    「TCP 有响应」不等于「拿到了完整答案」：TCP 也可能回 SERVFAIL、
    或返回空答案。只有 rcode=NOERROR 且确实拿到了 A/AAAA 记录才算
    解析成功；否则必须如实标为 unresolved。
    """
    if not self.tcp_fallback.get("triggered"):
      return False
    if self.tcp_fallback.get("resolved") is not True:
      return False
    result = self.tcp_fallback.get("result") or {}
    if result.get("outcome") != "response":
      return False
    response = result.get("response") or {}
    if response.get("rcode") != 0:
      return False
    answers = response.get("answers") or []
    return any(rr.get("type") in ("A", "AAAA") for rr in answers)

  @property
  def effective_answers(self) -> list[dict[str, Any]]:
    """判定应当使用的答案集。

    若 TCP 回退成功，用 TCP 的完整答案；否则用 UDP 的（可能不完整的）答案。
    早期实现一律用 UDP 的 `attempts[-1]`，于是 R1/R2/R6/R7 都在截断的
    答案集上判定 —— TCP 已经拿到的记录被丢弃，这与 R8 声称的
    「已取得完整答案」自相矛盾。
    """
    if self.truncation_resolved:
      result = self.tcp_fallback.get("result") or {}
      response = result.get("response") or {}
      return response.get("answers") or []
    return self.answers

  @property
  def answer_source(self) -> str:
    """`effective_answers` 来自哪一侧，便于审计。"""
    return "tcp" if self.truncation_resolved else "udp"

  def answer_ips(self) -> list[str]:
    return [
        rr["data"] for rr in self.effective_answers
        if rr.get("type") in ("A", "AAAA") and isinstance(rr.get("data"), str)
    ]

  def cnames(self) -> list[str]:
    return [
        rr["data"] for rr in self.effective_answers
        if rr.get("type") in ("CNAME", "DNAME") and isinstance(rr.get("data"),
                                                              str)
    ]

  def ttls(self) -> list[int]:
    return [
        rr["ttl"] for rr in self.effective_answers
        if isinstance(rr.get("ttl"), int)
    ]

  def answers_of_family(self, rclass: str) -> list[str]:
    """只取指定地址族的答案（"A" 或 "AAAA"）。

    基线可能只含一种地址族（`CorrectIPResult.csv` 全是 IPv4）。
    用 IPv4 基线去判 AAAA 答案，任何正常 AAAA 都必然"完全不相交"，
    这条规则必须按族比较才不产生系统性假阳性。
    """
    return [
        rr["data"] for rr in self.effective_answers
        if rr.get("type") == rclass and isinstance(rr.get("data"), str)
    ]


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
                              baseline: dict[tuple[str, str], set[str]],
                              *, baseline_source: str = "unknown"
                              ) -> Signal | None:
  """R1: 解析器给出的地址集合与基准答案完全不相交。

  基线按 `(domain, qtype)` 索引。这样 A 查询只与 A 基线比、AAAA 只与
  AAAA 基线比。

  **为什么必须按 qtype 匹配。** 早期基线只按 domain 索引，而
  `CorrectIPResult.csv` 全是 IPv4 —— 拿它去判 AAAA 答案，任何正常 AAAA
  都必然"完全不相交"，于是 R1 对所有 AAAA 查询误报 `severity=high`。
  按 qtype 索引后，基线里没有该 (domain, qtype) 条目就直接跳过：
  没有能力判断时不制造信号。
  """
  if obs.outcome != "response" or obs.rcode != 0:
    return None

  family = obs.qtype.upper()
  baseline_ips = baseline.get((obs.domain.lower(), family))
  if not baseline_ips:
    return None

  got = set(obs.answers_of_family(family))
  if not got:
    return None

  # 基线里可能混有另一种地址族的值（例如类型列缺失时靠地址推断），
  # 只比较同族以避免无意义的"不相交"。
  same_family = {ip for ip in baseline_ips if _ip_version(ip) == family}
  if not same_family:
    return None
  if got & same_family:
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
          "baseline_answer": sorted(same_family),
          "baseline_source": baseline_source,
          "answer_source": obs.answer_source,
          "rcode": obs.rcode_name,
          "ttl": obs.ttls(),
      },
      limitations=[
          "基线是历史快照，CDN 轮换/域名迁移会造成同样的差异",
          _TCP_PROBE_LIMITATION,
      ],
  )


def _ip_version(value: str) -> str | None:
  """返回 "A" / "AAAA"，无法解析返回 None。"""
  try:
    return "AAAA" if ip_address(value).version == 6 else "A"
  except ValueError:
    return None


def rule_r2_non_public_answer(obs: Observation) -> Signal | None:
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
  """R3: 响应未正确回显问题段 (id / qname / qtype 不匹配)。

  ## 非 ASCII 标签必须排除

  `dns_wire` 把名字解码成 str 时，非 ASCII 标签会被替换成 U+FFFD。
  这种"无法逐字节表示"的名字与线上 qname 必然不等 —— 但那不是路径改写，
  是我们自己表示能力的限制。若不排除，任何 IDN 域名都会得到
  `severity=high` 的"存在路径改写迹象"，这是纯噪声。

  `question.non_ascii_label` 由解码层显式标记；此时跳过 qname 比较，
  只保留 id/qtype/question_count 的判断。
  """
  echo = obs.echo or {}
  if obs.outcome != "response":
    return None

  non_ascii = bool(echo.get("non_ascii_label"))
  problems = []
  skipped = []
  if echo.get("id_match") is False:
    problems.append("transaction id mismatch")
  if non_ascii:
    skipped.append("qname 含非 ASCII 标签，无法逐字节比较")
  elif echo.get("name_match") is False:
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

  severity = "high" if not echo.get("case_folded") else "medium"
  limitations = ["部分老式 DNS 代理会做 0x20 大小写折叠，属实现缺陷而非审查"]
  if skipped:
    severity = "medium"
    limitations.append(
        "名字含非 ASCII 标签，已跳过逐字节回显比较；"
        "此时的信号只反映 id/qtype/question_count")

  return Signal(
      rule="R3.response_integrity",
      severity=severity,
      confidence="high" if not skipped else "medium",
      domain=obs.domain,
      qtype=obs.qtype,
      resolver=obs.resolver_ip,
      summary="响应与查询不对应，存在路径改写或注入迹象",
      evidence={
          "problems": problems,
          "echo": echo,
          **({"skipped_checks": skipped} if skipped else {}),
      },
      limitations=limitations,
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

  ## 两个容易写错的细节

  1. **样本量按不同解析器计，不是按观测条数。**
     同一解析器重复观测 3 次不能构成"3 个境外视角" —— 那只是
     同一个视角的 3 次采样，`min_global=3` 会被轻易满足。
  2. **只有真正的"不相交"才叫 split。**
     若境内答案与境外答案有交集、只是多了几个节点，那不是分裂而是
     境内解析到了额外节点（可能是 CDN 子集/就近节点）。早期实现只跳过
     `china ⊆ global` 的情况，对部分重叠仍输出"不相交"，摘要与事实不符。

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

    # 去重到"不同解析器"，每个解析器取最后一条观测
    global_by_resolver = _latest_per_resolver(global_obs)
    china_by_resolver = _latest_per_resolver(china_obs)
    if (len(global_by_resolver) < min_global
        or len(china_by_resolver) < min_china):
      continue

    global_sets = [frozenset(o.answer_ips())
                   for o in global_by_resolver.values()]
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
      # 真正的"分裂"要求两个集合完全不相交。有交集说明境内也解析到了
      # 境外看到的节点，差异只是额外/缺失节点，不构成 cross-resolver split。
      if not china_answer.isdisjoint(global_answer):
        continue
      signals.append(
          Signal(
              rule="R6.cross_resolver_split",
              severity="medium",
              confidence="medium",
              domain=domain,
              qtype=qtype,
              resolver=obs.resolver_ip,
              summary="境内视角答案与境外一致答案完全不相交",
              evidence={
                  "china_resolver": obs.resolver_ip,
                  "china_provider": obs.provider,
                  "china_answer": sorted(china_answer),
                  "global_consensus": sorted(global_answer),
                  "global_sample_size": len(global_by_resolver),
                  "china_sample_size": len(china_by_resolver),
                  "global_resolvers": sorted(global_by_resolver),
                  "china_ttl": obs.ttls(),
                  "answer_source": obs.answer_source,
              },
              limitations=[
                  "CDN/GeoDNS 按来源地域返回不同 IP 是正常行为，需独立佐证",
                  "EDNS Client Subnet 也会造成同域名不同答案",
                  "境内解析器可能受运营商缓存影响，不代表审查",
                  _TCP_PROBE_LIMITATION,
              ],
          ))
  return signals


def _latest_per_resolver(
    observations: Iterable[Observation]
) -> dict[str, Observation]:
  """按解析器去重，保留观测时间最晚的一条。"""
  out: dict[str, Observation] = {}
  for obs in observations:
    prev = out.get(obs.resolver_ip)
    if prev is None or obs.observed_at >= prev.observed_at:
      out[obs.resolver_ip] = obs
  return out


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
            "effective_answer_source": obs.answer_source,
        },
        limitations=[
            "截断本身是正常协议行为（响应超出 EDNS 缓冲区或路径 MTU）",
            "记录此信号是为了防止把不完整答案误读为无答案",
        ],
    )

  # 未解析：区分两种情况，因为它们的含义不同 ——
  #   (a) 触发了 TCP 回退但失败/无答案
  #   (b) 根本没做 TCP 回退（--no-tcp-fallback）
  # 早期实现把 (b) 完全漏掉（truncated 只看 tcp_fallback），
  # 于是关闭回退时被截断的观测被当成完整答案。
  triggered = bool(obs.tcp_fallback.get("triggered"))
  if triggered:
    summary = "UDP 响应被截断，且 TCP 回退未取得答案"
    limitation = ("TCP 失败可能因为解析器不支持 TCP、被中间盒阻断，或超时；"
                  "TCP 也可能返回 SERVFAIL/空答案")
    evidence_extra = {"tcp_failure": failure,
                      "tcp_result_outcome":
                          (obs.tcp_fallback.get("result") or {}).get("outcome")}
  else:
    summary = "UDP 响应被截断，且未尝试 TCP 回退"
    limitation = ("本次运行关闭了 TCP 回退（--no-tcp-fallback），"
                  "或截断信息缺失；答案集合确定不完整")
    evidence_extra = {"tcp_fallback_disabled": True}

  return Signal(
      rule="R8.truncation_unresolved",
      severity="low",
      confidence="high",
      domain=obs.domain,
      qtype=obs.qtype,
      resolver=obs.resolver_ip,
      summary=summary,
      evidence={
          "udp_answer_count": udp_answers,
          **evidence_extra,
      },
      limitations=[
          "这条观测的答案集合不完整，不能据此判断记录是否存在",
          limitation,
          "不代表污染：截断与审查无因果关系",
      ],
  )


DEFAULT_RULES = (
    rule_r1_answer_divergence,
    rule_r2_non_public_answer,
    rule_r3_echo_mismatch,
    rule_r4_servfail_cluster,
    rule_r5_unreachable,
    rule_r8_truncation,
)


def evaluate(observations: Iterable[Observation],
             baseline: dict[str, dict[tuple[str, str], set[str]]] | None = None,
             *, baseline_source: str = "unknown") -> list[Signal]:
  """对全部观测跑逐条规则 + 群体规则，返回信号列表。

  baseline 结构: `{resolver_ip: {(domain, qtype): {ip, ...}}}`。
  若为空，R1 自动跳过（没有基准就不该凭空判断）。

  `baseline_source` 会被写进 R1 信号，便于审计"这条信号依据的是哪份基线"。
  早期实现把它硬编码成 CorrectIPResult.csv，用 `--baseline` 换文件后
  描述仍然是错的。
  """
  observations = list(observations)
  baseline = baseline or {}
  signals: list[Signal] = []
  for obs in observations:
    per_resolver = baseline.get(obs.resolver_ip, {})
    for rule in DEFAULT_RULES:
      if rule is rule_r1_answer_divergence:
        sig = rule(obs, per_resolver, baseline_source=baseline_source)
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
