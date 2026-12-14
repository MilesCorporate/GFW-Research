"""校准基准构建器 (calibration baseline builder)。

## 为什么需要它

项目原有的 `src/Import/CorrectIPResult.csv` 作为基准**不可靠**：

  - 只有 8.8.8.8 **一个**视角
  - 只有 IPv4，没有 AAAA
  - **没有时间戳**，无法判断是否过期
  - 没有记录任何采集条件（哪些域名、用什么超时、从哪里测）
  - 17,570 行只覆盖 8,534 个域名（不到清单的 86%）

用它做"答案是否异常"的判据，等于把单个解析器的单次快照当作真理。
CDN 轮换、GeoDNS、解析器缓存都会让这个基准给出假阳性。

## 本工具做什么

从**当前采集点**对同一批 (domain, qtype) 用多个解析器实测，
产出一个带完整元数据的基准：

  - 每个 (domain, qtype) 记录所有解析器的答案集合
  - 计算"境外共识答案"(consensus)：多数境外解析器一致的地址集合
  - 显式记录 vantage point、时间戳、参数、每个解析器的可用性
  - 对无法达成共识的条目**明确标记**，而不是强行给一个答案

## 诚实的边界

  1. 基准反映的是**构建时**的状态。CDN 会变，所以基准带 `built_at`
     与可选的 `ttl_floor`，使用者必须自己判断时效性。
  2. 答案分歧不必然意味着污染。Consensus 只是"多数境外解析器都这么说"，
     GeoDNS 下这个多数本身就没有单一真值。因此对分歧条目只标
     `consensus_confidence`，不标"polluted"。
  3. 采集点自身的位置决定它能看到什么。基准文件里写死 vantage point，
     换机器重建时不会静默混用。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from collect import records
from collect.dns_probe import probe_dns
from collect.inventory import Resolver, load_inventory

BASELINE_SCHEMA = "calibration.baseline.v1"

# IP 分类统一走 collect.addressing —— 全仓库单一事实来源。
# 早期本模块自带一份保留段列表，比 evidence.py 少了 RFC 5737 的
# 192.0.2.0/24、198.51.100.0/24、203.0.113.0/24 和 2001:db8::/32。
# 后果：返回文档段的解析器会被判为 public，从而**混进 consensus
# 被当作可信真值**，而 R2 又把同样的地址判为 reserved。
from collect.addressing import (  # noqa: E402
    classify_address as classify_ip,
    split_public,
)

# 被视为"境外可信视角"的区域。中国区解析器在境外采集点访问，
# 得到的是"该解析器在境外看到的答案"，不是"中国用户看到的答案" ——
# 这个区别必须写进产物，否则会被误读。
GLOBAL_REGION = "Global"
CHINA_REGION = "China"


@dataclass
class DomainAnswer:
  """一个 (domain, qtype) 在多个解析器上的答案汇总。"""

  domain: str
  qtype: str
  # resolver_ip -> {"ips": [...], "rcode": str, "ttl": [...], "ms": float}
  per_resolver: dict[str, dict[str, Any]] = field(default_factory=dict)

  def successful(self) -> dict[str, set[str]]:
    """成功返回 A/AAAA 答案的解析器 -> 地址集合。"""
    out: dict[str, set[str]] = {}
    for ip, data in self.per_resolver.items():
      if data.get("rcode") == "NOERROR" and data.get("ips"):
        out[ip] = set(data["ips"])
    return out

  def outcome_breakdown(self) -> Counter:
    """各解析器结果的分类。用于区分'无 A 记录'与'解析失败'。

    这个区分对诚实性至关重要：
      - noerror_nodata: 解析器正常返回 NOERROR 但没有 A/AAAA 记录
        （CNAME 链断、仅有 MX/TXT 等）。这是**有效结果**，不是失败。
      - nxdomain: 域名确实不存在。也是有效结果。
      - failure: 超时/SERVFAIL/REFUSED。这才是"没测到"。
    把三者混为"无共识"会掩盖真实情况。
    """
    counts: Counter = Counter()
    for data in self.per_resolver.values():
      rcode = data.get("rcode")
      if data.get("error"):
        counts["error"] += 1
      elif rcode == "NOERROR":
        counts["noerror_with_data" if data.get("ips") else "noerror_nodata"] += 1
      elif rcode == "NXDOMAIN":
        counts["nxdomain"] += 1
      else:
        counts["failure"] += 1
    return counts

  def consensus(self, region_map: dict[str, str],
                region: str,
                health: dict[str, dict[str, Any]] | None = None,
                max_failure_rate: float = 0.5) -> tuple[set[str], int, int]:
    """计算某区域内解析器的共识答案。

    返回 (consensus_ips, 支持该答案的解析器数, 参与投票的解析器总数)。

    投票者 = 该区域内**成功返回答案**的解析器。若没有严格多数
    （占比 <= 50%），返回空集表示"无共识"。

    `health` 非空时，失败率超过 `max_failure_rate` 的解析器被排除在投票外。
    原因：从本采集点到某些解析器几乎不可达（实测 6 个中国解析器失败率
    98%），让它们参与投票只会拉低 support 分母、稀释真实共识。
    """
    ok = {
        ip: ips for ip, ips in self.successful().items()
        if region_map.get(ip) == region
        and (not health or (health.get(ip, {}).get("failure_rate") or 0)
             <= max_failure_rate)
    }
    total = len(ok)
    if not ok:
      return set(), 0, 0

    votes: Counter[frozenset[str]] = Counter(
        frozenset(ips) for ips in ok.values())
    top_set, top_count = votes.most_common(1)[0]
    if top_count * 2 <= total:  # 未过半
      return set(), top_count, total
    return set(top_set), top_count, total

  def consensus_quality(self, support: int, total: int,
                        min_support: int = 3) -> str:
    """给共识标注可信度等级。

    这是关键诚实性设计：`2/2` 与 `18/20` 的"一致"完全不同量级，
    不能都叫"共识"。没有这条，基准会把两个解析器的巧合当成真值。
    """
    if support <= 0 or total <= 0:
      return "none"
    if support < min_support:
      return "insufficient_support"
    ratio = support / total
    if ratio >= 0.9:
      return "strong"
    if ratio >= 0.7:
      return "moderate"
    return "weak"


def utc_now_iso() -> str:
  return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_of(path: Path) -> str:
  h = hashlib.sha256()
  with path.open("rb") as fh:
    for chunk in iter(lambda: fh.read(1 << 20), b""):
      h.update(chunk)
  return h.hexdigest()


# ---------------------------------------------------------------------------
# 采集
# ---------------------------------------------------------------------------


def _effective_answers(probe: dict[str, Any]) -> tuple[list[dict[str, Any]],
                                                         str]:
  """取这次探测的"有效答案集"，返回 (answers, "tcp"|"udp")。

  与 `collect.evidence.Observation.effective_answers` 的判定保持一致：
  只有 TCP 回退**真的**拿到 NOERROR + A/AAAA 记录时才算 resolved。
  这里不直接 import evidence 是为了避免 calibrate → collect 的反向依赖
  继续扩大，但判定语义必须一致（有测试锁定，见 test_calibrate）。

  注意：`tcp_fallback.resolved` 这个字段本身不足以判断 —— TCP 也可能
  返回 SERVFAIL 或空答案。必须检查 result.response 的 rcode 与 answers。
  """
  tcp = probe.get("tcp_fallback") or {}
  if tcp.get("triggered") and tcp.get("resolved"):
    result = tcp.get("result") or {}
    if result.get("outcome") == "response":
      response = result.get("response") or {}
      if response.get("rcode") == 0:
        answers = response.get("answers") or []
        if any(rr.get("type") in ("A", "AAAA") for rr in answers):
          return answers, "tcp"

  attempts = probe.get("attempts") or []
  last = attempts[-1] if attempts else {}
  response = last.get("response") or {}
  return response.get("answers") or [], "udp"


def collect_answers(domains: list[str],
                    qtypes: list[str],
                    resolvers: list[Resolver],
                    *,
                    timeout: float = 3.0,
                    retries: int = 1,
                    concurrency: int = 32,
                    progress_every: int = 500) -> list[DomainAnswer]:
  """并发实测所有 (domain, qtype) × resolver 组合。"""
  from concurrent.futures import ThreadPoolExecutor, as_completed

  tasks: list[tuple[str, str, Resolver]] = [
      (d, q, r) for d in domains for q in qtypes for r in resolvers
  ]
  results: dict[tuple[str, str], DomainAnswer] = {
      (d, q): DomainAnswer(domain=d, qtype=q)
      for d in domains for q in qtypes
  }

  def work(task: tuple[str, str, Resolver]) -> tuple[str, str, str, dict]:
    domain, qtype, resolver = task
    try:
      probe = probe_dns(domain, qtype, resolver.primary, timeout=timeout,
                        retries=retries)
    except Exception as exc:  # noqa: BLE001
      return domain, qtype, resolver.primary, {
          "error": f"{type(exc).__name__}: {exc}"[:300]}

    # 复用 evidence 层的"有效答案集"逻辑：TCP 回退成功时用 TCP 的
    # 完整答案，否则用 UDP 的（可能不完整）答案。
    # 早期实现一律读 attempts[-1] 的 UDP 答案，导致基准本身系统性
    # 缺少记录 —— 而基准是判定"异常"的尺子，尺子短了就全是异常。
    answers, answer_source = _effective_answers(probe)

    ips = [
        rr["data"] for rr in answers
        if rr.get("type") in ("A", "AAAA") and isinstance(rr.get("data"), str)
    ]
    ttls = [rr["ttl"] for rr in answers if isinstance(rr.get("ttl"), int)]
    attempts = probe.get("attempts") or []
    last = attempts[-1] if attempts else {}
    response = last.get("response") or {}
    return domain, qtype, resolver.primary, {
        "ips": ips,
        "rcode": response.get("rcode_name") or probe.get("outcome"),
        "ttl": ttls,
        "ms": last.get("total_ms"),
        "answer_source": answer_source,
    }

  done = 0
  with ThreadPoolExecutor(max_workers=concurrency) as pool:
    futures = [pool.submit(work, t) for t in tasks]
    for fut in as_completed(futures):
      domain, qtype, ip, data = fut.result()
      results[(domain, qtype)].per_resolver[ip] = data
      done += 1
      if progress_every and done % progress_every == 0:
        print(f"  {done}/{len(tasks)} ...", file=sys.stderr, flush=True)

  return [results[k] for k in sorted(results)]


# ---------------------------------------------------------------------------
# 基准组装
# ---------------------------------------------------------------------------


def _regional_view(answer: "DomainAnswer",
                   region_map: dict[str, str],
                   region: str,
                   consensus_ips: set[str],
                   health: dict[str, dict[str, Any]]) -> tuple[set[str], str]:
  """得到一个区域的"代表答案"。

  优先使用严格过半的共识；若无共识，退化为该区域**最多次出现的答案**
  （仅当样本数 >= 2 时）。这样"中国解析器一致返回 0.0.0.0 但只有 4/8"
  这类情况不会被当作"没有中国视角"而丢掉 —— 它本身就是重要信号。

  返回 (代表答案集合, 来源标记: consensus|majority|none)。
  """
  if consensus_ips:
    return consensus_ips, "consensus"

  votes: Counter[frozenset[str]] = Counter()
  for ip, data in answer.per_resolver.items():
    if region_map.get(ip) != region:
      continue
    rate = (health.get(ip, {}) or {}).get("failure_rate") or 0
    if rate > 0.5:
      continue
    if data.get("rcode") == "NOERROR" and data.get("ips"):
      votes[frozenset(data["ips"])] += 1
  if not votes:
    return set(), "none"
  top_set, top_count = votes.most_common(1)[0]
  if top_count < 2:
    return set(), "none"
  return set(top_set), "majority"


def build_baseline(answers: Iterable[DomainAnswer],
                   resolvers: list[Resolver],
                   *,
                   domains_file: Path,
                   resolvers_file: Path,
                   timeout: float,
                   retries: int,
                   min_global_support: int = 3) -> dict[str, Any]:
  """把采集结果组装成基准文档。"""
  answers_list = list(answers)
  answers = answers_list
  region_map = {r.primary: r.region for r in resolvers}
  provider_map = {r.primary: r.provider for r in resolvers}

  # 先算健康度，供共识投票时排除不可用解析器
  resolver_health: dict[str, dict[str, Any]] = {}
  for resolver in resolvers:
    ip = resolver.primary
    ok = fail = 0
    causes: Counter = Counter()
    for answer in answers_list:
      data = answer.per_resolver.get(ip)
      if data is None:
        continue
      rcode = data.get("rcode")
      if rcode in ("NOERROR", "NXDOMAIN"):
        ok += 1
      else:
        fail += 1
        causes[str(rcode)] += 1
    total_r = ok + fail
    resolver_health[ip] = {
        "provider": resolver.provider,
        "region": resolver.region,
        "queries": total_r,
        "usable": ok,
        "failed": fail,
        "failure_rate": round(fail / total_r, 4) if total_r else None,
        "failure_causes": dict(sorted(causes.items())),
    }

  entries: dict[str, dict[str, Any]] = {}
  total = 0
  with_consensus = 0
  contested = 0
  unresolved = 0
  status_counts: Counter = Counter()

  for answer in answers:
    total += 1
    key = f"{answer.domain}|{answer.qtype}"

    global_ips, global_support, global_total = answer.consensus(
        region_map, GLOBAL_REGION, resolver_health)
    china_ips, china_support, china_total = answer.consensus(
        region_map, CHINA_REGION, resolver_health)

    breakdown = answer.outcome_breakdown()

    # 区域视角：优先用"过半共识"；若无共识但有可用的答案样本，
    # 用"该区域多数答案"作为区域代表，以便识别 split。
    # （例如 rfa.org: 中国解析器给 0.0.0.0 但未过半，若只看共识会漏掉这个信号）
    global_view, global_view_src = _regional_view(
        answer, region_map, GLOBAL_REGION, global_ips, resolver_health)
    china_view, china_view_src = _regional_view(
        answer, region_map, CHINA_REGION, china_ips, resolver_health)

    if not global_view and not china_view:
      if breakdown.get("nxdomain"):
        status = "nxdomain"
      elif breakdown.get("noerror_nodata") and not breakdown.get("failure"):
        status = "no_a_record"
      elif breakdown.get("failure"):
        status = "unresolvable"
      else:
        status = "no_consensus"
      unresolved += 1
    elif global_view and china_view and global_view != china_view:
      contested += 1
      # 关键区分：两侧都是公网 IP 的分歧，绝大多数是 GeoDNS/CDN 按地域
      # 返回不同边缘节点，**不是审查**。只有出现黑洞/环回地址时才是
      # 强异常信号。把两者混称 "split" 会让 30 个正常 CDN 差异
      # 被误读成 30 个审查案例。
      g_pub = all(classify_ip(ip) == "public" for ip in global_view)
      c_pub = all(classify_ip(ip) == "public" for ip in china_view)
      if g_pub and c_pub:
        status = "geo_divergence"
      else:
        status = "blackhole_divergence"
    elif global_view:
      with_consensus += 1
      status = "consensus"
    else:
      with_consensus += 1
      status = "china_only_consensus"

    # 共识里若混入非公网地址，必须单列标注：它们不是"真实答案"，
    # 而是黑洞/环回等信号。基准不能把 0.0.0.0 当成可信真值。
    global_public, global_flagged = split_public(sorted(global_view))
    china_public, china_flagged = split_public(sorted(china_view))
    flagged = [{"scope": "global", **item} for item in global_flagged] + \
              [{"scope": "china", **item} for item in china_flagged]

    # min_global_support 是"境外共识至少需要几个解析器支持"的门槛。
    # 早期它只是被原样写回 parameters，从未参与任何判定 —— 死参数。
    gq = answer.consensus_quality(global_support, global_total,
                                  min_support=min_global_support)
    cq = answer.consensus_quality(china_support, china_total,
                                  min_support=min_global_support)

    # 支持度不足的"共识"不能当作真值。降级为 low_support，
    # 下游必须自行决定是否采用。
    if status in ("consensus", "china_only_consensus") and (
        "insufficient_support" in (gq, cq) or "weak" in (gq, cq)):
      status = "low_support_consensus"

    if flagged and status in ("consensus", "china_only_consensus"):
      status = "consensus_non_public"
    elif flagged and status == "low_support_consensus":
      status = "low_support_non_public"
    elif flagged and status in ("geo_divergence", "blackhole_divergence"):
      status = "blackhole_divergence"

    entry: dict[str, Any] = {
        "domain": answer.domain,
        "qtype": answer.qtype,
        "status": status,
        "outcomes": dict(sorted(breakdown.items())),
        "global_consensus": sorted(global_ips),
        "global_view": sorted(global_view),
        "global_view_source": global_view_src,
        "global_consensus_public": global_public,
        "global_support": f"{global_support}/{global_total}",
        "global_quality": answer.consensus_quality(
            global_support, global_total, min_support=min_global_support),
        "china_consensus": sorted(china_ips),
        "china_view": sorted(china_view),
        "china_view_source": china_view_src,
        "china_consensus_public": china_public,
        "china_support": f"{china_support}/{china_total}",
        "china_quality": answer.consensus_quality(
            china_support, china_total, min_support=min_global_support),
        "non_public_addresses": flagged,
        "resolvers": {
            ip: {
                "provider": provider_map.get(ip, "Unknown"),
                "region": region_map.get(ip, "Unknown"),
                **data,
            }
            for ip, data in sorted(answer.per_resolver.items())
        },
    }
    status_counts[status] += 1
    entries[key] = entry

  return {
      "schema": BASELINE_SCHEMA,
      "built_at": utc_now_iso(),
      "resolver_health": resolver_health,
      "vantage_point": records.Viewpoint.detect().as_dict(),
      "inputs": {
          "domains_file": str(domains_file),
          "domains_sha256": sha256_of(domains_file),
          "resolvers_file": str(resolvers_file),
          "resolvers_sha256": sha256_of(resolvers_file),
      },
      "parameters": {
          "timeout": timeout,
          "retries": retries,
          "min_global_support": min_global_support,
      },
      "resolver_count": len(resolvers),
      "resolvers": [
          {"ip": r.primary, "provider": r.provider, "region": r.region}
          for r in resolvers
      ],
      "coverage": {
          "pairs_total": total,
          "with_consensus": with_consensus,
          "divergence": contested,
          "no_consensus": unresolved,
          "by_status": dict(sorted(status_counts.items())),
      },
      "caveats": [
          "共识只表示多个解析器给出相同答案，不表示该答案'正确'。",
          "GeoDNS / CDN 按来源地域返回不同 IP 是正常行为，"
          "geo_divergence 表示两侧都是公网 IP 但不同 —— 这是 CDN/GeoDNS "
          "的常态，不是审查证据。只有 blackhole_divergence（出现 0.0.0.0 "
          "或环回地址）才是强异常信号。",
          f"采集点为 {records.Viewpoint.detect().hostname}；"
          "若该点不在中国大陆，则 China 区域解析器的答案反映的是"
          "'境外访问这些解析器看到的结果'，不等于中国用户的真实结果。",
          "TTL 会随缓存状态变化；答案集合可能因 CDN 轮换而漂移。",
          "resolver_health 记录每个解析器的可用性。失败率高的解析器参与"
          "投票会削弱该条目共识的可信度，使用时应按其 support 分母判断。",
          "本基准只能用于'与基准不一致'的发现，不能单独证明'被污染'。",
      ],
      "entries": entries,
  }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
  p = argparse.ArgumentParser(
      prog="build_baseline",
      description="从当前采集点实测构建 DNS 校准基准")
  p.add_argument("--root", type=Path, default=None)
  p.add_argument("--out", type=Path,
                 default=Path("data/baseline.json"))
  p.add_argument("--domains", type=Path, default=None)
  p.add_argument("--resolvers", type=Path, default=None)
  p.add_argument("--qtypes", default="A,AAAA")
  p.add_argument("--region", default=None, choices=["Global", "China"])
  p.add_argument("--limit", type=int, default=None)
  p.add_argument("--resolver-limit", type=int, default=None)
  p.add_argument("--sample", type=int, default=None,
                 help="从清单随机抽取 N 个域名（确定性种子），"
                      "避免只取前 N 个导致采样偏差")
  p.add_argument("--seed", type=int, default=20240101)
  p.add_argument("--timeout", type=float, default=3.0)
  p.add_argument("--retries", type=int, default=1)
  p.add_argument("--concurrency", type=int, default=32)
  return p


def sample_domains(domains: list[str], n: int, seed: int) -> list[str]:
  """确定性随机抽样。

  清单按字母序排列，直接取前 N 个会系统性偏向数字/短域名开头
  （清单里就有 `0123456789nonexistent.com` 这类构造域名），
  导致基准失真。这里用固定种子做随机抽样，保证可复现。
  """
  import random

  if n >= len(domains):
    return list(domains)
  return random.Random(seed).sample(domains, n)


def main(argv: list[str] | None = None) -> int:
  args = build_parser().parse_args(argv)
  root = (args.root or Path(__file__).resolve().parents[2]).resolve()

  # 优先用 calibrate.domains 生成的 JSON（data/ 下），回退到仓库内置 CSV。
  # 走 collect.config 的同一套解析规则，避免两处默认值漂移。
  from collect.config import CALIBRATED_DOMAINS, RESOLVERS, SEED_DOMAINS

  if args.domains:
    domains_file = args.domains
  else:
    calibrated = root / CALIBRATED_DOMAINS
    domains_file = calibrated if calibrated.exists() else root / SEED_DOMAINS
  resolvers_file = (args.resolvers or root / RESOLVERS)

  inventory = load_inventory(domains_file, resolvers_file)
  resolvers = inventory.resolvers
  if args.region:
    resolvers = inventory.resolvers_by_region(args.region)
  if args.resolver_limit:
    resolvers = resolvers[:args.resolver_limit]
  domains = inventory.domains
  if args.sample:
    domains = sample_domains(domains, args.sample, args.seed)
  elif args.limit:
    domains = domains[:args.limit]

  qtypes = [q.strip().upper() for q in args.qtypes.split(",") if q.strip()]

  print(f"采集点: {records.Viewpoint.detect().hostname}")
  print(f"域名:   {len(domains):,}")
  print(f"qtypes: {', '.join(qtypes)}")
  print(f"解析器: {len(resolvers)} "
        f"(Global={len([r for r in resolvers if r.region == 'Global'])}, "
        f"China={len([r for r in resolvers if r.region == 'China'])})")
  print(f"任务数: {len(domains) * len(qtypes) * len(resolvers):,}")

  answers = collect_answers(domains, qtypes, resolvers,
                            timeout=args.timeout, retries=args.retries,
                            concurrency=args.concurrency)
  baseline = build_baseline(answers, resolvers,
                            domains_file=domains_file,
                            resolvers_file=resolvers_file,
                            timeout=args.timeout,
                            retries=args.retries)

  args.out.parent.mkdir(parents=True, exist_ok=True)
  args.out.write_text(
      json.dumps(baseline, ensure_ascii=False, indent=1), encoding="utf-8")

  cov = baseline["coverage"]
  print(f"\n已写入 {args.out}")
  print(f"  (domain, qtype) 对: {cov['pairs_total']:,}")
  print(f"  有共识:             {cov['with_consensus']:,}")
  print(f"  分歧(divergence):   {cov['divergence']:,}")
  print(f"  无共识:             {cov['no_consensus']:,}")
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
