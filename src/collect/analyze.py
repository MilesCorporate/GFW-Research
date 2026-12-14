"""分析 CLI：把采集到的 JSONL 转成可审计的证据报告。

用法:
    python -m collect.analyze data/20260101T000000Z-abcd1234.jsonl
    python -m collect.analyze data/*.jsonl --out data/report.json

设计立场：
  报告刻意**不包含** "poisoned_domains" 这类单一指标。它输出的是
  按规则分组、每条都附证据与局限性的信号清单。任何把信号数等同于
  "污染数" 的用法都是误读，因此报告里显式写明这一点。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import evidence, records
from .config import repo_root


def build_parser() -> argparse.ArgumentParser:
  p = argparse.ArgumentParser(
      prog="analyze",
      description="从采集 JSONL 生成证据报告（不输出污染结论）")
  p.add_argument("inputs", nargs="+", type=Path, help="一个或多个 JSONL 文件")
  p.add_argument("--baseline", type=Path, default=None,
                 help="基线文件（CSV 或 calibrate 产出的 JSON）。默认优先用 "
                      "data/baseline.json（多解析器实测），不存在时回退 "
                      "src/Import/CorrectIPResult.csv（8.8.8.8 单点快照）")
  p.add_argument("--out", type=Path, default=None,
                 help="报告输出路径（默认打印到 stdout）")
  p.add_argument("--min-severity", default="info",
                 choices=["info", "low", "medium", "high"],
                 help="只输出不低于此级别的信号")
  p.add_argument("--no-baseline", action="store_true",
                 help="不使用基线（R1 自动跳过）")
  return p


_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


def load_observations(paths: list[Path]) -> tuple[list[Any], dict[str, Any]]:
  """合并多份 JSONL，返回 (观测列表, 加载统计)。

  这里**逐文件流式**读取：统计与 Observation 提取都在单文件遍历中完成，
  不再把整个文件的记录先读成 list。

  早期实现 `recs = list(records.iter_jsonl(path))` 会把一个文件的所有
  记录同时驻留内存 —— 与"采集可跑数天、输出 GB 级 JSONL"的设计声明
  相反。注意 `evaluate()` 仍然需要拿到全部 Observation（群体规则 R6/R7
  要跨观测比较），所以**最终列表仍然驻留**；这里修掉的是"同一批记录
  被驻留两次"（原始 dict + Observation）。
  """
  obs: list[Any] = []
  stats: dict[str, Any] = {"files": [], "corrupt_lines": 0,
                           "record_types": {}}
  for path in paths:
    if not path.exists():
      raise FileNotFoundError(path)
    stats["files"].append(str(path))
    for rec in records.iter_jsonl(path):
      if "_corrupt_line" in rec:
        stats["corrupt_lines"] += 1
        continue
      kind = rec.get("record_type", "unknown")
      stats["record_types"][kind] = stats["record_types"].get(kind, 0) + 1
      obs.extend(evidence.observations_from_records([rec]))
  return obs, stats


def build_report(
    observations: list[Any],
    baseline: dict[str, dict[tuple[str, str], set[str]]] | None,
    *, min_severity: str = "info",
    baseline_source: str = "none") -> dict[str, Any]:
  signals = evidence.evaluate(observations, baseline=baseline,
                              baseline_source=baseline_source)
  floor = _SEVERITY_ORDER[min_severity]
  signals = [s for s in signals if _SEVERITY_ORDER[s.severity] >= floor]
  signals.sort(key=lambda s: (-_SEVERITY_ORDER[s.severity], s.rule,
                              s.domain, s.resolver))

  by_domain: dict[str, list[str]] = {}
  for sig in signals:
    by_domain.setdefault(sig.domain, []).append(sig.rule)

  return {
      "rules_version": evidence.RULES_VERSION,
      "schema_version": records.SCHEMA_VERSION,
      "observation_count": len(observations),
      "baseline_used": bool(baseline),
      "baseline_source": baseline_source,
      "summary": evidence.summarize(signals),
      "signals": [s.as_dict() for s in signals],
      "domains_with_signals": {
          d: sorted(set(rules)) for d, rules in
          sorted(by_domain.items())
      },
      "reading_guide": {
          "R1.answer_divergence":
              "答案与历史基线完全不相交。基线可能过期，需人工复核。",
          "R2.non_public_answer":
              "公共域名返回私有/保留地址。强异常，但企业内网可能合法。",
          "R3.response_integrity":
              "响应未正确回显查询，存在路径改写或注入迹象。",
          "R4.resolution_failure":
              "解析失败。**不是**污染证据，只是可用性事实。",
          "R5.no_response":
              "无响应。**不是**污染证据，超时原因无法区分。",
          "R8.truncation_resolved":
              "UDP 响应被截断，TCP 回退已取得完整答案。数据完整性提示。",
          "R8.truncation_unresolved":
              "UDP 响应被截断且 TCP 回退失败。该观测的答案集合不完整，"
              "不能据此判断记录是否存在。**不是**污染证据。",
          "R6.cross_resolver_split":
              "境内外视角答案分裂。CDN/GeoDNS 会产生同样模式，需独立佐证。",
          "R7.temporal_instability":
              "同一解析器答案随观测时间变化。负载均衡会产生同样模式。",
      },
      "disclaimer": (
          "本报告列出的是观测信号，不是污染判定。"
          "每条信号都附有 limitations 字段说明它不能证明什么。"
          "任何单一规则都不足以得出'被审查/被污染'的结论；"
          "需要结合多视角、多次采样与独立网络层证据。"),
  }


def _default_baseline_path() -> Path:
  """默认基线：优先用 calibrate 产出的多解析器基准。

  它覆盖 35 个解析器，比 `CorrectIPResult.csv`（8.8.8.8 单点、仅 IPv4）
  强得多 —— 后者会让 34/35 的解析器完全跳过 R1。
  """
  root = repo_root()
  calibrated = root / "data" / "baseline.json"
  if calibrated.exists():
    return calibrated
  return root / "src" / "Import" / "CorrectIPResult.csv"


def main(argv: list[str] | None = None) -> int:
  args = build_parser().parse_args(argv)

  baseline = None
  baseline_source = "none"
  if not args.no_baseline:
    from .inventory import load_baseline

    path = args.baseline or _default_baseline_path()
    if path.exists():
      baseline, baseline_source = load_baseline(path)
    else:
      print(f"warning: 基线文件不存在，R1 将跳过: {path}", file=sys.stderr)

  try:
    observations, stats = load_observations(args.inputs)
  except FileNotFoundError as exc:
    print(f"error: 文件不存在: {exc}", file=sys.stderr)
    return 2

  if not observations:
    print("error: 输入中没有任何 dns_observation 记录", file=sys.stderr)
    return 2

  report = build_report(observations, baseline,
                        min_severity=args.min_severity,
                        baseline_source=baseline_source)
  report["inputs"] = stats

  payload = json.dumps(report, ensure_ascii=False, indent=2)
  if args.out:
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(payload, encoding="utf-8")
    print(f"报告已写入: {args.out}")
    print(f"  观测数:   {report['observation_count']:,}")
    print(f"  信号数:   {len(report['signals']):,}")
    print(f"  按规则:   {report['summary']['by_rule']}")
    print(f"  按严重度: {report['summary']['by_severity']}")
    print(f"  损坏行:   {stats['corrupt_lines']}")
  else:
    print(payload)
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
