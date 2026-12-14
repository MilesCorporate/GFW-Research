"""采集 CLI 入口。

用法:
    python -m collect.collect_dns --help
    python -m collect.collect_dns --limit 50 --qtypes A,AAAA
    python -m collect.collect_dns --dry-run
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import replace
from pathlib import Path

from . import records, scheduler
from .config import CollectConfig, default_config
from .inventory import load_inventory
from .records import sha256_file
from .scheduler import ProgressStore, iter_plan, plan_size, run_collection


def build_parser() -> argparse.ArgumentParser:
  p = argparse.ArgumentParser(
      prog="collect_dns",
      description="诚实采集 DNS 解析行为（只记录观测，不做推断）")
  p.add_argument("--root", type=Path, default=None,
                 help="仓库根目录（默认从文件位置推导）")
  p.add_argument("--out", type=Path, default=None,
                 help="输出目录，默认 <root>/data")
  p.add_argument("--domains", type=Path, default=None,
                 help="域名清单（CSV 或 calibrate.domains 产出的 JSON），"
                      "默认 data/domains_list.json，不存在时回退 "
                      "src/Import/domains_list.csv")
  p.add_argument("--resolvers", type=Path, default=None,
                 help="解析器清单 CSV，默认 src/Import/dns_servers.csv")
  p.add_argument("--qtypes", default="A,AAAA",
                 help="查询类型，逗号分隔（默认 A,AAAA）")
  p.add_argument("--region", default=None, choices=["Global", "China"],
                 help="只用该区域的解析器")
  p.add_argument("--limit", type=int, default=None,
                 help="最多处理多少个域名（调试用）")
  p.add_argument("--resolver-limit", type=int, default=None,
                 help="最多使用多少个解析器（调试用）")
  p.add_argument("--concurrency", type=int, default=None,
                 help="并发度。默认按目标机器与实测延迟推导（推荐）")
  p.add_argument("--engine", default="async", choices=["async", "threads"],
                 help="执行模型。async 内存与并发解耦（默认）；"
                      "threads 每线程开销与调度抖动更大，建议 <= 200")
  p.add_argument("--timeout", type=float, default=3.0)
  p.add_argument("--retries", type=int, default=1)
  p.add_argument("--no-0x20", action="store_true",
                 help="关闭 0x20 大小写随机化")
  p.add_argument("--no-edns", action="store_true",
                 help="不发送 EDNS0 OPT 记录")
  p.add_argument("--no-tcp-fallback", action="store_true",
                 help="UDP 响应 TC=1 时不改用 TCP 重查。"
                      "警告：这会让'答案被截断'被误读为'没有答案'")
  p.add_argument("--progress-db", type=Path, default=None,
                 help="断点数据库路径，默认 <out>/progress.sqlite")
  p.add_argument("--no-resume", action="store_true",
                 help="忽略断点，重新采集")
  p.add_argument("--inspect", type=Path, default=None, metavar="JSONL",
                 help="不采集，只统计一个已有 JSONL 的完成情况"
                      "（中断后核对用）：记录类型分布、outcome 分布、损坏行数")
  p.add_argument("--preflight", action="store_true",
                 help="采集前先做可达性预检：对每个解析器做一次 TCP/53 探测，"
                      "报告哪些地址从本采集点根本连不上。"
                      "预检结果不进采集记录（可达性与 DNS 响应语义不同）")
  p.add_argument("--dry-run", action="store_true",
                 help="只打印计划规模与推导出的并发度，不发起任何查询")
  return p


def _run_inspect(path: Path) -> int:
  """统计已有 JSONL 的完成情况（中断后人工核对）。

  只读、不发起任何网络请求。用途：确认"中断时到底采到了多少"，
  以及 `run_end` 是否正常写入（缺 `run_end` 说明是被强杀）。
  """
  path = path.expanduser()
  if not path.exists():
    print(f"error: 文件不存在: {path}", file=sys.stderr)
    return 2

  info = scheduler.inspect_jsonl(path)
  by_type = info["by_type"]
  has_end = by_type.get(records.REC_RUN_END, 0) > 0
  has_start = by_type.get(records.REC_RUN_START, 0) > 0

  print(f"文件:     {info['path']}")
  print(f"记录类型: {by_type}")
  print(f"损坏行:   {info['corrupt_lines']}")
  print(f"run_start: {'有' if has_start else '缺失'}"
        f"   run_end: {'有' if has_end else '缺失'}")
  if not has_end:
    print("  -> 缺 run_end：进程可能被强杀。已落盘的观测仍可用，"
          "但完成计数不完整。")
  print("outcome 分布:")
  for kind, n in sorted(info["by_outcome"].items(), key=lambda kv: -kv[1]):
    print(f"  {kind:24s} {n:,}")
  return 0


def resolve_config(args: argparse.Namespace) -> CollectConfig:
  """把 CLI 参数合并进配置。

  依赖 `CollectConfig` 的字段全部可 init —— 早期版本里有 init=False
  字段，`replace()` 会直接抛 TypeError。
  """
  base = CollectConfig(root=args.root) if args.root else default_config()
  updates: dict[str, object] = {
      "timeout": args.timeout,
      "retries": args.retries,
  }
  if args.out is not None:
    updates["out_dir"] = args.out
  if args.domains is not None:
    updates["domains_file"] = args.domains
  if args.resolvers is not None:
    updates["resolvers_file"] = args.resolvers
  if args.concurrency is not None:
    updates["concurrency"] = args.concurrency
  return replace(base, **updates)


def _resolve_concurrency(args: argparse.Namespace) -> tuple[int, dict | None]:
  """确定并发度，返回 (并发度, 推导过程或 None)。"""
  if args.concurrency is not None:
    return args.concurrency, None
  rec = scheduler.recommend_concurrency()
  return rec["suggested_async_concurrency"], rec


def main(argv: list[str] | None = None) -> int:
  args = build_parser().parse_args(argv)

  if args.inspect is not None:
    return _run_inspect(args.inspect)

  cfg = resolve_config(args)

  qtypes = [q.strip().upper() for q in args.qtypes.split(",") if q.strip()]
  if not qtypes:
    print("error: --qtypes 不能为空", file=sys.stderr)
    return 2

  if not cfg.domains_file.exists():
    print(f"error: 域名清单不存在: {cfg.domains_file}", file=sys.stderr)
    print("提示: 运行 python -m calibrate.domains --no-fetch 生成，"
          "或指定 --domains src/Import/domains_list.csv", file=sys.stderr)
    return 2
  if not cfg.resolvers_file.exists():
    print(f"error: 解析器清单不存在: {cfg.resolvers_file}", file=sys.stderr)
    return 2

  inventory = load_inventory(cfg.domains_file, cfg.resolvers_file)
  if args.region:
    inventory.resolvers = inventory.resolvers_by_region(args.region)

  domains = inventory.domains
  if args.limit is not None:
    domains = domains[:args.limit]
  resolvers = inventory.resolvers
  if args.resolver_limit is not None:
    resolvers = resolvers[:args.resolver_limit]

  if not domains:
    print("error: 域名清单为空", file=sys.stderr)
    return 2
  if not resolvers:
    print("error: 解析器清单为空", file=sys.stderr)
    return 2

  total = plan_size(len(domains), len(qtypes), len(resolvers))
  concurrency, derivation = _resolve_concurrency(args)

  print(f"域名:        {len(domains):,}  ({cfg.domains_file})")
  print(f"qtypes:      {', '.join(qtypes)}")
  print(f"解析器:      {len(resolvers)} "
        f"(Global={len(inventory.resolvers_by_region('Global'))}, "
        f"China={len(inventory.resolvers_by_region('China'))})")
  print(f"探测单元:    {total:,}")
  if inventory.rejected_domains:
    print(f"被拒域名行:  {len(inventory.rejected_domains)}")
  if inventory.rejected_resolvers:
    print(f"被拒解析器:  {len(inventory.rejected_resolvers)}")
  print(f"并发度:      {concurrency} "
        f"({'自动推导' if derivation else '手动指定'})")
  if derivation:
    d = derivation["derivation"]
    print(f"  依据: CPUs={d['cpu_total']}, "
          f"Little's Law 需要 {d['little_law_needed']}, "
          f"内存上限 {d['memory_cap']}, "
          f"假设有效延迟 {d['assumed_median_latency_ms']}ms")
  print(f"执行引擎:    {args.engine}")

  if args.preflight:
    from .reachability import _probe_resolver_inventory

    print("\n[preflight] 可达性预检（TCP/53）...")
    report = _probe_resolver_inventory(
        cfg.resolvers_file, timeout=args.timeout,
        concurrency=min(32, max(4, concurrency // 8 or 4)))
    print(f"  目标:   {report['targets']} 个地址")
    print(f"  结果:   {report['by_outcome']}")
    for region, counts in report["by_region"].items():
      total = sum(counts.values())
      unreach = (counts.get("timeout", 0)
                 + counts.get("network_unreachable", 0)
                 + counts.get("host_unreachable", 0))
      print(f"  {region:8s} 共 {total:2d}，不可达/超时 {unreach:2d}")
    icmp = report["icmp"]
    if not icmp.get("supported"):
      print(f"  非特权 ICMP 不可用（{icmp.get('reason')}）："
            f"本次不声称测过 ICMP")
    print("  注意: 不可达的解析器仍会被采集（产生 timeout 记录），"
          "但不要把'没测到'读成'没有异常'。")

  if args.engine == "threads" and concurrency > 200:
    print(f"  警告: threads 引擎在 {concurrency} 并发下调度抖动明显，"
          f"建议改用默认的 async 引擎", file=sys.stderr)
  if args.no_tcp_fallback:
    print("  警告: 已关闭 TCP 回退。UDP 截断(TC=1)的观测将缺少完整答案，"
          "R8 会标记它们为 truncation_unresolved；"
          "这些观测不能用来判断'记录是否存在'。", file=sys.stderr)

  if args.dry_run:
    if args.preflight:
      print("\n[dry-run] 未发起任何 DNS 查询；"
            "上面的可达性预检确实发起了 TCP/53 连接。")
    else:
      print("\n[dry-run] 未发起任何网络请求。")
    for d in inventory.rejected_domains[:5]:
      print(f"  reject domain  line={d[0]} value={d[1]!r} reason={d[2]}")
    for r in inventory.rejected_resolvers[:5]:
      print(f"  reject resolver line={r[0]} value={r[1]!r} reason={r[2]}")
    return 0

  cfg.ensure_out_dir()
  input_hashes = {
      "domains_file": sha256_file(cfg.domains_file),
      "resolvers_file": sha256_file(cfg.resolvers_file),
  }
  # params 必须反映**实际执行**的参数。早期版本在推导并发度之前就
  # 冻结了 params，导致 run_start 记录 concurrency=512 而实际跑推导值，
  # 且记录 retries 用的是配置文件默认值而不是 CLI 值。
  params = {
      "qtypes": qtypes,
      "timeout": args.timeout,
      "retries": args.retries,
      "concurrency": concurrency,
      "concurrency_derivation": (derivation["derivation"]
                                 if derivation else None),
      "engine": args.engine,
      "use_0x20": not args.no_0x20,
      "edns_buffer": None if args.no_edns else cfg.edns_buffer,
      "tcp_fallback": not args.no_tcp_fallback,
      "region_filter": args.region,
      "domain_limit": args.limit,
      "resolver_limit": args.resolver_limit,
      "expected_units": total,
      "rejected_domains": len(inventory.rejected_domains),
      "rejected_resolvers": len(inventory.rejected_resolvers),
  }

  ctx = records.RunContext.create(cfg.out_dir, input_hashes, params)
  print(f"\nrun_id:      {ctx.run_id}")
  print(f"输出:        {ctx.out_file}")

  progress = None
  if not args.no_resume:
    pdb = args.progress_db or (cfg.out_dir / "progress.sqlite")
    progress = ProgressStore(pdb)
    already = progress.completed_count()
    if already:
      print(f"断点恢复:    已有 {already:,} 个完成单元，将跳过")

  # 断点键带上参数指纹：改变 timeout/retries/tcp_fallback 等参数后
  # 不会错误复用旧的"已完成"标记。
  fingerprint = scheduler.ProgressStore.fingerprint(params)
  plans = iter_plan(domains, qtypes, resolvers, fingerprint=fingerprint)
  try:
    counts = run_collection(
        ctx, plans, progress,
        concurrency=concurrency,
        timeout=args.timeout,
        retries=args.retries,
        edns_buffer=None if args.no_edns else cfg.edns_buffer,
        use_0x20=not args.no_0x20,
        tcp_fallback=not args.no_tcp_fallback,
        engine=args.engine,
    )
  except KeyboardInterrupt:
    print("\n中断。已采集的数据已落盘，可用同一命令续采。", file=sys.stderr)
    return 130
  finally:
    if progress is not None:
      progress.close()

  print("\n完成。结果分类:")
  for kind, n in sorted(counts.items(), key=lambda kv: -kv[1]):
    print(f"  {kind:24s} {n:,}")
  print(f"\n观测记录:   {ctx.counter:,}")
  print(f"错误记录:   {ctx.errors:,}")
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
