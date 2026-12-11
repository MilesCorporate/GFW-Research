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
from .inventory import load_baseline, load_inventory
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
                 help="域名清单 CSV，默认 src/Import/domains_list.csv")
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
                 help="并发度。默认按目标机器自动推导（推荐）")
  p.add_argument("--engine", default="async", choices=["async", "threads"],
                 help="执行模型。async 内存与并发解耦（默认）；"
                      "threads 每线程约 25-40MB，不要超过 200")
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
  p.add_argument("--dry-run", action="store_true",
                 help="只打印计划规模，不发起任何查询")
  return p


def resolve_config(args: argparse.Namespace) -> CollectConfig:
  cfg = CollectConfig(root=args.root) if args.root else default_config()
  updates = {}
  if args.out is not None:
    updates["out_dir"] = args.out
  if args.domains is not None:
    updates["domains_file"] = args.domains
  if args.resolvers is not None:
    updates["resolvers_file"] = args.resolvers
  updates.update(timeout=args.timeout, retries=args.retries)
  if args.concurrency is not None:
    updates["concurrency"] = args.concurrency
  if not updates:
    return cfg
  return replace(cfg, **updates)


def main(argv: list[str] | None = None) -> int:
  args = build_parser().parse_args(argv)
  cfg = resolve_config(args)

  qtypes = [q.strip().upper() for q in args.qtypes.split(",") if q.strip()]
  if not qtypes:
    print("error: --qtypes 不能为空", file=sys.stderr)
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
  print(f"域名:        {len(domains)}")
  print(f"qtypes:      {', '.join(qtypes)}")
  print(f"解析器:      {len(resolvers)} "
        f"(Global={len(inventory.resolvers_by_region('Global'))}, "
        f"China={len(inventory.resolvers_by_region('China'))})")
  print(f"探测单元:    {total:,}")
  if inventory.rejected_domains:
    print(f"被拒域名行:  {len(inventory.rejected_domains)}")
  if inventory.rejected_resolvers:
    print(f"被拒解析器:  {len(inventory.rejected_resolvers)}")

  if args.dry_run:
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
  params = {
      "qtypes": qtypes,
      "timeout": cfg.timeout,
      "retries": cfg.retries,
      "concurrency": cfg.concurrency,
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

  # 并发度：未显式指定时按机器推导，并打印推导依据（可审计）
  if args.concurrency is None:
    rec = scheduler.recommend_concurrency()
    cfg = replace(cfg, concurrency=rec["suggested_async_concurrency"])
    print(f"并发度:      {cfg.concurrency} (自动推导)")
    print(f"  依据: CPUs={rec['derivation']['cpu_total']}, "
          f"Little's Law 需要 {rec['derivation']['little_law_needed']}, "
          f"内存允许 {rec['derivation']['memory_cap']}")
    if args.engine == "threads":
      print(f"  警告: threads 引擎安全上限约 {rec['thread_safe_concurrency']}，"
            f"每线程 25-40MB")
  else:
    print(f"并发度:      {cfg.concurrency} (手动指定)")
  print(f"执行引擎:    {args.engine}")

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

  plans = iter_plan(domains, qtypes, resolvers)
  try:
    counts = run_collection(
        ctx, plans, progress,
        concurrency=cfg.concurrency,
        timeout=cfg.timeout,
        retries=cfg.retries,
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
