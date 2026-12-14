"""入库 CLI：把 Lib/ 下的历史数据流式写入 MongoDB。

用法:
    python -m ingest.ingest_cli --dry-run          # 只统计，不连库
    python -m ingest.ingest_cli --source cm_dnsp   # 入库单个数据源
    python -m ingest.ingest_cli                    # 全部数据源

设计：每个数据源显式声明目录与 schema；dry-run 可在没有 MongoDB 的
环境下验证解析正确性（本仓库开发时即如此）。
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .loader import IngestStats, ingest_directory
from .schemas import (CM_DNSPOISONING, COMPARE_DNSPOISONING, IP_BLOCKING,
                      SourceSchema)
from .traceroute import ingest_json_lines, iter_text_results


@dataclass(frozen=True)
class SourceJob:
  """一个待入库的数据源。"""

  key: str
  label: str
  directory: str          # 相对仓库根目录
  kind: str               # csv | text | jsonl
  schema: SourceSchema | None = None


JOBS: tuple[SourceJob, ...] = (
    SourceJob("cm_dnsp", "China-Mobile DNS 污染 (变更后)",
              "Lib/AfterDomainChange/China-Mobile/DNSPoisoning", "csv",
              CM_DNSPOISONING),
    SourceJob("ct_dnsp", "China-Telecom DNS 结果 (变更后)",
              "Lib/AfterDomainChange/China-Telecom/DNSPoisoning", "csv",
              COMPARE_DNSPOISONING),
    SourceJob("bdc_dnsp", "变更前 DNS 结果",
              "Lib/BeforeDomainChange/DNSPoisoning", "csv",
              COMPARE_DNSPOISONING),
    SourceJob("cm_gfwl", "China-Mobile GFWLocation (JSON 行)",
              "Lib/AfterDomainChange/China-Mobile/GFWLocation", "jsonl"),
    SourceJob("ct_gfwl", "China-Telecom GFWDeployed (文本)",
              "Lib/AfterDomainChange/China-Telecom/GFWDeployed", "text"),
    SourceJob("bdc_gfwl", "变更前 GFWLocation (文本)",
              "Lib/BeforeDomainChange/GFWLocation", "text"),
    SourceJob("ct_ipb", "China-Telecom IP 阻断",
              "Lib/AfterDomainChange/China-Telecom/IPBlocking", "csv",
              IP_BLOCKING),
    SourceJob("bdc_ipb", "变更前 IP 阻断",
              "Lib/BeforeDomainChange/IPBlocking", "csv", IP_BLOCKING),
    SourceJob("bdc_mac_ipb", "变更前 Mac IP 阻断",
              "Lib/BeforeDomainChange/Mac/IPBlocking", "csv", IP_BLOCKING),
    SourceJob("bdc_cg_ipb", "变更前对照组 IP 阻断",
              "Lib/BeforeDomainChange/CompareGroup/IPBlocking", "csv",
              IP_BLOCKING),
)

JOBS_BY_KEY = {job.key: job for job in JOBS}


class NullSink:
  """dry-run 用：只丢弃，用于验证解析而不写库。"""

  def insert_many(self, documents: list[dict[str, Any]],
                  ordered: bool = True) -> None:
    pass


MONGO_URI = "mongodb://127.0.0.1:27017/"
MONGO_DB = "MergedDatabase"
MONGO_COLLECTION = "Ingested"


def _make_mongo_sink(*, uri: str | None = None,
                     database: str | None = None,
                     collection: str | None = None):
  """构造真实的 MongoDB 写入目标。

  延迟导入 pymongo：这样 dry-run 和测试在没装 pymongo 的环境下也能跑。
  连接参数优先级：CLI 参数 > 环境变量 > 默认值（本地实例）。

  这里刻意不 import `legacy/Database/DBOperations.py` —— 那是已退役的
  历史模块（模块级就建立连接），活跃链路不该依赖它。
  """
  try:
    from pymongo import MongoClient
  except ImportError as exc:
    raise SystemExit(
        "无法导入 pymongo：真实入库需要安装 requirements.txt 中的 pymongo。"
        "若只想验证解析，请加 --dry-run。") from exc

  import os

  resolved_uri = (uri or os.environ.get("GFW_MONGO_URI") or MONGO_URI)
  db_name = (database or os.environ.get("GFW_MONGO_DB") or MONGO_DB)
  coll_name = (collection or os.environ.get("GFW_MONGO_COLLECTION")
               or MONGO_COLLECTION)

  return _CollectionSink(MongoClient(resolved_uri)[db_name][coll_name])


class _CollectionSink:
  """把 pymongo collection 适配成 BatchSink 协议。"""

  def __init__(self, collection) -> None:
    self.collection = collection

  def insert_many(self, documents: list[dict[str, Any]],
                  ordered: bool = True):
    if documents:
      return self.collection.insert_many(documents, ordered=ordered)
    return None


class CollectingSink:
  """收集前 N 条样例，用于 dry-run 展示。"""

  def __init__(self, sample_limit: int = 3) -> None:
    self.count = 0
    self.samples: list[dict[str, Any]] = []
    self.sample_limit = sample_limit

  def insert_many(self, documents: list[dict[str, Any]],
                  ordered: bool = True) -> None:
    self.count += len(documents)
    if len(self.samples) < self.sample_limit:
      need = self.sample_limit - len(self.samples)
      self.samples.extend(documents[:need])


def build_parser() -> argparse.ArgumentParser:
  p = argparse.ArgumentParser(
      prog="ingest_cli",
      description="把 Lib/ 下的历史测量数据流式入库（schema 驱动，带质检报告）")
  p.add_argument("--root", type=Path, default=None, help="仓库根目录")
  p.add_argument("--source", action="append", default=None,
                 choices=sorted(JOBS_BY_KEY),
                 help="只处理指定数据源，可重复")
  p.add_argument("--dry-run", action="store_true",
                 help="不写库，只解析并输出质检报告")
  p.add_argument("--uri", default=None,
                 help=f"MongoDB 连接串，默认 {MONGO_URI}"
                      "（也可用环境变量 GFW_MONGO_URI）")
  p.add_argument("--database", default=None,
                 help=f"目标数据库，默认 {MONGO_DB}"
                      "（也可用环境变量 GFW_MONGO_DB）")
  p.add_argument("--collection", default=None,
                 help=f"目标集合，默认 {MONGO_COLLECTION}"
                      "（也可用环境变量 GFW_MONGO_COLLECTION）")
  p.add_argument("--batch-size", type=int, default=5000)
  p.add_argument("--json", action="store_true", help="以 JSON 输出报告")
  p.add_argument("--out", type=Path, default=None, help="报告输出路径")
  return p


def run_job(job: SourceJob, root: Path, sink, *, batch_size: int,
            dry_run: bool) -> IngestStats:
  directory = root / job.directory
  if not directory.exists():
    stats = IngestStats()
    stats.files_failed = 1
    stats.errors.append(f"目录不存在: {directory}")
    return stats

  if job.kind == "csv":
    assert job.schema is not None
    return ingest_directory(directory, job.schema, sink,
                            pattern=(".csv",), batch_size=batch_size,
                            dry_run=dry_run)

  if job.kind == "jsonl":
    total = IngestStats()
    for path in sorted(directory.iterdir()):
      if path.is_file() and path.suffix.lower() == ".csv":
        total.merge(ingest_json_lines(path, sink, batch_size=batch_size,
                                      dry_run=dry_run))
    return total

  if job.kind == "text":
    total = IngestStats()
    for path in sorted(directory.iterdir()):
      if not path.is_file() or path.suffix.lower() != ".txt":
        continue
      file_stats = IngestStats()
      file_stats.files_read += 1
      batch: list[dict[str, Any]] = []

      def flush() -> None:
        nonlocal batch
        if batch:
          if not dry_run:
            sink.insert_many(batch, ordered=False)
          batch = []

      # 注意：iter_text_results 内部已经累加 rows_read / rows_written，
      # 这里不能再加一次（否则写入数会翻倍）。
      for record in iter_text_results(path, file_stats):
        batch.append(record)
        if len(batch) >= batch_size:
          flush()
      flush()
      total.merge(file_stats)
    return total

  raise ValueError(f"unknown job kind: {job.kind}")


def main(argv: list[str] | None = None) -> int:
  args = build_parser().parse_args(argv)

  if args.root:
    root = args.root.resolve()
  else:
    root = Path(__file__).resolve().parents[2]

  keys = args.source or [job.key for job in JOBS]
  reports: dict[str, Any] = {}
  overall = IngestStats()

  sink: Any
  if args.dry_run:
    sink = CollectingSink()
  else:
    # 延迟导入，dry-run 时不要求 pymongo 可用
    sink = _make_mongo_sink(uri=args.uri, database=args.database,
                            collection=args.collection)

  for key in keys:
    job = JOBS_BY_KEY[key]
    stats = run_job(job, root, sink, batch_size=args.batch_size,
                    dry_run=args.dry_run)
    overall.merge(stats)
    reports[key] = {"label": job.label, "directory": job.directory,
                    **stats.as_dict()}

  payload = {
      "root": str(root),
      "dry_run": args.dry_run,
      "overall": overall.as_dict(),
      "sources": reports,
  }

  text = json.dumps(payload, ensure_ascii=False, indent=2)
  if args.out:
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    print(f"报告已写入 {args.out}")

  if args.json:
    print(text)
  else:
    print("=" * 78)
    print(f"{'数据源':<14} {'文件':>6} {'行数':>10} {'写入':>10} "
          f"{'拒绝':>8} {'拒绝率':>8}")
    print("-" * 78)
    for key in keys:
      r = reports[key]
      print(f"{key:<14} {r['files_read']:>6} {r['rows_read']:>10} "
            f"{r['rows_written']:>10} {r['rows_rejected']:>8} "
            f"{r['reject_rate'] * 100:>7.2f}%")
    print("-" * 78)
    o = payload["overall"]
    print(f"{'合计':<14} {o['files_read']:>6} {o['rows_read']:>10} "
          f"{o['rows_written']:>10} {o['rows_rejected']:>8} "
          f"{o['reject_rate'] * 100:>7.2f}%")

    # 拒绝原因与字段质检是"诚实上报"的核心，必须打印
    for key in keys:
      r = reports[key]
      if r["reject_reasons"]:
        print(f"\n[{key}] 拒绝原因: {r['reject_reasons']}")
      if r["field_issues"]:
        print(f"[{key}] 字段质检: {r['field_issues']}")
      if r["errors"]:
        print(f"[{key}] 错误: {r['errors'][:3]}")

    if args.dry_run and isinstance(sink, CollectingSink) and sink.samples:
      print("\n样例（dry-run）:")
      for sample in sink.samples[:3]:
        print("  ", json.dumps(sample, ensure_ascii=False)[:200])

  return 0 if overall.files_failed == 0 else 1


if __name__ == "__main__":
  raise SystemExit(main())
