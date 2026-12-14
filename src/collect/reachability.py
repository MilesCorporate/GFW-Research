"""跨平台可达性探测。

替换原来的两个实现：
  - `GFW_Location_IPBlocking.traceroute()` 调用 Windows 专有的 `tracert`，
    在 macOS/Linux 上直接 FileNotFoundError。
  - 用 scapy 发 SYN 探测 RST，需要 root 且每次循环 `conf.L3socket().close()`
    是无效操作。

本模块只用标准库：
  - TCP connect 探测：无需特权，能区分 RST（连接被拒绝 = 有响应，说明
    IP 可达但端口关闭或被阻断）与超时（无响应）。
  - ICMP：用 `socket.SOCK_DGRAM` + `IPPROTO_ICMP` 走非特权 ping
    （Linux/macOS 行为不一致，因此失败时明确记为 unsupported 而不是假装成功）。

**诚实性**：TCP connect 成功只证明"按当时路由能建立连接"，不证明"未被
审查"。超时也不能区分"网络不可达"和"被静默丢包"。因此本模块只输出
原始事实，不给出"被封"结论；后者属于 evidence 层。
"""

from __future__ import annotations

import errno
import platform
import socket
import sys
import time
from pathlib import Path
from typing import Any


def _classify_connect_error(exc: OSError) -> str:
  """把 TCP connect 的失败原因分类。

  这些区分对判定很重要：
    - connection_refused: 收到 RST，IP 层可达且未被静默丢弃
    - timeout: 无任何响应，无法区分"丢包"与"阻断"
    - network_unreachable / host_unreachable: 路由层明确不可达
  """
  mapping = {
      errno.ECONNREFUSED: "connection_refused",
      errno.ETIMEDOUT: "timeout",
      errno.ENETUNREACH: "network_unreachable",
      errno.EHOSTUNREACH: "host_unreachable",
      errno.EACCES: "permission_denied",
      errno.EADDRNOTAVAIL: "address_not_available",
      errno.EAFNOSUPPORT: "address_family_unsupported",
      errno.ECONNRESET: "connection_reset",
  }
  return mapping.get(exc.errno, f"os_error_{exc.errno}")


def tcp_connect_probe(ip: str,
                      port: int,
                      *,
                      timeout: float = 3.0) -> dict[str, Any]:
  """对 (ip, port) 做一次 TCP connect 探测。

  返回纯事实字典，不推断。耗时单位毫秒。
  """
  family = socket.AF_INET6 if ":" in ip else socket.AF_INET
  sockaddr: Any = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)

  result: dict[str, Any] = {
      "ip": ip,
      "port": port,
      "family": "ipv6" if family == socket.AF_INET6 else "ipv4",
  }
  started = time.perf_counter()
  sock = socket.socket(family, socket.SOCK_STREAM)
  sock.settimeout(timeout)
  try:
    sock.connect(sockaddr)
  except socket.timeout:
    result["outcome"] = "timeout"
  except OSError as exc:
    result["outcome"] = _classify_connect_error(exc)
    result["os_error"] = {"errno": exc.errno, "message": str(exc)[:300]}
  else:
    result["outcome"] = "connected"
    try:
      result["peer"] = sock.getpeername()[0]
    except OSError:
      pass
  finally:
    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)
    sock.close()
  return result


def resolve_host(domain: str) -> dict[str, Any]:
  """用系统解析器解析域名，记录成功与失败。

  这是"本机视角"的解析结果，与远端解析器的结果比对才有意义 ——
  单独一个系统解析结果不能作为污染证据。
  """
  result: dict[str, Any] = {"domain": domain}
  started = time.perf_counter()
  try:
    infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
  except socket.gaierror as exc:
    result["outcome"] = "resolution_failed"
    result["gaierror"] = {"errno": exc.errno, "message": str(exc)[:300]}
  except OSError as exc:
    result["outcome"] = "os_error"
    result["os_error"] = {"errno": exc.errno, "message": str(exc)[:300]}
  else:
    addrs: list[str] = []
    families: set[str] = set()
    for info in infos:
      addr = info[4][0]
      if addr not in addrs:
        addrs.append(addr)
        families.add("ipv6" if info[0] == socket.AF_INET6 else "ipv4")
    result["outcome"] = "resolved"
    result["addresses"] = addrs
    result["families"] = sorted(families)
  finally:
    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)
  return result


def probe_icmp_support() -> dict[str, Any]:
  """检测本机是否支持非特权 ICMP。用于诚实上报"这项没测"。"""
  info: dict[str, Any] = {"platform": platform.system()}
  try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM,
                         socket.IPPROTO_ICMP)
  except (OSError, AttributeError) as exc:
    info["supported"] = False
    info["reason"] = type(exc).__name__
    info["message"] = str(exc)[:200]
    return info
  sock.close()
  info["supported"] = True
  return info


# ---------------------------------------------------------------------------
# CLI：独立的可达性预检
# ---------------------------------------------------------------------------


def _probe_resolver_inventory(resolvers_file: Path,
                              *,
                              port: int = 53,
                              timeout: float = 3.0,
                              concurrency: int = 32) -> dict[str, Any]:
  """对解析器清单里的每个地址做一次 TCP/53 探测。"""
  import concurrent.futures

  from .inventory import load_resolvers

  resolvers, rejected = load_resolvers(resolvers_file)
  targets: list[tuple[str, str, str]] = []
  for r in resolvers:
    for addr in r.addresses():
      targets.append((addr, r.provider, r.region))

  results: list[dict[str, Any]] = []
  with concurrent.futures.ThreadPoolExecutor(
      max_workers=max(1, concurrency)) as pool:
    futures = {
        pool.submit(tcp_connect_probe, addr, port, timeout=timeout):
            (provider, region)
        for addr, provider, region in targets
    }
    for fut in concurrent.futures.as_completed(futures):
      provider, region = futures[fut]
      probe = fut.result()
      probe["provider"] = provider
      probe["region"] = region
      results.append(probe)

  results.sort(key=lambda r: (r.get("region", ""), r["ip"]))
  by_outcome: dict[str, int] = {}
  for r in results:
    by_outcome[r.get("outcome", "unknown")] = (
        by_outcome.get(r.get("outcome", "unknown"), 0) + 1)

  by_region: dict[str, dict[str, int]] = {}
  for r in results:
    region = r.get("region", "Unknown")
    outcome = r.get("outcome", "unknown")
    by_region.setdefault(region, {}).setdefault(outcome, 0)
    by_region[region][outcome] += 1

  return {
      "port": port,
      "timeout": timeout,
      "rejected_resolvers": len(rejected),
      "targets": len(results),
      "by_outcome": dict(sorted(by_outcome.items())),
      "by_region": {k: dict(sorted(v.items()))
                    for k, v in sorted(by_region.items())},
      "icmp": probe_icmp_support(),
      "results": results,
  }


def main(argv: list[str] | None = None) -> int:
  """可达性预检 CLI。

  用途：在正式采集前确认"这个采集点到哪些解析器根本连不上"。
  连不上的解析器仍会被采集（会产生 timeout 记录），但知道它们不可达
  可以避免把"没测到"误读成"没有异常"。

  这是**独立工具**，不参与采集主流程：可达性是网络层事实，
  与 DNS 响应语义不同，混进采集记录会污染观测。
  """
  import argparse
  import json as _json

  p = argparse.ArgumentParser(
      prog="reachability",
      description="测量本采集点到各 DNS 解析器的 TCP/53 可达性"
                  "（只记录事实，不推断是否被封锁）")
  p.add_argument("--root", type=Path, default=None,
                 help="仓库根目录（默认从文件位置推导）")
  p.add_argument("--resolvers", type=Path, default=None,
                 help="解析器清单 CSV，默认 src/Import/dns_servers.csv")
  p.add_argument("--port", type=int, default=53)
  p.add_argument("--timeout", type=float, default=3.0)
  p.add_argument("--concurrency", type=int, default=32)
  p.add_argument("--json", action="store_true", help="以 JSON 输出")
  p.add_argument("--out", type=Path, default=None, help="输出路径")
  args = p.parse_args(argv)

  from .config import REPO_ROOT, RESOLVERS

  root = (args.root or REPO_ROOT).resolve()
  resolvers_file = args.resolvers or (root / RESOLVERS)
  if not resolvers_file.exists():
    print(f"error: 解析器清单不存在: {resolvers_file}", file=sys.stderr)
    return 2

  report = _probe_resolver_inventory(
      resolvers_file, port=args.port, timeout=args.timeout,
      concurrency=args.concurrency)

  if args.json or args.out:
    payload = _json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
      args.out.parent.mkdir(parents=True, exist_ok=True)
      args.out.write_text(payload, encoding="utf-8")
      print(f"报告已写入 {args.out}")
    else:
      print(payload)
    return 0

  print(f"采集点: {platform.node() or 'unknown'} ({platform.system()})")
  print(f"目标:   {report['targets']} 个地址 × TCP/{report['port']}"
        f"（超时 {report['timeout']}s）")
  print(f"结果:   {report['by_outcome']}")
  print("\n按区域:")
  for region, counts in report["by_region"].items():
    total = sum(counts.values())
    unreachable = (counts.get("timeout", 0)
                   + counts.get("network_unreachable", 0)
                   + counts.get("host_unreachable", 0))
    print(f"  {region:8s} 共 {total:2d}，不可达/超时 {unreachable:2d}  {counts}")
  icmp = report["icmp"]
  print(f"\n非特权 ICMP: {'支持' if icmp.get('supported') else '不支持'}"
        f" ({icmp.get('reason', 'ok')})")
  print("\n注意：超时无法区分'丢包'与'主动阻断'；"
        "本工具只报可达性事实，不下封锁结论。")
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
