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
import time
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
