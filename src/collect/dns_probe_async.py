"""异步 DNS 探针：单线程事件循环驱动数千并发查询。

## 为什么需要它

先纠正一个本仓库开发过程中的**错误结论**：早期用
`resource.getrusage().ru_maxrss` 测内存，得出「每线程 25-42MB、
512 并发要 36GB」。这是错的 —— `ru_maxrss` 是进程历史峰值且从不下降，
并且 macOS 线程栈是惰性分配，未触及的栈页不计入 RSS。

用真实 RSS（`benchmarks/memprobe.py`）实测，线程数 256/512/1000/2000
的内存增量分别是 +0.0/+0.4/+0.7/+5.0 MB；asyncio 在同样并发档位下
增量均约 0.1 MB。**内存不是瓶颈**，两种模型的吞吐也基本持平。

选 asyncio 的理由是工程性的：
  - 事件循环单线程，无调度抖动，尾延迟更稳定
  - fd 生命周期集中管理，便于将来做 socket 复用
  - **阻塞调用会立刻卡住整个循环而暴露出来**，而不是悄悄占住一个线程

真实的吞吐瓶颈是**对端限速**：实测并发从 512 提到 1024，
吞吐停在约 313 ops/s 不再增长。

## 设计

- 事件循环**单线程**，不含任何阻塞调用
- 只维持 `concurrency` 个在飞任务（滚动窗口）。早期实现一次性
  `ensure_future` 全部计划，task 对象按计划数分配 —— 20 万个待执行
  task 就要 233 MiB，全量计划（70 万单元）约 816 MiB。
- 结果通过有界队列交给独立的写盘线程（背压自然生效）
- 断点库操作也在写盘线程里做，探测路径完全不碰 SQLite
- 保留同步 `probe_dns()` 供测试与单次调用；两者共享 `dns_wire` 编解码

## 诚实性不变

异步只改变"怎么等"，不改变"记录什么"。
`collect_async` 产出的 record 与同步版本字段完全一致，
同一份 `evidence.py` 可以无差别处理。
"""

from __future__ import annotations

import asyncio
import random
import socket
import time
from typing import Any, Iterable

from . import dns_wire
from .dns_probe import _check_echo, _message_to_dict, randomize_case
from .dns_wire import DNSDecodeError

# 每次查询建立/销毁 socket 的内核开销约 170KB 峰值（实测 4000=672MB）。
# 对短查询这是可接受的；若要长期维持万级并发，应改用连接复用池。
DEFAULT_EDNS_BUFFER = 4096


async def query_tcp_async(resolver_ip: str,
                          query: bytes,
                          *,
                          timeout: float = 3.0,
                          port: int = 53) -> dict[str, Any]:
  """异步 TCP 查询。语义与同步版 `query_tcp` 完全一致。"""
  loop = asyncio.get_running_loop()
  family = socket.AF_INET6 if ":" in resolver_ip else socket.AF_INET
  sockaddr: Any = (resolver_ip, port, 0, 0) if family == socket.AF_INET6 \
      else (resolver_ip, port)
  framed = dns_wire.frame_tcp_message(query)

  result: dict[str, Any] = {"transport": "tcp", "query_bytes": len(query)}
  started = time.perf_counter()
  sock = socket.socket(family, socket.SOCK_STREAM)
  sock.setblocking(False)
  try:
    await asyncio.wait_for(loop.sock_connect(sock, sockaddr), timeout)
    await asyncio.wait_for(loop.sock_sendall(sock, framed), timeout)
    result["send_ms"] = round((time.perf_counter() - started) * 1000, 3)

    buffer = b""
    msg = None
    deadline = time.monotonic() + timeout
    while True:
      remaining = deadline - time.monotonic()
      if remaining <= 0:
        result["outcome"] = "timeout"
        return result
      chunk = await asyncio.wait_for(loop.sock_recv(sock, 65535), remaining)
      if not chunk:
        result["outcome"] = "unexpected_eof"
        return result
      buffer += chunk
      try:
        msg, consumed = dns_wire.try_parse_tcp_frame(buffer)
      except DNSDecodeError as exc:
        result["outcome"] = "malformed_response"
        result["decode_error"] = str(exc)[:500]
        return result
      if msg is not None:
        result["response_bytes"] = consumed - 2
        result["response_sha256"] = _sha256(buffer[2:consumed])
        break

  except asyncio.TimeoutError:
    result["outcome"] = "timeout"
  except OSError as exc:
    result["outcome"] = _classify_os_error(exc)
  else:
    result["outcome"] = "response"
    result["response"] = _message_to_dict(msg)
  finally:
    result.setdefault("total_ms",
                      round((time.perf_counter() - started) * 1000, 3))
    sock.close()
  return result


async def probe_dns_async(domain: str,
                          qtype: str,
                          resolver_ip: str,
                          *,
                          timeout: float = 3.0,
                          retries: int = 1,
                          edns_buffer: int | None = DEFAULT_EDNS_BUFFER,
                          use_0x20: bool = True,
                          rng: random.Random | None = None,
                          tcp_fallback: bool = True,
                          port: int = 53) -> dict[str, Any]:
  """异步版本的单次探测。返回值结构与同步版 `probe_dns` 完全一致。"""
  rng = rng or random.Random()
  qtype_upper = qtype.upper()
  if qtype_upper not in dns_wire.QTYPE_NAMES:
    raise ValueError(f"unsupported qtype: {qtype!r}")
  qtype_code = dns_wire.QTYPE_NAMES[qtype_upper]

  family = socket.AF_INET6 if ":" in resolver_ip else socket.AF_INET
  loop = asyncio.get_running_loop()
  attempts: list[dict[str, Any]] = []
  # 与同步版一致：循环外初始化，避免超时分支跳过赋值后未绑定。
  tcp_info: dict[str, Any] | None = None

  for attempt_no in range(retries + 1):
    query_id = rng.getrandbits(16)
    wire_name = randomize_case(domain, rng) if use_0x20 else domain

    try:
      query = dns_wire.build_query(query_id, wire_name, qtype_code,
                                   edns_buffer=edns_buffer)
    except DNSDecodeError as exc:
      raise ValueError(f"cannot encode {domain!r}: {exc}") from exc

    attempt: dict[str, Any] = {
        "attempt": attempt_no,
        "query_id": query_id,
        "wire_qname": wire_name,
        "query_bytes": len(query),
        "query_sha256": _sha256(query),
    }
    started = time.perf_counter()
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setblocking(False)
    sockaddr: Any = ((resolver_ip, port, 0, 0) if family == socket.AF_INET6
                     else (resolver_ip, port))
    try:
      try:
        # 用 connect + sendall 与同步版 `probe_dns` 保持语义一致：
        # connect 之后内核会把 ICMP port unreachable 报成 ECONNREFUSED，
        # 未连接的 socket 则只能等到超时 —— 这会让两个引擎对
        # "解析器端口不可达" 给出不同结论。
        #
        # （曾怀疑 sock_connect 会泄漏内存，用 ru_maxrss 测得 7.6GB；
        #  用真实 RSS 复测只有 +2MB，那个数字是峰值指标误报。）
        await loop.sock_connect(sock, sockaddr)
        await loop.sock_sendall(sock, query)
        attempt["send_ms"] = round((time.perf_counter() - started) * 1000, 3)

        payload = await _recv_with_timeout(loop, sock, timeout)
        attempt["total_ms"] = round((time.perf_counter() - started) * 1000, 3)
      except OSError as exc:
        # 与同步版 probe_dns 的字段约定**逐字段一致**：outcome 给出分类，
        # os_error 保留原始 errno 与消息。
        #
        # 早期这里刻意不写 os_error（注释还声称"与同步版一致"），
        # 结果是两个引擎只在 connection-refused 路径结构相同；
        # 遇到 EACCES/ENETUNREACH/EHOSTUNREACH 就分叉，下游无法统一处理。
        # `tests/test_concurrency.py::TestEngineEquivalence` 现在覆盖
        # 这些错误码。
        attempt["total_ms"] = round((time.perf_counter() - started) * 1000, 3)
        attempt["outcome"] = _classify_os_error(exc)
        attempt["os_error"] = {"errno": exc.errno,
                               "message": str(exc)[:500]}
        attempts.append(attempt)
        continue
    finally:
      sock.close()

    if payload is None:
      attempt["outcome"] = "timeout"
      attempts.append(attempt)
      continue

    attempt["response_bytes"] = len(payload)
    attempt["response_sha256"] = _sha256(payload)

    try:
      msg = dns_wire.parse_message(payload)
    except DNSDecodeError as exc:
      attempt["outcome"] = "malformed_response"
      attempt["decode_error"] = str(exc)[:500]
      attempts.append(attempt)
      continue

    attempt["outcome"] = "response"
    attempt["response"] = _message_to_dict(msg)
    attempt["echo"] = _check_echo(msg, query_id, wire_name, qtype_code)
    attempts.append(attempt)

    # TCP 回退：与同步版语义一致（见 dns_probe._do_tcp_fallback）
    if tcp_fallback and msg.tc:
      tcp = await query_tcp_async(resolver_ip, query, timeout=timeout,
                                  port=port)
      tcp_info = _summarize_tcp_fallback(
          tcp, query_id, wire_name, qtype_code,
          udp_answer_count=len(msg.answers))
    break

  result = {
      "resolver_ip": resolver_ip,
      "family": "ipv6" if family == socket.AF_INET6 else "ipv4",
      "qtype": qtype_upper,
      "edns_buffer": edns_buffer,
      "use_0x20": use_0x20,
      "attempts": attempts,
      "outcome": attempts[-1]["outcome"] if attempts else "no_attempt",
  }
  if tcp_info is not None:
    result["tcp_fallback"] = tcp_info
  return result


def _summarize_tcp_fallback(tcp: dict[str, Any],
                            query_id: int,
                            wire_name: str,
                            qtype_code: int,
                            *,
                            udp_answer_count: int) -> dict[str, Any]:
  """与同步版 `_do_tcp_fallback` 的字段约定完全一致。"""
  from .dns_probe import _check_echo_from_dict

  info: dict[str, Any] = {
      "triggered": True,
      "trigger_reason": "tc_bit_set",
      "udp_answer_count": udp_answer_count,
      "result": tcp,
      "resolved": False,
  }
  if tcp.get("outcome") == "response":
    response = tcp.get("response") or {}
    answers = response.get("answers") or []
    tcp_answer_count = sum(
        1 for rr in answers if rr.get("type") in ("A", "AAAA"))
    info["tcp_rcode_name"] = response.get("rcode_name")
    info["tcp_answer_count"] = tcp_answer_count
    # 与同步版 `_do_tcp_fallback` 判定完全一致：resolved 要求
    # TCP 真的给出 NOERROR + A/AAAA 记录，而不只是"有响应"。
    info["resolved"] = bool(response.get("rcode") == 0
                            and tcp_answer_count > 0)
    info["answer_grew"] = tcp_answer_count > udp_answer_count
    info["echo"] = _check_echo_from_dict(response, query_id, wire_name,
                                         qtype_code)
  else:
    info["failure_outcome"] = tcp.get("outcome")
  return info


async def _recv_with_timeout(loop: asyncio.AbstractEventLoop,
                              sock: socket.socket,
                              timeout: float) -> bytes | None:
  """带超时的 UDP 接收。超时返回 None（是"观测事实"，不是异常）。

  socket 已 connect，因此用 `sock_recv`（与同步版一致）。connect 状态下
  内核会把 ICMP port unreachable 报成 ConnectionRefusedError，
  转换为 OSError(ECONNREFUSED) 以与同步版的 errno 分类对齐。
  """
  try:
    return await asyncio.wait_for(loop.sock_recv(sock, 65535), timeout)
  except asyncio.TimeoutError:
    return None
  except ConnectionRefusedError:
    # 不要硬编码 111（那是 Linux 的 ECONNREFUSED；macOS 是 61）。
    # 用 errno.ECONNREFUSED 保证跨平台一致。
    import errno as _errno

    raise OSError(_errno.ECONNREFUSED, "connection refused")


def _classify_os_error(exc: OSError) -> str:
  import errno

  mapping = {
      errno.ECONNREFUSED: "connection_refused",
      errno.ENETUNREACH: "network_unreachable",
      errno.EHOSTUNREACH: "host_unreachable",
      errno.EACCES: "permission_denied",
      errno.EADDRNOTAVAIL: "address_not_available",
      errno.EAFNOSUPPORT: "address_family_unsupported",
  }
  return mapping.get(exc.errno, f"os_error_{exc.errno}")


def _sha256(data: bytes) -> str:
  import hashlib

  return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# 批量执行
# ---------------------------------------------------------------------------


async def _worker_probe(plan: Any,
                        semaphore: asyncio.Semaphore,
                        *,
                        timeout: float,
                        retries: int,
                        edns_buffer: int | None,
                        use_0x20: bool,
                        tcp_fallback: bool = True) -> tuple[Any, dict | None,
                                                            BaseException | None]:
  async with semaphore:
    try:
      probe = await probe_dns_async(
          plan.domain, plan.qtype, plan.resolver.primary,
          timeout=timeout, retries=retries,
          edns_buffer=edns_buffer, use_0x20=use_0x20,
          tcp_fallback=tcp_fallback)
      return plan, probe, None
    except BaseException as exc:  # noqa: BLE001 - 必须记录
      return plan, None, exc


async def collect_async(plans: Iterable[Any],
                        on_result,
                        *,
                        concurrency: int = 1000,
                        timeout: float = 3.0,
                        retries: int = 1,
                        edns_buffer: int | None = DEFAULT_EDNS_BUFFER,
                        use_0x20: bool = True,
                        tcp_fallback: bool = True) -> dict[str, int]:
  """异步执行全部探测计划。

  `on_result(plan, probe, error)` 在事件循环线程里被同步调用 ——
  它必须**不做阻塞操作**（写盘与 SQLite 应放到独立线程）。

  ## 为什么是"滚动窗口"而不是一次性建 task

  早期实现把所有计划一次性 `ensure_future` 掉。那个版本的注释声称
  「内存与并发解耦」，但 task 对象本身就是按**计划数**分配的：
  实测 200,000 个待执行 task 占 233 MiB，而一份典型全量计划是
  70 万单元（1 万域名 × 2 qtype × 35 解析器）—— 约 800 MiB 的
  纯 task 开销，且 `asyncio.Semaphore` 只是让它们"等"在内部，并不会
  阻止这些协程对象被创建。低并发 + 大计划是最坏的组合。

  现在只维持 `concurrency` 个在飞任务：完成一个再补一个。
  峰值内存与并发度成正比，与计划总量无关 —— 这才是原本想要的性质。

  返回按 outcome 分类的计数。
  """
  semaphore = asyncio.Semaphore(concurrency)
  counts: dict[str, int] = {}

  def bump(kind: str) -> None:
    counts[kind] = counts.get(kind, 0) + 1

  async def one(plan: Any) -> None:
    # `_worker_probe` 内部自带信号量；这里不再重复获取，
    # 否则 concurrency=1 时会自锁死。
    plan, probe, error = await _worker_probe(
        plan, semaphore, timeout=timeout, retries=retries,
        edns_buffer=edns_buffer, use_0x20=use_0x20,
        tcp_fallback=tcp_fallback)
    if error is not None:
      bump("error")
    else:
      bump(probe.get("outcome", "unknown"))
    on_result(plan, probe, error)

  # 滚动窗口：同时在飞的协程数不超过 concurrency。
  inflight: set[asyncio.Task] = set()
  try:
    for plan in plans:
      task = asyncio.ensure_future(one(plan))
      inflight.add(task)
      task.add_done_callback(inflight.discard)
      if len(inflight) >= concurrency:
        await asyncio.wait(inflight, return_when=asyncio.FIRST_COMPLETED)
    if inflight:
      await asyncio.wait(inflight)
  finally:
    for task in inflight:
      if not task.done():
        task.cancel()
    if inflight:
      await asyncio.gather(*inflight, return_exceptions=True)

  return counts


def run_collection_async(plans_provider,
                         on_result,
                         *,
                         concurrency: int = 1000,
                         **kwargs) -> dict[str, int]:
  """同步入口：在内部跑事件循环，方便调用方不必是 async 函数。"""
  return asyncio.run(
      collect_async(plans_provider(), on_result,
                    concurrency=concurrency, **kwargs))
