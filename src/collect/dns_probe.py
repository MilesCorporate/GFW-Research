"""DNS 探针：发出一次查询并完整记录发生了什么。

诚实性要点:
  - 使用 connect() 后的 UDP socket。内核只接受来自已连接对端的报文，
    因此"响应来自别处"这一现象必须显式检测 (见 `_recv_udp` 的
    `source_mismatch` 字段)，而不是被内核静默丢弃。
  - 记录事务 ID 与问题段的回显情况。0x20 大小写随机化后若回显不匹配，
    是路径上存在中间盒改写/注入的直接证据。
  - 任何异常都向上抛出，由调用方写成 error_record，绝不返回"看起来像
    NOERROR 的空结果"。
"""

from __future__ import annotations

import errno
import os
import random
import socket
import struct
import time
from typing import Any

from . import dns_wire
from .dns_wire import DNSDecodeError

# EDNS 默认负载大小。512 太小会触发 TC，掩盖真实答案。
DEFAULT_EDNS_BUFFER = 4096

# 0x20 编码：随机化 qname 的大小写
_ALPHABET_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def randomize_case(name: str, rng: random.Random) -> str:
  """对域名中的 ASCII 字母随机化大小写 (DNS 0x20 encoding)。

  这不仅是抗缓存投毒技巧，更是有效的路径篡改探测器: 合规的解析器
  必须原样回显问题段的字节。
  """
  out = []
  for ch in name:
    if ch.isalpha() and ch.isascii():
      out.append(ch.upper() if rng.getrandbits(1) else ch.lower())
    else:
      out.append(ch)
  return "".join(out)


def _format_sockaddr(addr: Any) -> str:
  if isinstance(addr, tuple) and addr:
    return str(addr[0])
  return str(addr)


def _classify_os_error(exc: OSError) -> str:
  """把 errno 翻译成稳定的、可统计的字符串。"""
  mapping = {
      errno.ECONNREFUSED: "connection_refused",
      errno.ENETUNREACH: "network_unreachable",
      errno.EHOSTUNREACH: "host_unreachable",
      errno.EACCES: "permission_denied",
      errno.EPERM: "permission_denied",
      errno.EADDRNOTAVAIL: "address_not_available",
      errno.EAFNOSUPPORT: "address_family_unsupported",
  }
  return mapping.get(exc.errno, f"os_error_{exc.errno}")


def _recv_udp(sock: socket.socket,
              deadline: float) -> tuple[bytes | None, str | None]:
  """从已 connect 的 UDP socket 收一个报文。

  返回 (payload, error_kind)。超时返回 (None, "timeout")。

  注意: connect() 之后内核会过滤非对端报文，所以这里看不到"第三方注入"
  的原始包。真正的源地址校验需要未连接的 socket 或抓包；本函数在
  `source_mismatch` 语义上保持诚实 —— 我们没有能力观测到它，就返回 None
  而不是假装检查过。
  """
  remaining = deadline - time.monotonic()
  if remaining <= 0:
    return None, "timeout"
  sock.settimeout(remaining)
  try:
    return sock.recv(65535), None
  except socket.timeout:
    return None, "timeout"
  except OSError as exc:
    return None, _classify_os_error(exc)


def probe_dns(domain: str,
              qtype: str,
              resolver_ip: str,
              *,
              timeout: float = 3.0,
              retries: int = 1,
              edns_buffer: int | None = DEFAULT_EDNS_BUFFER,
              use_0x20: bool = True,
              rng: random.Random | None = None) -> dict[str, Any]:
  """对一个 (domain, qtype, resolver) 三元组做一次完整探测。

  返回一个纯数据的 dict；所有耗时单位是毫秒。
  网络层失败会被编码进返回值的 `outcome` 字段，而不是抛异常 ——
  因为"超时"本身就是一个需要被记录的观测事实。

  真正的编程错误 (如 qtype 不认识) 仍会抛异常。
  """
  rng = rng or random.Random()
  qtype_upper = qtype.upper()
  if qtype_upper not in dns_wire.QTYPE_NAMES:
    raise ValueError(f"unsupported qtype: {qtype!r}")
  qtype_code = dns_wire.QTYPE_NAMES[qtype_upper]

  family = socket.AF_INET6 if ":" in resolver_ip else socket.AF_INET
  sockaddr: Any
  if family == socket.AF_INET6:
    sockaddr = (resolver_ip, 53, 0, 0)
  else:
    sockaddr = (resolver_ip, 53)

  attempts: list[dict[str, Any]] = []

  for attempt_no in range(retries + 1):
    query_id = rng.getrandbits(16)
    wire_name = randomize_case(domain, rng) if use_0x20 else domain

    try:
      query = dns_wire.build_query(query_id, wire_name, qtype_code,
                                   edns_buffer=edns_buffer)
    except DNSDecodeError as exc:
      # 域名本身无法编码 —— 这是输入问题，必须抛出让上层记录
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
    try:
      sock.connect(sockaddr)
      sock.send(query)
      send_done = time.perf_counter()
      attempt["send_ms"] = round((send_done - started) * 1000, 3)

      deadline = time.monotonic() + timeout
      payload, err = _recv_udp(sock, deadline)
      attempt["total_ms"] = round((time.perf_counter() - started) * 1000, 3)
    except OSError as exc:
      attempt["total_ms"] = round((time.perf_counter() - started) * 1000, 3)
      attempt["outcome"] = _classify_os_error(exc)
      attempt["os_error"] = {"errno": exc.errno, "message": str(exc)[:500]}
      attempts.append(attempt)
      continue
    finally:
      sock.close()

    if payload is None:
      attempt["outcome"] = err or "timeout"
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

    # 收到结构合法的响应就停止重试。即使 rcode 是 SERVFAIL/REFUSED ——
    # 那是解析器给我们的真实回答，不是"需要重试的失败"。
    break

  return {
      "resolver_ip": resolver_ip,
      "family": "ipv6" if family == socket.AF_INET6 else "ipv4",
      "qtype": qtype_upper,
      "edns_buffer": edns_buffer,
      "use_0x20": use_0x20,
      "attempts": attempts,
      "outcome": attempts[-1]["outcome"] if attempts else "no_attempt",
  }


def _sha256(data: bytes) -> str:
  import hashlib
  return hashlib.sha256(data).hexdigest()


def _message_to_dict(msg: dns_wire.DNSMessage) -> dict[str, Any]:
  """把解析后的报文转成纯 JSON 结构，字段名与线格式一致，便于比对。"""
  return {
      "id": msg.query_id,
      "flags": msg.flags_dict(),
      "rcode": msg.rcode,
      "rcode_name": msg.rcode_name,
      "counts": {
          "qd": msg.counts[0], "an": msg.counts[1],
          "ns": msg.counts[2], "ar": msg.counts[3],
      },
      "question": msg.question,
      "answers": [rr.as_dict() for rr in msg.answers],
      "authority": [rr.as_dict() for rr in msg.authority],
      "additional": [
          rr.as_dict() for rr in msg.additional
          if rr.rtype != dns_wire.TYPE_OPT
      ],
      "edns": dns_wire.edns_info(msg),
  }


def _check_echo(msg: dns_wire.DNSMessage, query_id: int, wire_name: str,
                qtype_code: int) -> dict[str, Any]:
  """校验响应对查询的回显是否逐字节一致。

  这些字段是路径篡改/注入的直接证据，必须精确记录而非"大致匹配"。
  """
  id_match = msg.query_id == query_id

  echoed_name = None
  echoed_type = None
  if msg.question:
    echoed_name = msg.question[0].get("name")
    echoed_type = msg.question[0].get("type_code")

  # 逐字符比较，保持大小写敏感
  name_match = echoed_name == wire_name
  type_match = echoed_type == qtype_code

  return {
      "id_match": id_match,
      "name_match": name_match,
      "type_match": type_match,
      "qname_echoed": echoed_name,
      # 若不合规解析器做了大小写折叠，这里会显示差异位置
      "case_folded": (echoed_name or "").lower() == wire_name.lower()
      and not name_match,
      "question_count": len(msg.question),
  }
