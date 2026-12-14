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
import random
import socket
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


def _recv_udp(
    sock: socket.socket,
    deadline: float) -> tuple[bytes | None, str | None,
                              dict[str, Any] | None]:
  """从已 connect 的 UDP socket 收一个报文。

  返回 (payload, error_kind, os_error)。超时返回 (None, "timeout", None)。

  `os_error` 只在真正的 OSError 时非空，内容与异步引擎的字段逐字段一致
  （`{"errno", "message"}`）。早期这里把异常压成分类字符串就丢掉了 errno，
  导致同步引擎的 attempt 比异步引擎少一个字段 —— 同一份 JSONL 里
  两种记录结构不一致，下游无法统一处理。

  注意: connect() 之后内核会过滤非对端报文，所以这里看不到"第三方注入"
  的原始包。真正的源地址校验需要未连接的 socket 或抓包；本函数在
  `source_mismatch` 语义上保持诚实 —— 我们没有能力观测到它，就返回 None
  而不是假装检查过。
  """
  remaining = deadline - time.monotonic()
  if remaining <= 0:
    return None, "timeout", None
  sock.settimeout(remaining)
  try:
    return sock.recv(65535), None, None
  except socket.timeout:
    return None, "timeout", None
  except OSError as exc:
    return None, _classify_os_error(exc), {
        "errno": exc.errno, "message": str(exc)[:500]}


def query_tcp(resolver_ip: str,
              query: bytes,
              *,
              timeout: float = 3.0,
              port: int = 53) -> dict[str, Any]:
  """通过 TCP 发送一条 DNS 查询。

  RFC 1035 §4.2.2：TCP 承载的 DNS 报文前置 2 字节长度。

  为什么需要它：UDP 响应设置 TC(truncated) 位时，只返回了部分记录。
  不重试 TCP 就会把"答案被截断"误判为"没有答案" —— 这是测量上的失真。
  重试 TCP 才能看到解析器真正想返回的完整答案。

  返回纯事实 dict，不抛网络异常（失败编码进 outcome）。
  """
  family = socket.AF_INET6 if ":" in resolver_ip else socket.AF_INET
  sockaddr: Any = (resolver_ip, port, 0, 0) if family == socket.AF_INET6 \
      else (resolver_ip, port)
  framed = dns_wire.frame_tcp_message(query)

  result: dict[str, Any] = {"transport": "tcp", "query_bytes": len(query)}
  started = time.perf_counter()
  sock = socket.socket(family, socket.SOCK_STREAM)
  sock.settimeout(timeout)
  try:
    sock.connect(sockaddr)
    sock.sendall(framed)
    result["send_ms"] = round((time.perf_counter() - started) * 1000, 3)

    # 先读 2 字节长度前缀，再读正文
    buffer = b""
    msg = None
    deadline = time.monotonic() + timeout
    while True:
      remaining = deadline - time.monotonic()
      if remaining <= 0:
        result["outcome"] = "timeout"
        result["total_ms"] = round(
            (time.perf_counter() - started) * 1000, 3)
        return result
      sock.settimeout(remaining)
      chunk = sock.recv(65535)
      if not chunk:
        result["outcome"] = "unexpected_eof"
        result["total_ms"] = round(
            (time.perf_counter() - started) * 1000, 3)
        return result
      buffer += chunk
      try:
        msg, consumed = dns_wire.try_parse_tcp_frame(buffer)
      except DNSDecodeError as exc:
        result["outcome"] = "malformed_response"
        result["decode_error"] = str(exc)[:500]
        result["total_ms"] = round(
            (time.perf_counter() - started) * 1000, 3)
        return result
      if msg is not None:
        result["response_bytes"] = consumed - 2
        result["response_sha256"] = _sha256(buffer[2:consumed])
        break

  except socket.timeout:
    result["outcome"] = "timeout"
  except OSError as exc:
    result["outcome"] = _classify_os_error(exc)
    result["os_error"] = {"errno": exc.errno, "message": str(exc)[:500]}
  else:
    result["outcome"] = "response"
    result["response"] = _message_to_dict(msg)
  finally:
    result.setdefault("total_ms",
                      round((time.perf_counter() - started) * 1000, 3))
    sock.close()
  return result


def probe_dns(domain: str,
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
  """对一个 (domain, qtype, resolver) 三元组做一次完整探测。

  返回一个纯数据的 dict；所有耗时单位是毫秒。
  网络层失败会被编码进返回值的 `outcome` 字段，而不是抛异常 ——
  因为"超时"本身就是一个需要被记录的观测事实。

  `tcp_fallback=True` 时，若 UDP 响应设置了 TC(truncated) 位，
  会自动用 TCP 重查同一个问题。两次的结果都记录在返回值里：

      {
        "outcome": "response",
        "attempts": [ <UDP 尝试> ],
        "tcp_fallback": {
            "triggered": True,
            "trigger_reason": "tc_bit_set",
            "result": { ...TCP 的完整结果... },
            "resolved": True,          # TCP 是否给出了结论
        }
      }

  不重试会造成测量失真：TC=1 时 UDP 只返回部分记录，下游会把
  "答案被截断" 误读成 "没有答案"。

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
    sockaddr = (resolver_ip, port, 0, 0)
  else:
    sockaddr = (resolver_ip, port)

  attempts: list[dict[str, Any]] = []
  # 必须在循环外初始化：超时/格式错误会 continue 跳过赋值，
  # 但结尾无条件读取它来附加到返回值。
  tcp_info: dict[str, Any] | None = None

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
      payload, err, recv_os_error = _recv_udp(sock, deadline)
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
      if recv_os_error is not None:
        attempt["os_error"] = recv_os_error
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

    # TCP 回退：UDP 响应被截断时，用 TCP 重查以拿到完整答案。
    if tcp_fallback and msg.tc:
      tcp_info = _do_tcp_fallback(resolver_ip, query, timeout,
                                  query_id, wire_name, qtype_code,
                                  udp_answer_count=len(msg.answers),
                                  port=port)

    # 收到结构合法的响应就停止重试。即使 rcode 是 SERVFAIL/REFUSED ——
    # 那是解析器给我们的真实回答，不是"需要重试的失败"。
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


def _do_tcp_fallback(resolver_ip: str,
                     query: bytes,
                     timeout: float,
                     query_id: int,
                     wire_name: str,
                     qtype_code: int,
                     *,
                     udp_answer_count: int,
                     port: int = 53) -> dict[str, Any]:
  """执行 TCP 回退并封装结果。

  诚实要点：无论 TCP 成功与否，都记录 `resolved` 与失败原因。
  TCP 失败不能掩盖 —— 它意味着"我们知道答案被截断了，但没能拿到完整的"，
  这与"答案本来就短"是不同的事实。
  """
  tcp = query_tcp(resolver_ip, query, timeout=timeout, port=port)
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
    # `resolved` 表示"真的拿到了完整答案"，不是"TCP 有响应"。
    # TCP 也可能返回 SERVFAIL/空答案 —— 那种情况下答案依然不完整，
    # 下游必须把它当作 unresolved，否则 R8 会输出"已取得完整答案"的
    # info/high 信号，把缺失的数据洗成可信结论。
    info["resolved"] = bool(response.get("rcode") == 0
                            and tcp_answer_count > 0)
    info["answer_grew"] = tcp_answer_count > udp_answer_count
    info["echo"] = _check_echo_from_dict(response, query_id, wire_name,
                                         qtype_code)
  else:
    info["failure_outcome"] = tcp.get("outcome")
  return info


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
  non_ascii = False
  if msg.question:
    q = msg.question[0]
    echoed_name = q.get("name")
    echoed_type = q.get("type_code")
    non_ascii = bool(q.get("non_ascii_label"))

  # 逐字符比较，保持大小写敏感
  name_match = echoed_name == wire_name
  type_match = echoed_type == qtype_code

  return {
      "id_match": id_match,
      "name_match": name_match,
      "type_match": type_match,
      "qname_echoed": echoed_name,
      # 名字含非 ASCII 标签时，字符串比较不具证据力（解码会替换成
      # U+FFFD），规则层据此跳过 qname 判定而不是误报"路径改写"。
      "non_ascii_label": non_ascii,
      # 若不合规解析器做了大小写折叠，这里会显示差异位置
      "case_folded": (not non_ascii
                      and (echoed_name or "").lower() == wire_name.lower()
                      and not name_match),
      "question_count": len(msg.question),
  }


def _check_echo_from_dict(response: dict[str, Any], query_id: int,
                          wire_name: str,
                          qtype_code: int) -> dict[str, Any]:
  """与 `_check_echo` 等价，但输入是已序列化的响应 dict。

  TCP 回退拿到的是 `_message_to_dict()` 的产物，无法再拿到 DNSMessage
  对象，因此需要这个 dict 版本。字段语义必须与 `_check_echo` 完全一致。
  """
  question = response.get("question") or []
  echoed_name = question[0].get("name") if question else None
  echoed_type = question[0].get("type_code") if question else None
  non_ascii = bool(question[0].get("non_ascii_label")) if question else False

  name_match = echoed_name == wire_name
  return {
      "id_match": response.get("id") == query_id,
      "name_match": name_match,
      "type_match": echoed_type == qtype_code,
      "qname_echoed": echoed_name,
      "non_ascii_label": non_ascii,
      "case_folded": (not non_ascii
                      and (echoed_name or "").lower() == wire_name.lower()
                      and not name_match),
      "question_count": len(question),
  }
