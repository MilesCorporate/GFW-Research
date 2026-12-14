"""DNS 线格式 (wire format) 编解码 —— 只用标准库。

为什么不用 dnspython 的 `resolver.resolve()`:
  高层 API 在异常里就把证据丢了。要"诚实探测"，需要保留:
    - 响应来源地址 (可能是 ≠ 被查询服务器的第三方注入)
    - 事务 ID 是否匹配
    - 问题段是否原样回显 (0x20 大小写)
    - AA/TC/RA/AD/CD 各标志位
    - 每条记录的 TTL
    - authority / additional 段

这些是区分"污染"与"正常异常"的唯一依据。所以本模块自己编解码，
并把所有原始字段原样返回，不做任何判断。
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_PTR = 12
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_DNAME = 39
TYPE_OPT = 41

TYPE_NAMES = {
    TYPE_A: "A",
    TYPE_NS: "NS",
    TYPE_CNAME: "CNAME",
    TYPE_SOA: "SOA",
    TYPE_PTR: "PTR",
    TYPE_MX: "MX",
    TYPE_TXT: "TXT",
    TYPE_AAAA: "AAAA",
    TYPE_DNAME: "DNAME",
    TYPE_OPT: "OPT",
}

QTYPE_NAMES = {"A": TYPE_A, "AAAA": TYPE_AAAA, "CNAME": TYPE_CNAME,
               "NS": TYPE_NS, "MX": TYPE_MX, "TXT": TYPE_TXT}

RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
    6: "YXDOMAIN",
    7: "YXRRSET",
    8: "NXRRSET",
    9: "NOTAUTH",
    10: "NOTZONE",
}


class DNSDecodeError(ValueError):
  """报文无法解析。调用方应把它作为一条"观测事实"记录下来，而不是吞掉。"""


# ---------------------------------------------------------------------------
# 编码
# ---------------------------------------------------------------------------


def encode_name(name: str) -> bytes:
  """把域名编码成 DNS 标签序列。支持根域 (".") 与尾点。"""
  if name in ("", "."):
    return b"\x00"

  stripped = name[:-1] if name.endswith(".") else name
  if not stripped:
    return b"\x00"

  out = bytearray()
  for label in stripped.split("."):
    raw = label.encode("idna") if any(ord(c) > 127 for c in label) \
        else label.encode("ascii")
    if not raw:
      raise DNSDecodeError(f"empty label in {name!r}")
    if len(raw) > 63:
      raise DNSDecodeError(f"label longer than 63 bytes in {name!r}")
    out.append(len(raw))
    out.extend(raw)
  out.append(0)

  if len(out) > 255:
    raise DNSDecodeError(f"encoded name longer than 255 bytes: {name!r}")
  return bytes(out)


def build_query(query_id: int,
                qname: str,
                qtype: int,
                *,
                recursion_desired: bool = True,
                edns_buffer: int | None = None) -> bytes:
  """构造一条查询报文。

  `edns_buffer` 非 None 时追加 EDNS0 OPT 记录，声明 UDP 负载大小，
  使较大响应不会被截断 —— 截断会掩盖真实答案。
  """
  if not 0 <= query_id <= 0xFFFF:
    raise DNSDecodeError(f"query_id out of range: {query_id}")

  flags = 0x0100 if recursion_desired else 0x0000  # RD
  arcount = 1 if edns_buffer is not None else 0

  header = struct.pack("!HHHHHH", query_id, flags, 1, 0, 0, arcount)
  question = encode_name(qname) + struct.pack("!HH", qtype, 1)  # class IN

  body = header + question
  if edns_buffer is not None:
    # OPT: root name, type 41, class = UDP payload size, TTL = 0, no rdata
    body += b"\x00" + struct.pack("!HHIH", TYPE_OPT, edns_buffer, 0, 0)
  return body


# ---------------------------------------------------------------------------
# 解码
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ResourceRecord:
  name: str
  rtype: int
  rclass: int
  ttl: int
  rdata_raw: bytes
  data: Any = None
  # 名字里有非 ASCII 标签：name 是"尽力表示"，不能用于逐字节回显比较
  non_ascii_label: bool = False

  @property
  def type_name(self) -> str:
    return TYPE_NAMES.get(self.rtype, f"TYPE{self.rtype}")

  def as_dict(self) -> dict[str, Any]:
    out = {
        "name": self.name,
        "type": self.type_name,
        "ttl": self.ttl,
        "data": self.data if self.data is not None else self.rdata_raw.hex(),
    }
    if self.non_ascii_label:
      out["non_ascii_label"] = True
    return out


@dataclass(slots=True)
class DNSMessage:
  query_id: int
  flags: int
  counts: tuple[int, int, int, int]
  question: list[dict[str, Any]] = field(default_factory=list)
  answers: list[ResourceRecord] = field(default_factory=list)
  authority: list[ResourceRecord] = field(default_factory=list)
  additional: list[ResourceRecord] = field(default_factory=list)

  # --- 标志位 ---
  @property
  def qr(self) -> int:
    return (self.flags >> 15) & 1

  @property
  def opcode(self) -> int:
    return (self.flags >> 11) & 0xF

  @property
  def aa(self) -> int:
    return (self.flags >> 10) & 1

  @property
  def tc(self) -> int:
    return (self.flags >> 9) & 1

  @property
  def rd(self) -> int:
    return (self.flags >> 8) & 1

  @property
  def ra(self) -> int:
    return (self.flags >> 7) & 1

  @property
  def z(self) -> int:
    return (self.flags >> 4) & 0x7

  @property
  def rcode(self) -> int:
    return self.flags & 0xF

  @property
  def rcode_name(self) -> str:
    return RCODE_NAMES.get(self.rcode, f"RCODE{self.rcode}")

  def flags_dict(self) -> dict[str, int]:
    return {
        "qr": self.qr, "opcode": self.opcode, "aa": self.aa, "tc": self.tc,
        "rd": self.rd, "ra": self.ra, "z": self.z, "rcode": self.rcode,
    }

  def a_records(self) -> list[str]:
    """A/AAAA 记录的文本形式，顺序保留（顺序本身也是证据）。"""
    out = []
    for rr in self.answers:
      if rr.rtype in (TYPE_A, TYPE_AAAA) and rr.data is not None:
        out.append(rr.data)
    return out


def _decode_name(buf: bytes, offset: int,
                 max_jumps: int = 64) -> tuple[str, int]:
  """解码域名，处理压缩指针。返回 (name, 原始位置之后的下一个 offset)。"""
  labels: list[bytes] = []
  consumed: int | None = None
  pos = offset
  jumps = 0
  seen: set[int] = set()

  while True:
    if pos >= len(buf):
      raise DNSDecodeError(f"truncated name at offset {pos}")

    length = buf[pos]
    if length == 0:
      pos += 1
      if consumed is None:
        consumed = pos
      break

    top = length & 0xC0
    if top == 0xC0:  # 压缩指针
      if pos + 1 >= len(buf):
        raise DNSDecodeError(f"truncated compression pointer at {pos}")
      pointer = ((length & 0x3F) << 8) | buf[pos + 1]
      if consumed is None:
        consumed = pos + 2
      if pointer in seen:
        raise DNSDecodeError(f"compression pointer loop at {pointer}")
      if jumps >= max_jumps:
        raise DNSDecodeError("too many compression jumps")
      seen.add(pointer)
      jumps += 1
      pos = pointer
      continue

    if top:
      raise DNSDecodeError(f"unsupported label type 0x{top:02x} at {pos}")

    pos += 1
    if pos + length > len(buf):
      raise DNSDecodeError(f"truncated label at {pos}")
    labels.append(buf[pos:pos + length])
    pos += length

  # 解码时保留大小写 —— 0x20 编码校验依赖它。
  #
  # 非 ASCII 标签（IDN 的 UTF-8 形态，或损坏/伪造的标签）会被
  # "replace" 成 U+FFFD。这会让字节级比较必然不等，从而被 R3 误判成
  # "响应未回显查询"（severity=high）。这里显式记录这种情况，
  # 让规则层能区分"路径改写"与"我们无法逐字节表示这个名字"。
  parts: list[str] = []
  has_non_ascii = False
  for lbl in labels:
    try:
      parts.append(lbl.decode("ascii"))
    except UnicodeDecodeError:
      has_non_ascii = True
      parts.append(lbl.decode("ascii", "replace"))
  name = ".".join(parts)
  return name, consumed, has_non_ascii  # type: ignore[return-value]


def _decode_rdata(buf: bytes, rtype: int, offset: int,
                  rdlength: int) -> Any:
  """按类型解析 rdata。未知类型返回 None，调用方保留原始字节。"""
  end = offset + rdlength

  if rtype == TYPE_A:
    if rdlength != 4:
      raise DNSDecodeError(f"bad A rdata length {rdlength}")
    return ".".join(str(b) for b in buf[offset:end])

  if rtype == TYPE_AAAA:
    if rdlength != 16:
      raise DNSDecodeError(f"bad AAAA rdata length {rdlength}")
    parts = struct.unpack("!8H", buf[offset:end])
    # 简化表示，不做 :: 折叠以避免歧义
    return ":".join(f"{p:x}" for p in parts)

  if rtype in (TYPE_CNAME, TYPE_NS, TYPE_PTR, TYPE_DNAME):
    name, _, _non_ascii = _decode_name(buf, offset)
    return name

  if rtype == TYPE_MX:
    if rdlength < 3:
      raise DNSDecodeError("bad MX rdata")
    preference = struct.unpack("!H", buf[offset:offset + 2])[0]
    name, _, _non_ascii = _decode_name(buf, offset + 2)
    return {"preference": preference, "exchange": name}

  if rtype == TYPE_SOA:
    mname, pos, _na1 = _decode_name(buf, offset)
    rname, pos, _na2 = _decode_name(buf, pos)
    if pos + 20 > end:
      raise DNSDecodeError("truncated SOA rdata")
    serial, refresh, retry, expire, minimum = struct.unpack(
        "!IIIII", buf[pos:pos + 20])
    return {
        "mname": mname, "rname": rname, "serial": serial,
        "refresh": refresh, "retry": retry, "expire": expire,
        "minimum": minimum,
    }

  if rtype == TYPE_TXT:
    strings, pos = [], offset
    while pos < end:
      ln = buf[pos]
      pos += 1
      if pos + ln > end:
        raise DNSDecodeError("truncated TXT rdata")
      strings.append(buf[pos:pos + ln].decode("utf-8", "replace"))
      pos += ln
    return strings

  return None


def parse_message(buf: bytes) -> DNSMessage:
  """解析一条完整的 DNS 报文。任何结构性问题都抛 DNSDecodeError。"""
  if len(buf) < 12:
    raise DNSDecodeError(f"message shorter than header: {len(buf)} bytes")

  query_id, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", buf[:12])
  msg = DNSMessage(query_id=query_id, flags=flags, counts=(qd, an, ns, ar))

  pos = 12
  for _ in range(qd):
    name, pos, non_ascii = _decode_name(buf, pos)
    if pos + 4 > len(buf):
      raise DNSDecodeError("truncated question section")
    qtype, qclass = struct.unpack("!HH", buf[pos:pos + 4])
    pos += 4
    question: dict[str, Any] = {
        "name": name,
        "type": TYPE_NAMES.get(qtype, f"TYPE{qtype}"),
        "type_code": qtype,
        "class": qclass,
    }
    if non_ascii:
      # 名字含非 ASCII 标签：name 是"尽力表示"，不能用于逐字节回显比较
      question["non_ascii_label"] = True
    msg.question.append(question)

  def read_rrs(count: int) -> list[ResourceRecord]:
    nonlocal pos
    out: list[ResourceRecord] = []
    for _ in range(count):
      name, pos, non_ascii = _decode_name(buf, pos)
      if pos + 10 > len(buf):
        raise DNSDecodeError("truncated resource record header")
      rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", buf[pos:pos + 10])
      pos += 10
      if pos + rdlength > len(buf):
        raise DNSDecodeError(f"truncated rdata for {name} type {rtype}")
      rdata_start = pos
      pos += rdlength
      data = None
      try:
        data = _decode_rdata(buf, rtype, rdata_start, rdlength)
      except DNSDecodeError:
        data = None  # 保留原始字节，不因单个记录失败丢弃整条报文
      out.append(ResourceRecord(name=name, rtype=rtype, rclass=rclass,
                                ttl=ttl,
                                rdata_raw=buf[rdata_start:rdata_start +
                                              rdlength],
                                data=data,
                                non_ascii_label=non_ascii))
    return out

  msg.answers = read_rrs(an)
  msg.authority = read_rrs(ns)
  msg.additional = read_rrs(ar)
  return msg


def edns_info(msg: DNSMessage) -> dict[str, Any] | None:
  """从 additional 段提取 EDNS0 OPT 信息。"""
  for rr in msg.additional:
    if rr.rtype == TYPE_OPT:
      return {
          "udp_size": rr.rclass,
          "ext_rcode": (rr.ttl >> 24) & 0xFF,
          "version": (rr.ttl >> 16) & 0xFF,
          "flags": rr.ttl & 0xFFFF,
          "do": (rr.ttl >> 15) & 1,
      }
  return None


# ---------------------------------------------------------------------------
# TCP 传输 (RFC 1035 §4.2.2)
# ---------------------------------------------------------------------------


def frame_tcp_message(payload: bytes) -> bytes:
  """给 DNS 报文加 2 字节长度前缀，用于 TCP 传输。"""
  if len(payload) > 0xFFFF:
    raise DNSDecodeError(f"message too large for TCP framing: {len(payload)}")
  return struct.pack("!H", len(payload)) + payload


def try_parse_tcp_frame(buf: bytes) -> tuple[DNSMessage | None, int]:
  """从缓冲区头部解析一个 TCP 帧。

  返回 (消息 或 None, 已消费字节数)。
  数据不足时返回 (None, 0)，调用方应继续读取。
  """
  if len(buf) < 2:
    return None, 0
  (length,) = struct.unpack("!H", buf[:2])
  if length == 0:
    raise DNSDecodeError("zero-length DNS-over-TCP frame")
  if len(buf) < 2 + length:
    return None, 0
  message = parse_message(buf[2:2 + length])
  return message, 2 + length
