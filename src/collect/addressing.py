"""IP 地址分类 —— 单一事实来源。

判定"D 个答案是公网地址还是黑洞/保留段"这件事，全仓库必须用同一套规则。
此前 `evidence.py` 和 `calibrate/build_baseline.py` 各写了一份，
两边的保留段列表**不一致**：

- `evidence.py` 收录了 `192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`、
  `2001:db8::/32`（RFC 5737 / 3849 文档保留段）
- `build_baseline.py` 没有收录

后果：如果某个解析器对某域名返回 `192.0.2.10`，基准会把它判为
`public`，于是它**可以进入 consensus 被当作可信真值**，而 R2 又把
同样的地址判为 `reserved`。同一份数据在两处得到相反结论。

本模块只做分类，不做判定。"这个地址意味着什么"属于各自的规则层。

## 分类含义

============  ============================================================
类别           含义
============  ============================================================
``public``    可在公网路由的全局地址
``blackhole`` 未指定地址（0.0.0.0 / ::）—— 审查语境下是**阻断信号**
``loopback``  环回地址（127.0.0.0/8 / ::1）
``private``   RFC 1918 / ULA 私有地址（企业内网解析可能合法出现）
``reserved``  其它保留段（文档段、CGNAT、组播、链路本地、保留高位）
``invalid``   不是合法 IP 字符串
============  ============================================================
"""

from __future__ import annotations

from ipaddress import ip_address, ip_network

# 出现在公共域名的 A/AAAA 答案中即为异常（但强度不同，见下）。
# 顺序无关：分类时按此表遍历，先命中先返回。
# 真正的私有地址段（RFC 1918 + IPv6 ULA）。
# 单独列出是为了在分类时优先判为 "private" —— `ipaddress` 模块把
# RFC 5737 文档段也标成 is_private，若只看 is_private 会把它们混为私有。
PRIVATE_NETWORKS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
)

# 其它非公网段：保留 / 文档段 / CGNAT / 链路本地 / 组播 等。
RESERVED_NETWORKS_EXTRA = (
    "0.0.0.0/8",      # "本网络"；0.0.0.0 单列出来当 blackhole
    "100.64.0.0/10",  # RFC 6598 CGNAT
    "127.0.0.0/8",    # 环回
    "169.254.0.0/16", # 链路本地
    "192.0.0.0/24",   # IETF 协议分配
    "192.0.2.0/24",   # RFC 5737 TEST-NET-1
    "198.18.0.0/15",  # RFC 2544 基准测试
    "198.51.100.0/24",# RFC 5737 TEST-NET-2
    "203.0.113.0/24", # RFC 5737 TEST-NET-3
    "224.0.0.0/4",    # 组播
    "240.0.0.0/4",    # 保留
    "::/128",         # 未指定
    "::1/128",        # 环回
    "fe80::/10",      # 链路本地
    "ff00::/8",       # 组播
    "2001:db8::/32",  # RFC 3849 文档段
)

NON_PUBLIC_NETWORKS = PRIVATE_NETWORKS + RESERVED_NETWORKS_EXTRA

_PRIVATE = tuple(ip_network(net) for net in PRIVATE_NETWORKS)
_RESERVED = tuple(ip_network(net) for net in RESERVED_NETWORKS_EXTRA)


def classify_address(value: str) -> str:
  """把 IP 字符串分类为 public / blackhole / loopback / private /
  reserved / invalid。

  `blackhole` 单独一类，是因为 0.0.0.0 / :: 在审查语境下是**阻断信号**
  （DNS 黑洞），语义与普通保留段不同 —— 前者是"被黑洞掉"，
  后者可能只是内网解析或文档地址。

  无法解析的字符串返回 ``invalid``，不抛异常（调用方要统计它，
  而不是让整批数据因一个坏值崩掉）。
  """
  try:
    addr = ip_address(value)
  except (ValueError, TypeError):
    return "invalid"

  if addr.is_unspecified:
    return "blackhole"
  if addr.is_loopback:
    return "loopback"

  def _in(networks: tuple) -> bool:
    # 必须版本一致，否则 ip_address in ip_network 会抛 TypeError
    return any(addr.version == net.version and addr in net
               for net in networks)

  # 显式私有段优先：ipaddress 会把 RFC 5737 文档段也标成 is_private，
  # 只看 is_private 会让"文档地址"和"内网地址"混为一谈。
  if _in(_PRIVATE):
    return "private"
  if _in(_RESERVED):
    return "reserved"

  # 不在显式列表里但被 ipaddress 判为私有（未来新增的段）
  if addr.is_private:
    return "private"
  return "public"


def split_public(
    values: list[str]) -> tuple[list[str], list[dict[str, str]]]:
  """把地址列表拆成 (公网地址, 非公网地址+分类)。

  非公网地址不是"脏数据"，而是需要被显式引用为信号的观测结果 ——
  基准不能把 0.0.0.0 当成可信真值，也不能把它的存在悄悄抹掉。
  """
  public: list[str] = []
  flagged: list[dict[str, str]] = []
  for value in values:
    kind = classify_address(value)
    if kind == "public":
      public.append(value)
    else:
      flagged.append({"ip": value, "class": kind})
  return public, flagged
