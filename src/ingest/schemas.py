"""数据源 schema：用「列名 → 解析器」声明式描述每个数据源。

取代原来 6 个复制粘贴的 `CSV_DB_*.py`（`CSV_DB_2024_11` 与 `CSV_DB_2025_1`
的 diff 只有 4 行）。所有解析都按**列的语义**而非**列的位置**进行，
因此 CSV 列顺序变化不会静默错位 —— 旧代码用 `row[2]`/`row[3]`/`row[6]`
正是因为位置假设而全线取错列。

每个 schema 显式声明:
  - 必填列（缺失则整文件报错，而不是产出残缺文档）
  - 输出文档的字段
  - 哪些字段是多值（需要合并去重）
  - 该字段的解析器
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from . import fields


@dataclass(frozen=True)
class ColumnSpec:
  """一个输出字段的来源与解析方式。"""

  target: str
  # 候选源列名（按顺序取第一个存在的）
  sources: tuple[str, ...]
  parser: Callable[[Any], Any]
  # 多值字段在合并时按集合求并
  multi: bool = True
  # 该字段缺失时是否致命
  required: bool = False


@dataclass(frozen=True)
class SourceSchema:
  """一个数据源的完整描述。"""

  name: str
  columns: tuple[ColumnSpec, ...]
  # CSV 里必须存在的列（用于快速失败，避免产出空文档）
  required_columns: tuple[str, ...] = ()
  description: str = ""

  def resolve_columns(self, fieldnames: list[str]) -> dict[str, str]:
    """把本 schema 的**所有**源列名映射到文件里真实存在的列名。

    返回 {candidate_column: actual_column}。

    注意：不能匹配到第一个候选就 break。一个目标字段可能由多个源列
    合并而来（例如 ips 同时来自 result_ipv4 和 result_ipv6），
    漏掉任何一个都会静默丢数据。
    """
    actual = {name.strip(): name for name in fieldnames}
    # 大小写不敏感匹配，兼容 "Domain" vs "domain"
    lowered = {name.strip().lower(): name for name in fieldnames}
    out: dict[str, str] = {}
    for spec in self.columns:
      for candidate in spec.sources:
        if candidate in actual:
          out[candidate] = actual[candidate]
        elif candidate.lower() in lowered:
          out[candidate] = lowered[candidate.lower()]
    return out

  def missing_required(self, fieldnames: list[str]) -> list[str]:
    lowered = {name.strip().lower() for name in fieldnames}
    return [c for c in self.required_columns if c.lower() not in lowered]


# ---------------------------------------------------------------------------
# 解析器适配器：统一签名 (raw) -> 值
# ---------------------------------------------------------------------------


def _ips(raw: Any) -> Any:
  """IP 列表解析器。

  返回 `fields.ParseResult` 而不是裸 list —— 后者会丢掉 `rejected` 与
  `corrupted` 标记，让"源数据里有多少非法 IP"这件事彻底消失。
  `loader.parse_row` 能识别 ParseResult 并把被拒项计入 `field_issues`。

  这是"每条被拒都必须上报"原则的一部分：静默丢数据会让分母失真。
  """
  return fields.parse_ips(raw)


def _strs(raw: Any) -> list[str]:
  return fields.parse_list_of_str(raw)


def _str(raw: Any) -> str:
  return fields.parse_str(raw)


def _bool(raw: Any) -> bool | None:
  return fields.parse_bool(raw)


def _ip(raw: Any) -> Any:
  """单值 IP 校验器（用于 IP 阻断表的 `ip` 列）。

  返回 ParseResult，由 loader 把非法值计入 field_issues。
  早期用 `_str` 解析这一列，`1.2.3.4.5` 这类字符串会**原样入库**。
  """
  return fields.parse_single_ip(raw)


# ---------------------------------------------------------------------------
# Schema 定义
# ---------------------------------------------------------------------------

# China-Mobile DNS 污染采集结果（AfterDomainChange/China-Mobile/DNSPoisoning）
CM_DNSPOISONING = SourceSchema(
    name="cm_dnspoisoning",
    description="China-Mobile DNS 解析结果；每行一个 (timestamp, domain, dns_server)",
    required_columns=("timestamp", "domain", "dns_server"),
    columns=(
        ColumnSpec("timestamp", ("timestamp",), _str, multi=False,
                   required=True),
        ColumnSpec("domain", ("domain",), _str, multi=False, required=True),
        ColumnSpec("dns_server", ("dns_server",), _str, multi=False,
                   required=True),
        # 关键修复：旧代码写成 row[3] + row[4]，把两个列表字面量字符串
        # 直接相加，产出无法解析的 "['a']['b']"。
        ColumnSpec("ips", ("result_ipv4", "result_ipv6", "answers", "ips"),
                   _ips, multi=True),
    ),
)

# China-Telecom / BeforeDomainChange 的对比式表结构：
# 同一行同时含"境内结果"与"境外结果"，没有 dns_server 概念。
# 旧代码把 row[2]（china_result_ipv4）当成 dns_server，完全错位。
COMPARE_DNSPOISONING = SourceSchema(
    name="compare_dnspoisoning",
    description="境内外对比式 DNS 结果（电信 / 变更前）",
    required_columns=("timestamp", "domain"),
    columns=(
        ColumnSpec("timestamp", ("timestamp",), _str, multi=False,
                   required=True),
        ColumnSpec("domain", ("domain",), _str, multi=False, required=True),
        # 境内视角的回答
        ColumnSpec("china_ips", ("china_result_ipv4", "china_result_ipv6"),
                   _ips, multi=True),
        # 境外视角（对照）的回答
        ColumnSpec("global_ips", ("global_result_ipv4", "global_result_ipv6"),
                   _ips, multi=True),
        # 源数据自带的判定，原样保留但不当作结论
        ColumnSpec("source_is_poisoned", ("is_poisoned",), _bool, multi=False),
        ColumnSpec("source_is_poisoned_ipv4", ("is_poisoned_ipv4",), _bool,
                   multi=False),
        ColumnSpec("source_is_poisoned_ipv6", ("is_poisoned_ipv6",), _bool,
                   multi=False),
    ),
)

# 2024-11 / 2025-1 / 2025-2 的 DNS 结果（长表：每行一个 record_type）
# 注意：明确区分 record_type（查询类型 A/AAAA）与 dns_server（解析器地址）。
# 旧 Error_Codes.py 按 DNS 服务器地址族判定 record_type，导致 AAAA 全丢。
LONG_DNSPOISONING = SourceSchema(
    name="long_dnspoisoning",
    description="长表形式 DNS 结果（2024-11 / 2025-1 / 2025-2 / CompareGroup）",
    required_columns=("timestamp", "domain", "dns_server", "record_type"),
    columns=(
        ColumnSpec("timestamp", ("timestamp",), _str, multi=False,
                   required=True),
        ColumnSpec("domain", ("domain",), _str, multi=False, required=True),
        ColumnSpec("dns_server", ("dns_server",), _str, multi=False,
                   required=True),
        ColumnSpec("record_type", ("record_type",), _str, multi=False,
                   required=True),
        # 不同批次的列名不同：answers (2024-11/2025-x) vs ips (CompareGroup)
        ColumnSpec("ips", ("answers", "ips", "result_ipv4", "result_ipv6"),
                   _ips, multi=True),
        ColumnSpec("error_code", ("error_code",), _strs, multi=True),
        ColumnSpec("error_reason", ("error_reason",), _strs, multi=True),
    ),
)

# IP 层阻断结果（六个目录表头完全一致）
IP_BLOCKING = SourceSchema(
    name="ip_blocking",
    description="IP 层可达性探测结果",
    required_columns=("timestamp", "domain", "ip", "ip_type", "port",
                      "is_accessible"),
    columns=(
        ColumnSpec("timestamp", ("timestamp",), _str, multi=False,
                   required=True),
        ColumnSpec("domain", ("domain",), _str, multi=False, required=True),
        ColumnSpec("ip", ("ip",), _ip, multi=False, required=True),
        ColumnSpec("ip_type", ("ip_type",), _str, multi=False),
        ColumnSpec("port", ("port",), _str, multi=False),
        ColumnSpec("is_accessible", ("is_accessible",), _bool, multi=False),
    ),
)

# 2024-11 / 2025-1 / 2025-2 的 traceroute 结果（宽表，一条路由一行）
# 2025-2 多了一列 "DNS Server"，其余批次没有 —— 因此它必须是可选列。
TRACEROUTE_WIDE = SourceSchema(
    name="traceroute_wide",
    description="宽表 traceroute 结果（2024-11 / 2025-1 / 2025-2）",
    required_columns=("Domain", "IPv4"),
    columns=(
        ColumnSpec("domain", ("Domain", "domain"), _str, multi=False,
                   required=True),
        # 2025-2 才有；其他批次缺失时该字段不出现（不报错）
        ColumnSpec("dns_server", ("DNS Server", "dns_server"), _str,
                   multi=False),
        # IPv4 字段里是一条路径（逗号分隔），保持原串以便下游按路径解析
        ColumnSpec("paths_ipv4", ("IPv4",), _strs, multi=True),
        ColumnSpec("paths_ipv6", ("IPv6",), _strs, multi=True),
        ColumnSpec("rst_detected", ("RST Detected",), _strs, multi=True),
        ColumnSpec("redirection_detected", ("Redirection Detected",), _strs,
                   multi=True),
        ColumnSpec("invalid_ip", ("Invalid IP",), _strs, multi=True),
        ColumnSpec("error", ("Error",), _strs, multi=True),
    ),
)


ALL_SCHEMAS = {
    s.name: s
    for s in (CM_DNSPOISONING, COMPARE_DNSPOISONING, LONG_DNSPOISONING,
              IP_BLOCKING, TRACEROUTE_WIDE)
}


def get_schema(name: str) -> SourceSchema:
  try:
    return ALL_SCHEMAS[name]
  except KeyError:
    raise KeyError(
        f"unknown schema {name!r}; available: {sorted(ALL_SCHEMAS)}") from None
