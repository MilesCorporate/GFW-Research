"""输入清单加载与校验。

修复原代码的三个问题:
  1. `GFW_Location_IPBlocking.get_dns_servers()` 取 `parts[0]`，而 CSV 首列是
     `Region`（值为 "Global"/"China"），会把 "Global" 当成 DNS 服务器 IP。
  2. `compareGroup.main()` 用 `csv.reader` 不跳表头，把 "domain" 当成待查询域名。
  3. 域名清单不做任何校验，空行/非法域/超长域会进入采集并被静默计入分母。
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

# RFC 1035 preferred syntax + 常见放宽（下划线用于 _dmarc 等）
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\.?$)"
    r"(?!-)"
    r"[A-Za-z0-9_-]{1,63}"
    r"(\.[A-Za-z0-9_-]{1,63})*"
    r"\.?$"
)


@dataclass(frozen=True)
class Resolver:
  """一个被测量的递归解析器。"""

  provider: str
  region: str
  ipv4: str | None
  ipv6: str | None
  # 在清单中的原始行号，便于回溯
  source_row: int = 0

  @property
  def primary(self) -> str:
    """进行 UDP 查询时使用的地址：优先 IPv4。"""
    return self.ipv4 or self.ipv6 or ""

  def addresses(self) -> list[str]:
    return [a for a in (self.ipv4, self.ipv6) if a]

  def key(self) -> str:
    return self.primary


@dataclass
class Inventory:
  domains: list[str] = field(default_factory=list)
  resolvers: list[Resolver] = field(default_factory=list)
  # 被跳过的行及其原因，必须保留 —— 这是"诚实上报"的一部分
  rejected_domains: list[tuple[int, str, str]] = field(default_factory=list)
  rejected_resolvers: list[tuple[int, str, str]] = field(default_factory=list)

  def resolvers_by_region(self, region: str) -> list[Resolver]:
    return [r for r in self.resolvers if r.region == region]


def is_valid_domain(domain: str) -> bool:
  """域名是否适合作为外部解析目标。

  比 RFC 更严格的地方: 拒绝单标签名 (如 "localhost"、"domain" 表头)。
  单标签名不在公共 DNS 中解析，查询它们只会产生无意义的 NXDOMAIN，
  并污染分母。
  """
  if not domain or len(domain) > 253:
    return False
  if domain in (".", "localhost"):
    return False
  if "." not in domain.rstrip("."):
    return False
  return bool(_DOMAIN_RE.match(domain))


def load_domains_from_json(path: Path) -> tuple[list[str], list[tuple[int, str, str]]]:
  """从 domains.list.v1 JSON 加载域名列表。

  相比 CSV，JSON 版本携带来源/快照/分组元数据，且域名已预先校验过。
  这里仍重新校验一遍：列表文件可能被手工改动。
  """
  import json

  data = json.loads(path.read_text(encoding="utf-8"))
  entries = data.get("domains")
  if entries is None:
    raise ValueError(f"JSON domain list missing 'domains': {path}")

  accepted: list[str] = []
  rejected: list[tuple[int, str, str]] = []
  seen: set[str] = set()
  for idx, entry in enumerate(entries, start=1):
    domain = str(entry.get("domain", "")).strip().lower().rstrip(".")
    if not domain:
      rejected.append((idx, "", "empty domain"))
      continue
    if not is_valid_domain(domain):
      rejected.append((idx, domain, "invalid domain syntax"))
      continue
    if domain in seen:
      rejected.append((idx, domain, "duplicate"))
      continue
    seen.add(domain)
    accepted.append(domain)
  return accepted, rejected


def load_domains(path: Path) -> tuple[list[str], list[tuple[int, str, str]]]:
  """读取域名清单。返回 (去重后的合法域名, 被拒绝的行)。

  去重保持首次出现顺序 —— 顺序影响采集节奏，需可复现。
  """
  if path.suffix.lower() == ".json":
    return load_domains_from_json(path)

  accepted: list[str] = []
  rejected: list[tuple[int, str, str]] = []
  seen: set[str] = set()

  with path.open("r", encoding="utf-8-sig", newline="") as fh:
    # sniff 出表头：如果第一行是字面量 "domain" 或含非域名内容，则跳过
    reader = csv.reader(fh)
    header_skipped = False
    for lineno, row in enumerate(reader, start=1):
      if not row:
        continue
      raw = row[0].strip()
      if not raw:
        rejected.append((lineno, "", "empty line"))
        continue
      if not header_skipped and not is_valid_domain(raw):
        # 只把首行的非域名内容当表头；后续非法行仍算拒绝
        header_skipped = True
        rejected.append((lineno, raw, "treated as header"))
        continue
      header_skipped = True
      lowered = raw.lower().rstrip(".")
      if not is_valid_domain(lowered):
        rejected.append((lineno, raw, "invalid domain syntax"))
        continue
      if lowered in seen:
        rejected.append((lineno, raw, "duplicate"))
        continue
      seen.add(lowered)
      accepted.append(lowered)

  return accepted, rejected


def load_resolvers(
    path: Path) -> tuple[list[Resolver], list[tuple[int, str, str]]]:
  """读取 DNS 服务器清单。按列名定位，绝不依赖列位置。"""
  resolvers: list[Resolver] = []
  rejected: list[tuple[int, str, str]] = []

  with path.open("r", encoding="utf-8-sig", newline="") as fh:
    reader = csv.DictReader(fh)
    if not reader.fieldnames:
      raise ValueError(f"resolver inventory has no header: {path}")

    fields = {name.strip().lower(): name for name in reader.fieldnames}
    for required in ("provider",):
      if required not in fields:
        raise ValueError(
            f"resolver inventory missing column {required!r}; "
            f"has {reader.fieldnames}")

    col_provider = fields["provider"]
    col_region = fields.get("region")
    col_v4 = fields.get("ipv4")
    col_v6 = fields.get("ipv6")

    for lineno, row in enumerate(reader, start=2):
      provider = (row.get(col_provider) or "").strip()
      region = (row.get(col_region) or "").strip() if col_region else "Unknown"

      ipv4 = _clean_ip((row.get(col_v4) or "").strip()) if col_v4 else None
      ipv6 = _clean_ip((row.get(col_v6) or "").strip()) if col_v6 else None

      if not provider:
        rejected.append((lineno, str(row), "missing provider"))
        continue
      if not ipv4 and not ipv6:
        rejected.append((lineno, str(row), "no usable address"))
        continue
      if ipv4 and ipaddress.ip_address(ipv4).version != 4:
        rejected.append((lineno, str(row), f"IPv4 column holds {ipv4}"))
        continue
      if ipv6 and ipaddress.ip_address(ipv6).version != 6:
        rejected.append((lineno, str(row), f"IPv6 column holds {ipv6}"))
        continue

      resolvers.append(
          Resolver(provider=provider, region=region, ipv4=ipv4, ipv6=ipv6,
                   source_row=lineno))

  return resolvers, rejected


def _clean_ip(value: str) -> str | None:
  if not value:
    return None
  try:
    return str(ipaddress.ip_address(value))
  except ValueError:
    return None


def load_inventory(domains_file: Path,
                   resolvers_file: Path) -> Inventory:
  domains, rejected_domains = load_domains(domains_file)
  resolvers, rejected_resolvers = load_resolvers(resolvers_file)
  return Inventory(domains=domains, resolvers=resolvers,
                   rejected_domains=rejected_domains,
                   rejected_resolvers=rejected_resolvers)


# 基线格式标签。R1 会把来源写进信号，便于审计"这条判据依据的是什么"。
BASELINE_CSV_SOURCE = "CorrectIPResult.csv (8.8.8.8 历史快照)"
BASELINE_JSON_SOURCE = "calibration.baseline.v1 (多解析器实测)"


def load_baseline(
    path: Path) -> tuple[dict[str, dict[str, set[str]]], str]:
  """加载"公认答案"基线，返回 (数据, 来源标签)。

  ## 两种格式

  1. **CSV**（`src/Import/CorrectIPResult.csv`）—— 历史快照。
     结构：每行 (Domain, DNS Server, IP Address, Type)。
     缺点：只有 8.8.8.8 一个视角、只有 IPv4、无时间戳。

  2. **JSON**（`calibrate.build_baseline` 产出的 `data/baseline.json`）
     —— 多解析器实测。结构见 `calibration.baseline.v1`。

  结构统一为 `{resolver_ip: {(domain, qtype): {ip, ...}}}`。

  为什么要带 qtype：CSV 基线只有 IPv4 记录，若把它的 AAAA 答案也拿来
  比对，任何正常 AAAA 都"完全不相交"，R1 会对所有 AAAA 查询误报。
  CSV 行里没有 qtype，只能从 `Type` 列推断；JSON 条目则天然带 qtype。

  ## 为什么按后缀分派

  早期实现无条件用 `csv.DictReader` 解析，喂 `baseline.json` 进去会抛
  `ValueError: unexpected baseline columns: ['{']` —— 于是 calibrate 辛苦
  产出的多解析器基准**没有任何消费方**，只有 CSV 单点快照真正参与判定。
  """
  empty: dict[str, dict[tuple[str, str], set[str]]] = {}
  if not path.exists():
    return empty, "none"

  if path.suffix.lower() == ".json":
    return _load_baseline_json(path), BASELINE_JSON_SOURCE
  return _load_baseline_csv(path), BASELINE_CSV_SOURCE


def _add(baseline: dict[str, dict[tuple[str, str], set[str]]],
         server: str, domain: str, qtype: str, ip: str) -> None:
  if not (domain and server and ip):
    return
  key = (domain.lower(), qtype.upper())
  baseline.setdefault(server, {}).setdefault(key, set()).add(ip)


def _load_baseline_csv(
    path: Path) -> dict[str, dict[tuple[str, str], set[str]]]:
  baseline: dict[str, dict[tuple[str, str], set[str]]] = {}
  with path.open("r", encoding="utf-8-sig", newline="") as fh:
    reader = csv.DictReader(fh)
    fields = {name.strip().lower(): name for name in (reader.fieldnames or [])}
    col_domain = fields.get("domain")
    col_server = fields.get("dns server") or fields.get("dns_server")
    col_ip = fields.get("ip address") or fields.get("ip_address")
    col_type = fields.get("type")
    if not (col_domain and col_server and col_ip):
      raise ValueError(f"unexpected baseline columns: {reader.fieldnames}")

    for row in reader:
      qtype = (row.get(col_type) or "").strip() if col_type else ""
      # Type 列写作 "IPv4"/"IPv6"，也可能是 "A"/"AAAA"
      qtype = {"ipv4": "A", "ipv6": "AAAA"}.get(qtype.lower(), qtype)
      if not qtype:
        # 没有类型列时按地址本身推断，避免把 IPv6 记到 A 名下
        ip = (row.get(col_ip) or "").strip()
        qtype = "AAAA" if ":" in ip else "A"
      _add(baseline,
           (row.get(col_server) or "").strip(),
           (row.get(col_domain) or "").strip(),
           qtype,
           (row.get(col_ip) or "").strip())
  return baseline


def _load_baseline_json(
    path: Path) -> dict[str, dict[tuple[str, str], set[str]]]:
  """加载 `calibration.baseline.v1`。

  每个 entry 形如::

      "104.com.tw|A": {
        "domain": "104.com.tw", "qtype": "A",
        "global_consensus": [...], "china_consensus": [...],
        "resolvers": {"8.8.8.8": {"ips": [...]}, ...}
      }

  优先级：
    - 有 `resolvers` 时，逐解析器取 `ips`（最精确，R1 能知道
      "这个解析器自己当时看到了什么"）。
    - 否则退回区域共识（`global_consensus` / `china_consensus`），
      但那样无法区分具体解析器，只能给该区域所有解析器都挂上。

  只收录 `consensus` / `low_support_consensus` / `china_only_consensus`
  这类"有明确答案"的条目；`unresolvable` / `nxdomain` 不是可比的答案。
  """
  baseline: dict[str, dict[tuple[str, str], set[str]]] = {}
  data = json.loads(path.read_text(encoding="utf-8"))
  if data.get("schema") != "calibration.baseline.v1":
    raise ValueError(
        f"unexpected baseline schema: {data.get('schema')!r} "
        f"(expected 'calibration.baseline.v1')")

  usable_status = {"consensus", "low_support_consensus",
                   "consensus_non_public", "low_support_non_public",
                   "china_only_consensus"}
  region_map = {
      r["ip"]: r.get("region", "") for r in data.get("resolvers", [])
  }

  for entry in (data.get("entries") or {}).values():
    if entry.get("status") not in usable_status:
      continue
    domain = entry.get("domain") or ""
    qtype = entry.get("qtype") or ""
    if not (domain and qtype):
      continue

    per_resolver = entry.get("resolvers") or {}
    added = False
    for server, info in per_resolver.items():
      ips = [ip for ip in (info.get("ips") or []) if ip]
      for ip in ips:
        _add(baseline, server, domain, qtype, ip)
        added = True
    if added:
      continue

    # 没有逐解析器数据时退回区域共识
    for field, region in (("global_consensus", "Global"),
                          ("china_consensus", "China")):
      ips = entry.get(field) or []
      for server, r in region_map.items():
        if r != region:
          continue
        for ip in ips:
          _add(baseline, server, domain, qtype, ip)

  return baseline
