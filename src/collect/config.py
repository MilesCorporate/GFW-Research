"""配置与路径解析。

取代原先散落在各脚本里的硬编码绝对路径（/home/...、E:\\...、D:\\...）。
所有路径都从仓库根目录推导，并允许环境变量覆盖，便于换机/换数据集。

所有字段都是 `init=True`，因此可以用 `dataclasses.replace()` 覆盖。
早期版本把 `domains_file` / `resolvers_file` 声明为 `init=False`，
导致 `--domains` / `--resolvers` 一旦传入就抛 TypeError —— CLI 里
最常用的两个参数实际上是坏的。
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

ENV_ROOT = "GFW_ROOT"

# 仓库内置的种子域名清单（CSV，9000+ 域名，人工维护）。
SEED_DOMAINS = Path("src") / "Import" / "domains_list.csv"
RESOLVERS = Path("src") / "Import" / "dns_servers.csv"
# calibrate.domains 生成的带元数据清单；采集层优先使用它（若存在）。
CALIBRATED_DOMAINS = Path("data") / "domains_list.json"


def repo_root() -> Path:
  """仓库根目录。可用环境变量 GFW_ROOT 覆盖（测试与换机场景）。"""
  env = os.environ.get(ENV_ROOT)
  if env:
    return Path(env).expanduser().resolve()
  return REPO_ROOT


def default_domains_file(root: Path) -> Path:
  """优先使用校准后的 JSON 清单，回退到仓库内置 CSV。

  两者格式都受 `collect.inventory.load_domains()` 支持：JSON 携带
  来源/快照/分组元数据，CSV 是仓库里可直接复现的种子输入。
  """
  calibrated = root / CALIBRATED_DOMAINS
  if calibrated.exists():
    return calibrated
  return root / SEED_DOMAINS


@dataclass(frozen=True)
class CollectConfig:
  """一次采集任务的全部输入。

  字段默认值都是 None，由 `__post_init__` 解析成绝对路径；
  这样 `dataclasses.replace(cfg, domains_file=...)` 能正常工作。
  """

  root: Path = field(default_factory=repo_root)
  domains_file: Path | None = None
  resolvers_file: Path | None = None
  out_dir: Path | None = None

  # ---- 采集参数 ----
  timeout: float = 3.0
  retries: int = 1
  # 0 表示"由 CLI 按机器与延迟推导"，见 scheduler.recommend_concurrency()。
  concurrency: int = 0
  edns_buffer: int = 4096
  # UDP 响应 TC=1 时是否用 TCP 重查。默认开启 ——
  # 关闭会把"答案被截断"误读为"没有答案"。
  tcp_fallback: bool = True

  def __post_init__(self) -> None:
    object.__setattr__(self, "domains_file",
                       Path(self.domains_file) if self.domains_file
                       else default_domains_file(self.root))
    object.__setattr__(self, "resolvers_file",
                       Path(self.resolvers_file) if self.resolvers_file
                       else self.root / RESOLVERS)
    object.__setattr__(self, "out_dir",
                       Path(self.out_dir) if self.out_dir
                       else self.root / "data")

  def ensure_out_dir(self) -> Path:
    self.out_dir.mkdir(parents=True, exist_ok=True)
    return self.out_dir


def default_config() -> CollectConfig:
  return CollectConfig()
