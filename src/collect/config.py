"""配置与路径解析。

取代原先散落在各脚本里的硬编码绝对路径（/home/lhengyi/...、E:\\...、D:\\...）。
所有路径都从仓库根目录推导，并允许环境变量覆盖，便于换机/换数据集。
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# macOS 的 tmp 目录在 /var 下，resolve() 后仍可能带回门符，递归 resolve 两次足够。
REPO_ROOT = Path(__file__).resolve().parents[2]

ENV_ROOT = "GFW_ROOT"


def repo_root() -> Path:
  """仓库根目录。可用环境变量 GFW_ROOT 覆盖（测试与换机场景）。"""
  env = os.environ.get(ENV_ROOT)
  if env:
    return Path(env).expanduser().resolve()
  return REPO_ROOT


@dataclass(frozen=True)
class CollectConfig:
  """一次采集任务的全部输入。"""

  root: Path = field(default_factory=repo_root)

  # ---- 输入清单 ----
  domains_file: Path = field(init=False)
  resolvers_file: Path = field(init=False)

  # ---- 数据目录 (Lib/) ----
  lib_dir: Path = field(init=False)

  # ---- 输出目录 (data/) ----
  out_dir: Path = field(default_factory=lambda: repo_root() / "data")

  # ---- 采集参数 ----
  timeout: float = 3.0
  retries: int = 2
  concurrency: int = 512
  edns_buffer: int = 4096
  # UDP 响应 TC=1 时是否用 TCP 重查。默认开启 ——
  # 关闭会把"答案被截断"误读为"没有答案"。
  tcp_fallback: bool = True

  def __post_init__(self) -> None:
    object.__setattr__(self, "domains_file",
                       self.root / "src" / "Import" / "domains_list.csv")
    object.__setattr__(self, "resolvers_file",
                       self.root / "src" / "Import" / "dns_servers.csv")
    object.__setattr__(self, "lib_dir", self.root / "Lib")

  def ensure_out_dir(self) -> Path:
    self.out_dir.mkdir(parents=True, exist_ok=True)
    return self.out_dir


def default_config() -> CollectConfig:
  return CollectConfig()
