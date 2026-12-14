"""测量辅助：读取**当前** RSS，而不是进程历史峰值。

## 为什么需要它

`resource.getrusage(RUSAGE_SELF).ru_maxrss` 是**进程历史峰值且从不下降**。
用它做"增量"测量会导致严重错误：

  1. 多次测量互相污染（第二次的 base 已经是第一次的峰值）
  2. 把解释器启动、模块导入的一次性开销算进"每线程成本"
  3. macOS 上线程栈是惰性分配的（lazy-mapped），未触及的栈页不计入
     RSS —— 用峰值会把它算成已占用

本模块在本仓库的开发过程中直接纠正了一个错误结论：
用 ru_maxrss 得出"每线程 25-42MB、512 并发要 36GB"，
而真实 RSS 显示 2000 线程只占 7MB。

关键区别：
  ru_maxrss   = 历史最高水位，单调不减
  task_info.resident_size = 此刻真实占用
"""

from __future__ import annotations

import ctypes
import ctypes.util
import sys


def current_rss_mb() -> float:
  """返回当前常驻内存（MB）。跨平台。"""
  if sys.platform == "darwin":
    return _darwin_rss_mb()
  return _linux_rss_mb()


def _darwin_rss_mb() -> float:
  libc = ctypes.CDLL(ctypes.util.find_library("c"))

  class MachTaskBasicInfo(ctypes.Structure):
    _fields_ = [
        ("virtual_size", ctypes.c_uint64),
        ("resident_size", ctypes.c_uint64),
        ("resident_size_max", ctypes.c_uint64),
        ("user_time", ctypes.c_int32 * 2),
        ("system_time", ctypes.c_int32 * 2),
        ("policy", ctypes.c_int32),
        ("suspend_count", ctypes.c_int32),
    ]

  info = MachTaskBasicInfo()
  count = ctypes.c_uint32(
      ctypes.sizeof(info) // ctypes.sizeof(ctypes.c_uint32))
  MACH_TASK_BASIC_INFO = 20
  # mach_task_self() 的返回值在 64 位上需要正确声明
  libc.mach_task_self.restype = ctypes.c_uint32
  task = libc.mach_task_self()
  libc.task_info(ctypes.c_uint32(task), MACH_TASK_BASIC_INFO,
                 ctypes.byref(info), ctypes.byref(count))
  return info.resident_size / (1024 * 1024)


def _linux_rss_mb() -> float:
  with open("/proc/self/statm", encoding="ascii") as fh:
    fields = fh.read().split()
  # statm 第二项是常驻页数
  return int(fields[1]) * 4096 / (1024 * 1024)


def peak_rss_mb() -> float:
  """历史峰值（MB）。仅用于"整个进程最高用了多少"，不可用于增量测量。

  `ru_maxrss` 的单位是**平台相关**的：

    - Linux: 千字节 (KB)
    - macOS: 字节 (B)

  早期实现把 macOS 的值除以 1e3（得到 KB），却当作 MB 返回 ——
  实测报出 15908 "MB"，而同期 current_rss_mb() 只有 15.5 MB，
  差了 1024 倍。这个 bug 让 `test_peak_rss_is_not_usable_for_delta`
  的断言恒真，也就失去了它本来的防护作用。

  正确的换算：Linux 除以 1024（KB→MB），macOS 除以 1024*1024（B→MB）。
  """
  import resource

  raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
  if sys.platform == "linux":
    return raw / 1024
  return raw / (1024 * 1024)


class RssTracker:
  """上下文管理器：测量一段代码的真实 RSS 变化。

  用法:
      with RssTracker() as t:
          do_work()
      print(t.delta_mb, t.peak_inside_mb)
  """

  def __init__(self) -> None:
    self.before_mb: float = 0.0
    self.after_mb: float = 0.0
    self.peak_inside_mb: float = 0.0

  def __enter__(self) -> "RssTracker":
    import gc

    gc.collect()
    self.before_mb = current_rss_mb()
    self.peak_inside_mb = self.before_mb
    return self

  def sample(self) -> None:
    """在工作过程中调用以更新峰谷。"""
    rss = current_rss_mb()
    if rss > self.peak_inside_mb:
      self.peak_inside_mb = rss

  def __exit__(self, *exc: object) -> None:
    import gc

    gc.collect()
    self.after_mb = current_rss_mb()

  @property
  def delta_mb(self) -> float:
    return self.after_mb - self.before_mb
