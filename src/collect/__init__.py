"""采集层 (collection layer).

设计原则 (design principles):

1. **诚实优先 (honesty first)** —— 采集层只记录"我们实际观测到了什么"，
   不做任何"这是不是污染"的推断。所有推断集中在 `evidence.py`，且必须是
   可复现的、带版本号的纯函数。
2. **不吞异常 (never swallow errors)** —— 每一次失败都作为一条记录写入流中，
   而不是被 `except: pass` 丢掉。丢失的失败 = 丢失的数据。
3. **可恢复 (resumable)** —— 输出为 append-only JSONL + manifest，
   进程被杀/机器重启后可以断点续采，不会重采也不会漏采。
4. **可复现 (reproducible)** —— 输入清单、服务器清单、参数全部落盘快照，
   使一次采集的每个变量都可追溯。
"""

from .config import CollectConfig, default_config

__all__ = ["CollectConfig", "default_config"]
