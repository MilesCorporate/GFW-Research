# 依赖与安全治理

## 结论

| 指标 | 值 |
|---|---|
| 核心三层（collect / calibrate / ingest）必需依赖 | **0（仅标准库）** |
| 直接依赖（`requirements.in`） | 8 |
| 锁定包数（`requirements.txt`） | 40 |
| 需要这些依赖的代码 | 只有 `legacy/` |

**关键事实**：`src/collect/`、`src/calibrate/`、`src/ingest/` 三层
只依赖 Python 标准库。第三方依赖全部服务于**已退役的历史代码**
（MongoDB 分析、绘图、旧采集脚本）。即使一个包都不装，
采集、校准、入库（dry-run）与全部 188 项测试仍然可用。

这条约束由 `tests/test_contracts.py` 用 AST 检查执行：

- 核心层任何文件**顶层**出现非标准库 import → 测试失败
- 允许的**延迟导入**只有 `src/ingest/ingest_cli.py` 里的 `pymongo`，
  且必须在白名单里显式登记 —— 防止依赖悄悄扩散

---

## 每个依赖被谁使用

| 包 | 使用位置 | 说明 |
|---|---|---|
| `matplotlib` | `legacy/Database/Graph/*.py` | 绘图 |
| `networkx` | `legacy/Database/Graph/GFWLocationPlot.py` | 路径图 |
| `tqdm` | `legacy/Database/Database_Table_Merge.py`、旧 CSV 入库脚本 | 进度条 |
| `pymongo` | `legacy/Database/DBOperations.py`；`src/ingest/ingest_cli.py`（延迟导入）| MongoDB |
| `dnspython` | `legacy/scripts/compareGroup.py`、`legacy/scripts_GFW_DNSPoisoning.py` | 旧采集脚本的高层 DNS API |
| `py7zr` | `legacy/scripts/compareGroup.py` | 压缩结果 |
| `geoip2` | `legacy/scripts/GFW_Location_IPBlocking.py` | IP 定位 |
| `scapy` | `legacy/scripts/GFW_Location_IPBlocking.py` | 构造 TCP 探测包 |

### 关于 dnspython

采集层**不用** dnspython。`dns_wire.py` 用标准库自行实现 DNS 报文编解码，
原因是 dnspython 的高层抽象会丢掉判定所需的原始证据：
事务 ID、0x20 大小写回显、逐 RR 的 TTL、authority/additional 段、报文 sha256。

dnspython 仍出现在锁定文件里，有两个原因：它是 `pymongo` 的传递依赖，
且 `legacy/scripts/` 里的旧脚本会直接 import 它。

### 关于 scipy

**scipy 已从依赖清单移除。** 此前它被列为直接依赖，文档还声称
"用 `stats.pearsonr` 验证通过"，但全仓库没有任何 `import scipy` 的代码。
这是"文档复制了不存在的验证"的典型案例，已删除。

---

## 为什么核心层坚持零第三方依赖

不是洁癖，是四个具体理由：

1. **证据完整性**：dnspython 的抽象会丢掉 0x20 回显、逐 RR TTL 等字段
2. **可复现性**：采集结果不应随第三方库版本变化而变
3. **安全面**：核心功能不引入任何供应链风险
4. **部署简单**：目标机器上 `python -m collect.collect_dns` 开箱即用

第三方依赖只服务于分析和绘图 —— 这两件事即使缺依赖，
也不影响数据采集本身。

---

## 已知安全事项

### `scapy` 的 RCE 无法通过升级修复

```
GHSA-cq46-m9x9-j8w2
Scapy Session Loading Vulnerable to Arbitrary Code Execution
via Untrusted Pickle Deserialization
修复版本：无
```

这是设计层面的问题（`pickle` 反序列化本身不安全）。唯一的缓解是
**不要调用 `scapy.all.load_session()` 加载外部 `.pkl` 会话文件**。

本项目只在 `legacy/scripts/GFW_Location_IPBlocking.py` 里用 scapy
构造发包（`IP()/TCP()`），从不加载会话文件。

### 包体积与 CVE 的关系

历史上扫描出过大量 CVE，绝大多数来自**传递依赖**（`aiohttp`、`pillow`、
`urllib3` 等），而本项目根本不 import 它们，也没有触发路径。

"这个包有 CVE" ≠ "本项目会触发这个 CVE"，但仍然应该升级 ——
因为"目前没用到"不等于"将来不会用到"，而升级成本通常为零。

---

## 维护流程

### 升级并重新锁定

```bash
pip install pip-tools
pip-compile --upgrade --output-file=requirements.txt requirements.in
```

### 升级后必须做的验证

不要只看扫描结果，**必须实测真实调用路径**：

```bash
# 1. 隔离环境装新依赖
python -m venv /tmp/verify && /tmp/verify/bin/pip install -r requirements.txt

# 2. 跑全量测试
python -m unittest discover -s tests -p "test_*.py"

# 3. 验证核心层不依赖第三方（这才是关键）
PYTHONPATH=src /tmp/verify/bin/python -c "import collect.dns_probe_async, calibrate.build_baseline"
```

第 3 步证明核心采集功能与依赖升级完全解耦。

### 检查某个依赖是否真的被使用

```bash
grep -rn "^import <pkg>\|^from <pkg>" --include=*.py src legacy
```

如果没有命中，先怀疑依赖清单，而不是先怀疑代码。
`scipy` 就是这么发现的。
