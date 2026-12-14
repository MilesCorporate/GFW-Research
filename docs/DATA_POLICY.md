# 数据与仓库体积策略

## 现状

**Git 追踪的代码与文档约 1.4 MB（67 个文件）。** 原始测量数据与可重生成的图
都不在版本库里，只存在于工作区：

| 目录 / 文件 | 体积 | 是否入库 | 说明 |
|---|---|---|---|
| `Lib/**` | 7.2 GB | 否 | 原始测量数据（含解压产物），通过 7z 归档分发 |
| `Lib/*.7z` | 316 MB | 否 | 5 个归档包 |
| `Lib/_extracted/` | 5.2 GB | 否 | 从归档解压出的工作副本，可随时删除重建 |
| `Pic/**` | 88 MB | 否 | 318 张 PNG，由 `legacy/Database/Graph` 脚本生成 |
| `data/baseline.json` | 4.6 MB | 否 | 校准基准产物，可用 `calibrate.build_baseline` 重建 |
| `data/domains_raw/tranco.zip` | 9.2 MB | 否 | Tranco 榜单缓存，用 `--no-fetch` 复用 |
| `data/*.jsonl` / `*.sqlite` | 随运行变化 | 否 | 采集输出与断点库 |
| `China-Mobile-Data-2025-latest.tar.gz` | 87 MB | 否（`*.tar.gz`）| 早期数据归档，与 `Lib/China-Mobile.7z` 内容重叠 |

这些数据**既不参与代码逻辑，也不参与测试**。克隆仓库只需要 ~1.4 MB。

---

## 为什么不能只改 `.gitignore`

`.gitignore` 只对**未追踪**的文件生效。已经在索引里的文件，
即使写了忽略规则也会继续被追踪。历史上这个仓库曾经追踪过 2.2 GB 原始数据，
移除时用了 `git rm --cached`（保留本地文件）。

当前 `.gitignore` 已覆盖上述全部路径。**新加入的数据文件不会进入版本库**，
无需额外操作。

如果你发现某个数据文件仍被追踪：

```bash
git ls-files Lib Pic data          # 检查是否有残留
git rm -r --cached Lib Pic data    # 从索引移除，保留本地文件
```

---

## 数据分层

### 1. 原始采集数据 —— 不入库

`Lib/**` 下的一切。这些是**输入**，不是产物：体积大、不会变、不该随代码演进。
分发方式见下方「数据分发」。

### 2. 可再生成的产物 —— 不入库

- `Pic/**/*.png`：由 `legacy/Database/Graph/*.py` 从数据生成。
  把生成物入库会让"图与代码不一致"难以发现。
- `data/baseline.json`：由 `calibrate.build_baseline` 从实测生成。
  入库会把某一次机器、某一时刻的结果固化成"事实"。

### 3. 必须入库的 —— 保留

- 所有 `*.py`、`*.md`、配置文件
- `src/Import/domains_list.csv`（种子清单，130 KB）
- `src/Import/dns_servers.csv`（35 个解析器，1.6 KB）
- `src/Import/CorrectIPResult.csv`（弱基线，700 KB）
- `tests/`（离线，不依赖大数据）

判断标准：**这份文件丢了，能不能从代码 + 公开数据源重建？**
能重建的就不入库。

---

## 数据分发

原始数据不在仓库里，需要单独获取。推荐的三种方式：

- **对象存储**（S3/R2/OSS）+ README 里放下载脚本
- **Git LFS**（`git lfs track "Lib/**/*.7z"`）—— 版本化但不占主仓库
- **DVC** —— 适合需要把数据版本与代码提交关联的场景

对小规模研究项目，**对象存储 + 校验和清单**通常最省事：

```bash
# 生成清单，随代码入库
find Lib -name "*.7z" -exec sha256sum {} \; > data/CHECKSUMS.sha256
```

拿到数据后放到 `Lib/` 下即可，`ingest` 会按目录结构自动识别数据源。

---

## 清理历史中的大文件（需要显式授权）

当前追踪体积已经很小，**这一步通常不再需要**。
只有当你想让 `.git` 本身变小（例如要公开镜像仓库）时才需要重写历史。

```bash
# 需要 git-filter-repo（比 filter-branch 快且安全）
pip install git-filter-repo
git filter-repo --strip-blobs-bigger-than 5M
```

⚠️ **这会改写所有提交哈希**。如果有协作者或已发布的分支，必须提前协调。
私有仓库、单人维护时风险可控。

---

## 对新代码的约束

`src/collect/`、`src/calibrate/`、`src/ingest/` 三层**不依赖任何大数据文件**：

- 采集层只依赖 `src/Import/` 里的清单（< 1 MB）
- 测试全部离线、不需要原始数据集
- 入库层读取 `Lib/` 下的 CSV，但只做流式读取，不复制数据

因此即使把 `Lib/` 完全移出工作区，新代码仍然完整可用 —— 只是无法重跑历史入库。
这一点有测试保障：`tests/` 全部不触碰 `Lib/`。
