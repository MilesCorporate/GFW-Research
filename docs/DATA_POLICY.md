# 数据与仓库体积策略

## 现状

仓库当前追踪 **2.2 GB / 909 个文件**，其中绝大部分是原始测量数据：

| 类别 | 体积 | 说明 |
|---|---|---|
| `ErrorDomains_*.txt` | 约 700 MB | 单文件 35–80 MB，是解析失败时的原始错误文本 |
| `DNS_Checking_Result_*.csv` | 约 900 MB | 原始探测输出，单个 25 MB |
| `Lib/*.7z` | 约 395 MB | 已压缩的历史数据集 |
| `China-Mobile-Data-2025-latest.tar.gz` | 87 MB | 与 `Lib/China-Mobile.7z` 内容重叠 |
| `Pic/**/*.png` | 约 60 MB | 316 张图，可由脚本重新生成 |

这不是"仓库该有的样子"：克隆要拉 2.2 GB，而这些数据既不参与代码逻辑，
也不参与测试。

---

## 为什么不能只改 `.gitignore`

`.gitignore` 只对**未追踪**的文件生效。已经在索引里的文件，
即使写了忽略规则也会继续被追踪。所以必须：

```bash
git rm --cached <path>      # 从索引移除，保留本地文件
```

---

## 建议的分层策略

数据分三类，处理方式不同：

### 1. 原始采集数据 —— 移出仓库

`Lib/**/*.csv`、`ErrorDomains_*.txt`、压缩包。

这些是**输入**，不是产物。体积大、不会变、也不该随代码演进。
建议用对象存储或 Git LFS 分发。

### 2. 可再生成的图 —— 移出仓库

`Pic/**/*.png`。图由 `Database/Graph/*.py` 从数据生成，
把生成物入库会让"图与代码不一致"难以发现。

### 3. 必须入库的 —— 保留

- 所有 `*.py`、`*.md`、`*.json`（配置与清单）
- `src/Import/domains_list.json`（2.1 MB，带元数据，是采集输入的一部分）
- `src/Import/dns_servers.csv`、`CorrectIPResult.csv`（小样本参照）
- `tests/`（离线测试，不依赖大数据）

---

## 执行步骤（需要显式授权）

> 这些操作会改写 Git 索引。**没有授权不要执行。**

### 第一步：停止追踪大数据，保留本地文件

```bash
# 原始数据
git rm -r --cached Lib/AfterDomainChange/China-Mobile/Error
git rm -r --cached Lib/AfterDomainChange/China-Mobile/DNSPoisoning
git rm -r --cached Lib/Data-2024-11.7z Lib/Data-2025-1.7z Lib/Data-2025-2.7z
git rm -r --cached Lib/China-Mobile.7z Lib/CompareGroup.7z
git rm --cached China-Mobile-Data-2025-latest.tar.gz

# 可再生成的图
git rm -r --cached Pic

git commit -m "chore: stop tracking raw datasets and generated plots"
```

这一步不会删除任何本地文件，只是让它们不再进入版本库。

### 第二步（可选）：清理历史中的大文件

第一步只影响**今后**的提交，历史的 2.2 GB 仍在 `.git` 里。
若要让克隆变小，需要重写历史：

```bash
# 需要 git-filter-repo（比 filter-branch 快且安全）
pip install git-filter-repo
git filter-repo --strip-blobs-bigger-than 5M
```

⚠️ **这会改写所有提交哈希**。如果有协作者或已发布的分支，
必须提前协调。私有仓库、单人维护时风险可控。

### 第三步：建立数据分发方式

任选其一：

- **对象存储**（S3/R2/OSS）+ README 里放下载脚本
- **Git LFS**（`git lfs track "Lib/**/*.7z"`）—— 保留版本化但不占用主仓库
- **DVC** —— 适合需要数据版本与代码提交关联的场景

对小规模研究项目，**对象存储 + 校验和清单**通常最省事：

```bash
# 生成清单，随代码入库
find Lib -name "*.7z" -exec sha256sum {} \; > data/CHECKSUMS.sha256
```

---

## 对新代码的约束

`src/collect/`、`src/calibrate/`、`src/ingest/` 三层**不依赖任何大数据文件**：

- 采集层只依赖 `src/Import/` 里的清单（< 5 MB）
- 测试全部离线、不需要原始数据集
- 入库层读取 `Lib/` 下的 CSV，但只做流式读取，不复制数据

因此即使把 `Lib/` 完全移出仓库，新代码仍然完整可用 —— 只是无法重跑历史入库。

---

## 当前 `.gitignore` 覆盖范围

```
/data/*.jsonl, *.json, *.sqlite    # 采集输出
/Lib/_extracted/                   # 7z 解压产物
/Lib/Data-2024-11/ 等              # 已解压数据集
*.tar.gz                           # 归档（对未追踪文件生效）
.venv/, __pycache__/               # 环境与字节码
```

未覆盖但已追踪的：`Lib/**/*.csv`、`ErrorDomains_*.txt`、`Pic/**/*.png`
—— 这些需要按上面的步骤显式 `git rm --cached`。
