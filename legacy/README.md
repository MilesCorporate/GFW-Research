# legacy/ — 已退役代码

这里的文件**不再被任何活跃代码引用**。保留它们是为了两件事：

1. **追溯 bug 成因** —— 新实现为什么长成现在这样，答案在这些文件里；
2. **复现历史分析** —— 如果有人要重跑旧的 MongoDB 分析与绘图。

新代码请用：

| 原用途 | 现在应该用 |
|---|---|
| CSV → MongoDB 入库 | `src/ingest/` |
| DNS 探测采集 | `src/collect/` |
| 基准/校准 | `src/calibrate/` |
| 历史数据分析与绘图 | 仍在本目录 `Database/`（需 MongoDB + 第三方依赖）|

**这些代码不是"可以照抄的参考实现"，而是"反面教材"。** 它们能跑通的前提
是：本地有对应的 MongoDB 库、装了 `requirements.txt` 里的包、且数据目录结构
与当年一致。活跃链路不依赖它们中的任何一个。

---

## 目录

```
legacy/
    Database/                 历史 MongoDB 分析
        DBOperations.py           MongoDB 连接与集合封装（模块级连库）
        Database_Table_Merge.py   多表合并、去重、清理（含性能修复）
        Graph/
            aggregate.py          单次扫描替代重复全表扫描（纯函数）
            DNSPoisoningPlot.py   错误码分布图
            GFWLocationPlot.py    路径图（networkx）
    scripts/                  旧采集脚本
        compareGroup.py           多解析器对照查询（dnspython + py7zr）
        get_dns_servers.py        从 CSV 读服务器列表
        GFW_Location_IPBlocking.py  tracert/scapy 探测（仅 Windows 有完整路径）
    Database_DNSPoisoning_CSV_DB_*.py   最早的 CSV 入库脚本
    Database_Helper_error_code_dnspoisoning.py
    scripts_CleanUp.py / scripts_Error_Codes.py / scripts_GFW_DNSPoisoning.py
    tests/test_aggregate.py     legacy 的回归测试（13 项）
```

运行 legacy 测试：

```bash
python -m unittest discover -s legacy/tests -p "test_*.py"
```

---

## 为什么退役

### `scripts_Error_Codes.py`

`record_type` 由 DNS 服务器地址族推导（`:45-48`）：

```python
if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", dns_server):
  record_type = "A"
elif re.match(r"^[0-9a-fA-F:]+$", dns_server):
  record_type = "AAAA"
```

这是把**服务器的 IP 版本**当成了**查询的 qtype**。两者毫无关系。
后果：所有发往 IPv4 服务器的 AAAA 查询被记成 A，AAAA 数据形态完全丢失。

新实现从数据的语义列读取，见 `src/ingest/schemas.py`。

### `Database_Helper_error_code_dnspoisoning.py`

`error_code` 用 `rfind('answered ')` 定位后再按空格截断（`:25-27`）：

```python
error_code_start = line.rfind('answered ') + len('answered ')
error_code_end = line.find(' ', error_code_start)
error_code = line[error_code_start:error_code_end]
```

遇到 `Error querying awsdns-09.com with 211.136.17.107: The resolution
lifetime expired...` 这类变长消息时，切出来的是 `'erying'`、
`'SERVFAI'` 这样的碎片。`error_reason` 则直接存整行（约 577 MB 文本）。

新实现按模式匹配分类错误码，见 `src/ingest/fields.py`。

### `Database_DNSPoisoning_CSV_DB_AfterDomainChange_DNSP.py`

IP 列用 `+` 拼接（`:62,98,129`）：

```python
'ips': row[3] + row[4]
```

这是字符串相加，不是列表合并。产出 `"['1.2.3.4']['::1']"` 这种
既不是合法 Python 字面量、也不是 JSON 的字符串，解析 100% 失败。

新实现处理了所有历史格式变体（`"['a']['b']"`、`'a,b'`、`'a b'`、
JSON 数组），见 `src/ingest/fields.py`。

### `Database_DNSPoisoning_CSV_DB_BeforeDomainChange.py`

用正则从整行里抓 IP，会把域名里的数字、时间戳误当 IP。
新实现按列语义定位。

### `scripts_CleanUp.py`

用 `all([not r['ips'] or r['ips'] == '[]' for r in ...])` 判断"空 IP"，
只能识别字符串 `'[]'` 这一种空值形态；`None`、`''`、`"[]"` 之外的格式
都会漏判。另外：域名清单不跳表头（`read_domains` 直接取 `row[0]`），
文件路径硬编码在 `:76`。

新实现按列语义解析，空值处理有独立测试。

### `scripts_GFW_DNSPoisoning.py`

同样的 IP 拼接问题，外加 `from get_dns_servers import get_dns_servers`
是**同目录裸导入** —— 只有把工作目录切到 `legacy/scripts/` 才跑得起来。
它还依赖 dnspython 的高层 API，丢掉了 flags/TTL 等证据。

### `legacy/Database/Graph/DNSPoisoningPlot.py`

`read_dns_servers_csv()` 用到 `Path` 却没有 `import`（`:58`），
模块导入即抛 `NameError`。这说明它最后一次被认真运行已经是很久以前。
仅作考古保留，不要指望能直接跑。

---

## 这些 bug 的共同模式

回看这些文件，失败原因高度一致：

1. **按位置取列，而不是按语义取列** —— 列顺序一变就全错，且错得无声无息
2. **把一种信息当成另一种信息** —— 服务器地址族 ≠ 查询类型
3. **用固定切片处理变长文本** —— 消息格式稍有不同就切出垃圾
4. **硬编码运行环境** —— 换台机器/换个工作目录就跑不了

新代码针对这四点分别做了约束，并且都有测试锁定。
