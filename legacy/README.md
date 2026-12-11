# legacy/ — 已退役代码

这里的文件**不再被任何新代码引用**，保留它们是为了追溯原始 bug 的成因，
而不是为了继续使用。

新代码请用：

| 原用途 | 现在应该用 |
|---|---|
| CSV → MongoDB 入库 | `src/ingest/` |
| DNS 探测采集 | `src/collect/` |
| 基准/校准 | `src/calibrate/` |

---

## 为什么退役

### `scripts_Error_Codes.py`

`record_type` 由 DNS 服务器地址族推导：

```python
record_type = "AAAA" if ":" in dns_server else "A"
```

这是把**服务器的 IP 版本**当成了**查询的 qtype**。两者毫无关系。
后果：所有 AAAA 查询被记成 A，AAAA 数据形态完全丢失。

新实现从数据的语义列读取，见 `src/ingest/schemas.py`。

### `Database_Helper_error_code_dnspoisoning.py`

`error_code` 用固定切片提取：

```python
error_code = line[some:some+6]
```

遇到 `Error querying awsdns-09.com with 211.136.17.107: The resolution
lifetime expired...` 这类变长消息时，切出来的是 `'erying'`、
`'SERVFAI'` 这样的碎片。`error_reason` 则直接存整行（约 577MB 文本）。

新实现按模式匹配分类错误码，见 `src/ingest/fields.py`。

### `Database_DNSPoisoning_CSV_DB_AfterDomainChange_DNSP.py`

IP 列用 `+` 拼接：

```python
ips = row[2] + row[3]      # 字符串相加，不是列表合并
```

解析 100% 失败。新实现处理了所有历史格式变体（`"['a']['b']"`、
`'a,b'`、`'a b'`、JSON 数组），见 `src/ingest/fields.py`。

### `Database_DNSPoisoning_CSV_DB_BeforeDomainChange.py`

用正则从整行里抓 IP，会把域名里的数字、时间戳误当 IP。
新实现按列语义定位。

### `scripts_CleanUp.py`

```python
docs = db.find(query)          # 返回 list / cursor
docs.batch_size(1000)          # list 没有这个方法 → AttributeError
```

### `scripts_GFW_DNSPoisoning.py`

硬编码 `/home/lhengyi/...`、`E:\...` 路径，且同样有 IP 拼接问题。

---

## 这些 bug 的共同模式

回看这几个文件，失败原因高度一致：

1. **按位置取列，而不是按语义取列** —— 列顺序一变就全错，且错得无声无息
2. **把一种信息当成另一种信息** —— 服务器地址族 ≠ 查询类型
3. **用固定切片处理变长文本** —— 消息格式稍有不同就切出垃圾
4. **硬编码运行环境** —— 换台机器就跑不了

新代码针对这四点分别做了约束，并且都有测试锁定。
