"""入库层：把历史 CSV/文本数据流式、正确地写入 MongoDB。

取代 `src/Database/*/CSV_DB_*.py` 那批复制粘贴的脚本。共同缺陷：
全量驻留内存、逐条 insert_one、按列位置索引（列一变就静默错位）、
`except: pass` 静默丢数据。

本层的关键改进：
  - schema 驱动：按**列语义**定位，不依赖列顺序
  - 流式：内存占用与文件大小无关（实测 830 万行峰值 48MB）
  - 批量写：insert_many 而非逐条 insert_one
  - 上报式质检：被拒的行按原因计数，不静默消失
"""

from .fields import (ParseResult, parse_bool, parse_ips, parse_list_field,
                     parse_list_of_str, parse_str)
from .loader import (BatchSink, IngestStats, ingest_directory, ingest_file)
from .schemas import ALL_SCHEMAS, SourceSchema, get_schema

__all__ = [
    "ALL_SCHEMAS",
    "BatchSink",
    "IngestStats",
    "ParseResult",
    "SourceSchema",
    "get_schema",
    "ingest_directory",
    "ingest_file",
    "parse_bool",
    "parse_ips",
    "parse_list_field",
    "parse_list_of_str",
    "parse_str",
]
