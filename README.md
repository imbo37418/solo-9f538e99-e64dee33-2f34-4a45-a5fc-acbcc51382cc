# 符号交接 API

设备崩溃后，隔离网里的同事凭**绝对地址**找函数。源端（能访问符号）按现场
装载信息打出**交接件**，隔离端只凭交接件查址，不挂源符号目录。

## 角色与接口

同一代码按 `ROLE` 环境变量起两个实例（均带 `/docs` 可交互提交）：

| 角色 | 接口 | 说明 |
|---|---|---|
| `source`（源端） | `POST /handover/produce` | 制件：提交现场模块装载区间、Breakpad 模块 ID、待查地址区间，填 `max_funcs`（源端可解析的 FUNC 条数上限）与 `max_bytes`（下载包字节上限），返回实耗 |
| | `GET /handover/artifacts/{id}` | 下载交接件（gzip） |
| `isolated`（隔离端） | `POST /handover/import` | 导入交接件；缺模块或损坏的件**不替换**当前可查件 |
| | `GET /lookup?address=0x...` | 凭绝对地址查函数 |
| | `GET /handover/current` | 当前交接件信息 |

## 规则

- `.sym` 仅处理 `MODULE` 与互不重叠的 `FUNC`（重叠者丢弃；FILE/行号/
  PUBLIC/STACK 等不处理）。
- 所有区间**含起点、不含终点**：`[load_base, load_end)`、`[start, end)`、
  `[func_start, func_start+size)`。
- 制件：整份符号能装进 `max_bytes` 就装整份，否则裁剪出与待查区间相交的
  FUNC 片段（横跨区间端点的函数整条保留）；两者都超限则 422 说明原因
  （附整份/裁剪实需字节）。解析 FUNC 条数超 `max_funcs` 同样 422 说明。
  成功时返回实耗：`funcs_parsed`、`package_bytes`。
- 交接件 = `gzip(JSON)`：模块装载区间 + 模块 ID + 符号文本 + 待查区间 +
  统计 + `sha256`。导入时逐项校验（gzip/JSON/格式/sha256/模块非空且带
  符号/符号 MODULE ID 与模块 ID 相符/区间合法且不重叠），任一不过即拒，
  当前可查件原样保留。
- 查址：`偏移 = 绝对地址 − 现场装载起点`，用该区间相符模块 ID 的符号二分
  命中 FUNC，返回函数名与函数内偏移；`out_of_range`（不在任何装载区间）
  与 `no_symbol`（在区间内但无覆盖 FUNC）分别提示。

## 运行

### docker compose

```bash
docker compose up --build
# 源端   http://localhost:8001/docs  （挂 ./symbols 只读）
# 隔离端 http://localhost:8002/docs  （不挂符号目录，只存导入的交接件卷）
```

### 本地

```bash
pip install -r requirements-dev.txt
ROLE=source   SYMBOL_DIR=$PWD/symbols DATA_DIR=/tmp/ho/src python3 -m uvicorn app.main:app --port 8001 &
ROLE=isolated DATA_DIR=/tmp/ho/iso python3 -m uvicorn app.main:app --port 8002 &
```

### 交接流程（curl）

```bash
# 1. 源端制件（地址可填 0x 字符串或十进制）
curl -X POST localhost:8001/handover/produce -H 'Content-Type: application/json' -d '{
  "modules": [
    {"id": "AA11BB22CC33DD44EE55FF66001122330", "name": "app",
     "load_base": "0x7F000000", "load_end": "0x7F004000"}
  ],
  "ranges": [{"start": "0x7F001040", "end": "0x7F001060"}],
  "max_funcs": 1000, "max_bytes": 65536
}'
# 2. 下载交接件
curl -OJ localhost:8001/handover/artifacts/<artifact_id>
# 3. 隔离端导入
curl -X POST localhost:8002/handover/import -F "file=@handover-<artifact_id>.sympkg.gz"
# 4. 查址
curl 'localhost:8002/lookup?address=0x7F001040'
# -> {"status":"hit","function":"main","function_offset":"0x40", ...}
```

## 测试

```bash
python3 -m pytest tests/ -q     # 16 项
```

覆盖：整份/裁剪两种出件、两类限额超限说明、跨区间端点的函数（区间起点
处命中、区间终点外整条 FUNC 仍可解）、装载区间与函数区间端点的含/不含、
`no_symbol` 与 `out_of_range` 区分、五类坏件导入不顶掉当前件、新好件
正常替换、隔离端重启后交接件仍在、角色接口隔离。

## 缺项 / 说明

- 交接件为整体替换语义：导入新好件即整体替换旧件，不做多版本并存或按
  模块合并。
- `max_funcs` 按"源端本次解析的 FUNC 总条数"计（解析即耗，与是否收录
  无关）；超限时整单拒绝，不做部分出件。
- 未实现鉴权与传输加密，默认可信内网；如需可前置反向代理。
- 行号（FILE/行记录）按需求不处理，查址只到函数粒度。
