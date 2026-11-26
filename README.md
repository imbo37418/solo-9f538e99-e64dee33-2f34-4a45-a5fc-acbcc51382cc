# 符号交接 API

设备崩溃后，隔离网里的同事凭**绝对地址**找函数、凭 **RIP/RSP 与栈字**找调用链。
源端（能访问符号）按现场装载信息打出**交接件**，隔离端只凭交接件查址/走帧，
不挂源符号目录。

## 角色与接口

同一代码按 `ROLE` 环境变量起两个实例（均带 `/docs` 可交互提交）：

| 角色 | 接口 | 说明 |
|---|---|---|
| `source`（源端） | `POST /handover/produce` | 制件：提交现场模块装载区间、Breakpad 模块 ID、待查地址区间，填 `max_funcs`（FUNC 条数上限）、`max_bytes`（下载包字节上限）；可选 `include_cfi=true` 并填 `max_rules`（每帧可读规则记录上限） |
| | `GET /handover/artifacts/{id}` | 下载交接件（gzip） |
| `isolated`（隔离端） | `POST /handover/import` | 导入交接件；缺模块或损坏的件**不替换**当前可查件 |
| | `GET /handover/current` | 当前交接件信息（含 CFI 块/记录统计） |
| | `GET /lookup?address=0x...` | 凭绝对地址查函数 |
| | `POST /unwind` | 填 RIP、RSP 与按地址给出的 64 位栈字，展开调用链 |

## Breakpad STACK CFI 支持子集

只处理两类记录（头部为十六进制模块内偏移，区间含起点不含终点）：

```
STACK CFI INIT <start> <size> .cfa: <expr> .ra: <expr>
STACK CFI <addr> .cfa: <expr> .ra: <expr>
```

- 规则键只处理 `.cfa`、`.ra`；其它键（`$rbx:`、`$r12:` …）整组跳过、不进件。
- 表达式 token 只允许：整数（十进制带正负号，兼容 `0x`）、`$rsp`、`.cfa`、
  `+`（加）、`-`（减）、`^`（解引用，读 64 位栈字）。`.ra` 只能作规则键。
  任何其它寄存器（`$rbp` 等）或 token 都判为**不支持的 CFI**：
  `include_cfi=true` 时制件 422 并说明原因；`include_cfi=false` 时 CFI 不参与解析。
- delta 按 Breakpad 语义合并：先装 INIT 完整状态，再逐条叠加地址 ≤ 当前偏移的
  delta（同键覆盖、异键继承）。**待查区间内生效的规则全部保留，包括从区间外
  继承的 INIT/更早 delta**——因此与待查区间相交的 CFI 块整块保留，不拆继承链。

## 规则

- `.sym` 处理 `MODULE`、互不重叠的 `FUNC`（重叠者丢弃；FILE/行号/PUBLIC 不处理），
  以及可选的 `STACK CFI`（子集如上）。
- 所有区间**含起点、不含终点**：`[load_base, load_end)`、`[start, end)`、
  `[func_start, func_start+size)`。
- 制件三项限额，任一不过即 422 说明原因（附实需字节/超标块明细），不出件：
  - `max_funcs`：源端本次解析的 FUNC 总条数（解析即耗，与是否收录无关）。
  - `max_bytes`：沿用下载字节上限。整份符号能装就装整份，否则裁剪与待查区间
    相交的 FUNC / CFI 块（横跨区间端点的整条/整块保留）；两者都超限则 422。
  - `max_rules`（`include_cfi=true` 时必填）：每帧可读规则记录上限。
    任一保留 CFI 块的记录条数（INIT 1 条 + 每条 delta 1 条）超过它即不能出件，
    422 分别列出整份/裁剪版的超标块；整份超标但裁剪合规时裁剪版可出件。
- 成功时返回实耗：`funcs_parsed`、`funcs_included`、`cfi_blocks_included`、
  `cfi_records_included`、`package_bytes`。
- 交接件 = `gzip(JSON)`（v2：带可选 `cfi_text`/`cfi_index`）。导入逐项校验：
  gzip/JSON/格式版本/sha256/模块非空且带符号/符号 MODULE ID 与模块 ID 相符/
  装载区间合法且不重叠/CFI 合子集且可重渲染/`cfi_index` 与 `cfi_text` 完全一致。
  **索引只存定位信息**（`start/size/end/line_offset/records`），夹带规则内容即拒。
  任一不过即拒，当前可查件原样保留。v1 旧件（无 CFI 字段）仍可导入、照常查址。
- 查址：`偏移 = 绝对地址 − 现场装载起点`，二分命中 FUNC，返回函数名与函数内偏移；
  `out_of_range` 与 `no_symbol` 分别提示。
- 调用链（`POST /unwind`）：
  - 首帧用 **RIP** 查规则与函数；后续帧用**返回地址减一**（RA−1）查。
  - `.cfa` 求值结果作为**下一帧 RSP**；`.ra` 即本帧返回地址。
  - 解引用（`^`）只认请求里按地址给出的 64 位栈字，地址缺失即停。
  - 每帧报告 `rules_read`（实读规则记录条数：读到的完整状态 INIT 或地址变更
    delta 各计一条），以及 `cfa`、`return_address`、`ra_source_address`、
    索引定位行 `cfi_index_line`。
  - 停止原因：`zero_return_address`（零返回地址）、`missing_rule`（缺规则/
    规则无法求值）、`missing_stack_word`（缺栈字）、
    `stack_pointer_not_advancing`（下一帧 RSP 未超过当前 RSP）；
    另含两类防御性原因：`out_of_module`（PC 跑出装载区间）、`frame_limit`。
    响应始终带回**已确认的栈帧**与停止原因/明细/停止位置。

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
  "ranges": [{"start": "0x7F001000", "end": "0x7F001080"}],
  "max_funcs": 1000, "max_bytes": 65536,
  "include_cfi": true, "max_rules": 16
}'
# 2. 下载交接件
curl -OJ localhost:8001/handover/artifacts/<artifact_id>
# 3. 隔离端导入
curl -X POST localhost:8002/handover/import -F "file=@handover-<artifact_id>.sympkg.gz"
# 4. 查址
curl 'localhost:8002/lookup?address=0x7F001040'
# 5. 调用链（RIP/RSP + 按地址给的 64 位栈字）
curl -X POST localhost:8002/unwind -H 'Content-Type: application/json' -d '{
  "rip": "0x7F001020", "rsp": "0x7F800000",
  "stack_words": [
    {"address": "0x7F800000", "value": "0x7F001051"},
    {"address": "0x7F800010", "value": "0x0"}
  ]
}'
```

## 测试

```bash
python3 -m pytest tests/ -q     # 41 项
```

- `test_handover.py`（16 项）：整份/裁剪出件、两类限额、跨区间端点函数、
  含/不含装载端点、`no_symbol` 与 `out_of_range`、坏件不顶件、重启持久化、
  角色隔离。
- `test_cfi_unwind.py`（25 项）：CFI 子集解析与后缀求值、不支持 token 拒绝、
  非 `.cfa/.ra` 规则键跳过、裁剪整块保留（区间外继承）、索引只存定位信息、
  三项限额（含整份超 `max_rules` 但裁剪可出件）、坏 CFI/坏索引导入不顶件、
  v1 旧件兼容、跨模块跨待查区间 3 帧展开、四类停止原因、重启后仍可走帧。

## 缺项 / 说明

- 交接件为整体替换语义：导入新好件即整体替换旧件，不做多版本并存或按模块合并。
- `max_rules` 按 CFI **块**的记录条数（INIT+delta）卡，保证任何一帧在该块内的
  实读条数都不超过上限；超限整单拒绝，不做部分出件。
- 不支持的 CFI 仅指超出约定子集的 token/寄存器（如 `$rbp`）；不认识的规则键
  （`$rbx:` 等）按 Breakpad 惯例忽略，不算不支持。
- 帧上限 1024 为防御性保护（`frame_limit`），防异常 CFI 造成的走帧循环。
- 未实现鉴权与传输加密，默认可信内网；如需可前置反向代理。
- 行号（FILE/行记录）按需求不处理，查址只到函数粒度。
