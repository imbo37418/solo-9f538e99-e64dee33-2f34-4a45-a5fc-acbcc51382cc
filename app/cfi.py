"""Breakpad STACK CFI 子集：解析、裁剪、渲染、索引与后缀表达式求值。

只处理两类源行（头部地址为十六进制模块内偏移，区间含起点不含终点）：
  STACK CFI INIT <start> <size> <规则...>
  STACK CFI <addr> <规则...>

规则键只处理：
  .cfa: <后缀表达式>     调用帧地址（必填，INIT 必须给出）
  .ra:  <后缀表达式>     返回地址（可缺：叶子函数没有返回地址规则）
其它规则键（如 $rbx:、$r12:）一律不处理，其表达式原样跳过、不校验。

表达式 token 只允许：
  整数（十进制带可选正负号，兼容 0x 十六进制）、$rsp、.cfa、
  +（加）、-（减）、^（解引用：读 64 位栈字）
`.ra` 只允许作为规则键，不允许出现在表达式里。
任何其它寄存器（$rbp、$r12 …）或 token 都判为不支持的 CFI。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

INT_RE = re.compile(r"[+-]?(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
MASK64 = (1 << 64) - 1
OPS = {"+", "-", "^"}
RULE_KEYS = {".cfa", ".ra"}


class CfiError(ValueError):
    """CFI 记录格式错误或超出支持子集。"""


class CfiEvalError(Exception):
    """规则求值失败（缺栈字、表达式非法等）。"""


@dataclass
class CfiRule:
    key: str                  # ".cfa" / ".ra"
    expr: list[str]           # 规范化后的后缀表达式 token

    def render(self) -> str:
        return f"{self.key}: " + " ".join(self.expr)


@dataclass
class CfiDelta:
    address: int              # 模块内偏移，十六进制源值
    rules: list[CfiRule]


@dataclass
class CfiBlock:
    """一条 INIT 与其后续 delta，对应一个函数的 CFI 展开区间。"""
    start: int
    size: int
    initial: list[CfiRule]                    # INIT 规则
    deltas: list[CfiDelta] = field(default_factory=list)

    @property
    def end(self) -> int:  # 不含
        return self.start + self.size

    @property
    def record_count(self) -> int:
        """可读规则记录条数：INIT 一条 + 每条 delta 一条。"""
        return 1 + len(self.deltas)

    def applies(self, offset: int) -> bool:
        return self.start <= offset < self.end

    def resolve(self, offset: int) -> tuple[dict[str, list[str]], int]:
        """合并 offset 处生效的规则。

        先装 INIT 完整状态，再逐条叠加地址 <= offset 的 delta（同键覆盖、
        异键继承——包括从区间外/INIT 继承来的规则）。
        返回 (规则键->表达式, 实读记录条数)。
        """
        rules: dict[str, list[str]] = {r.key: r.expr for r in self.initial}
        read = 1  # INIT 一条
        for d in self.deltas:
            if d.address <= offset:
                for r in d.rules:
                    rules[r.key] = r.expr
                read += 1
            else:
                break
        return rules, read


# ---------------- 解析 ----------------

def _parse_int(tok: str) -> int:
    return int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)


def _validate_expr(tokens: list[str], where: str, key: str = "") -> list[str]:
    """校验后缀表达式并返回规范化 token；深度模拟保证可求值。"""
    if not tokens:
        raise CfiError(f"{where} 规则表达式为空")
    depth = 0
    norm: list[str] = []
    for t in tokens:
        if t in OPS:
            need = 1 if t == "^" else 2
            if depth < need:
                raise CfiError(f"{where} 表达式后缀非法（操作数不足）: {' '.join(tokens)}")
            depth -= need - 1
        elif t.lower() == "$rsp":
            depth += 1
            t = "$rsp"
        elif t == ".cfa":
            if key == ".cfa":
                raise CfiError(f"{where} .cfa 规则不能自引用 .cfa")
            depth += 1
        elif t == ".ra":
            raise CfiError(f"{where} .ra 只能作为规则键，不能用于表达式")
        elif INT_RE.match(t):
            depth += 1
        else:
            raise CfiError(f"{where} 含不支持的 token（仅允许 $rsp/.cfa/整数/+/-/^）: {t!r}")
        norm.append(t)
    if depth != 1:
        raise CfiError(f"{where} 表达式后缀非法（结果不唯一）: {' '.join(tokens)}")
    return norm


def _parse_rule_tokens(tokens: list[str], where: str) -> list[CfiRule]:
    """把 INIT/delta 行头之后的 token 切成 `key: expr` 规则组。

    不认识的规则键（$rbx: 等）整组跳过，不处理也不报错。
    """
    rules: list[CfiRule] = []
    key: str | None = None
    buf: list[str] = []
    supported = False

    def flush():
        nonlocal key, buf, supported
        if key is not None and supported:
            rules.append(CfiRule(key=key,
                                 expr=_validate_expr(buf, where, key)))
        key, buf, supported = None, [], False

    for t in tokens:
        if t.endswith(":"):
            flush()
            key = t[:-1]
            supported = key in RULE_KEYS
        elif key is None:
            raise CfiError(f"{where} 规则缺少键: {t!r}")
        else:
            buf.append(t)
    flush()
    return rules


def parse_cfi_text(text: str) -> list[CfiBlock]:
    """解析 STACK CFI 文本，返回按起点排序、互不重叠的 CfiBlock 列表。"""
    blocks: list[CfiBlock] = []
    cur: CfiBlock | None = None
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if not line.startswith("STACK CFI"):
            raise CfiError(f"第 {lineno} 行不是 STACK CFI 记录: {line!r}")
        where = f"第 {lineno} 行"
        parts = line.split()
        # STACK CFI INIT <start> <size> <rules...> | STACK CFI <addr> <rules...>
        if len(parts) >= 4 and parts[2] == "INIT":
            try:
                start = int(parts[3], 16)
                size = int(parts[4], 16)
            except (ValueError, IndexError):
                raise CfiError(f"{where} INIT 头地址/长度非十六进制: {line!r}")
            if size <= 0:
                raise CfiError(f"{where} INIT 长度必须为正: {line!r}")
            rules = _parse_rule_tokens(parts[5:], where)
            if not any(r.key == ".cfa" for r in rules):
                raise CfiError(f"{where} INIT 缺少 .cfa 规则: {line!r}")
            cur = CfiBlock(start=start, size=size, initial=rules)
            blocks.append(cur)
        elif len(parts) >= 3:
            if cur is None:
                raise CfiError(f"{where} delta 出现在 INIT 之前: {line!r}")
            try:
                addr = int(parts[2], 16)
            except ValueError:
                raise CfiError(f"{where} delta 地址非十六进制: {line!r}")
            if not (cur.start < addr < cur.end):
                raise CfiError(
                    f"{where} delta 地址 0x{addr:X} 超出其 INIT 区间 "
                    f"[0x{cur.start:X},0x{cur.end:X})")
            if cur.deltas and addr <= cur.deltas[-1].address:
                raise CfiError(f"{where} delta 地址必须严格递增: {line!r}")
            rules = _parse_rule_tokens(parts[3:], where)
            cur.deltas.append(CfiDelta(address=addr, rules=rules))
        else:
            raise CfiError(f"{where} STACK CFI 记录过短: {line!r}")

    blocks.sort(key=lambda b: b.start)
    for a, b in zip(blocks, blocks[1:]):
        if b.start < a.end:
            raise CfiError(
                f"CFI 区间互相重叠: [0x{a.start:X},0x{a.end:X}) 与 "
                f"[0x{b.start:X},0x{b.end:X})")
    return blocks


# ---------------- 渲染与索引 ----------------

def render_cfi(blocks: list[CfiBlock]) -> str:
    """规范化渲染：每条记录一行，顺序与 parse_cfi_text 的解析结果一致。"""
    lines: list[str] = []
    for b in blocks:
        head = f"STACK CFI INIT {b.start:X} {b.size:X}"
        lines.append(head + " " + " ".join(r.render() for r in b.initial))
        for d in b.deltas:
            lines.append(f"STACK CFI {d.address:X} "
                         + " ".join(r.render() for r in d.rules))
    return "\n".join(lines) + ("\n" if lines else "")


def build_index(blocks: list[CfiBlock]) -> list[dict]:
    """索引只存定位信息（起点/长度/文本行偏移/记录条数），不存规则内容。"""
    index: list[dict] = []
    line_offset = 0
    for b in blocks:
        index.append({
            "start": hex(b.start),
            "size": hex(b.size),
            "end": hex(b.end),
            "line_offset": line_offset,
            "records": b.record_count,
        })
        line_offset += b.record_count
    return index


def verify_index(blocks: list[CfiBlock], index: list[dict]) -> None:
    """导入时核对索引与 CFI 文本完全一致（防损坏/防夹带）。"""
    expected = build_index(blocks)
    if index != expected:
        raise CfiError("cfi_index 与 cfi_text 解析结果不符")


# ---------------- 裁剪 ----------------

def trim_cfi(blocks: list[CfiBlock], ranges_abs: list[tuple[int, int]],
             load_base: int) -> list[CfiBlock]:
    """保留与任一待查区间相交的 CFI 块（整块保留，含块内全部 delta）。

    相交即保留，意味着 delta 继承链、以及从待查区间外继承来的规则
    （INIT 与更早 delta）都会随块完整保留。
    """
    out: list[CfiBlock] = []
    for b in blocks:
        a, c = load_base + b.start, load_base + b.end
        if any(a < r_end and r_start < c for r_start, r_end in ranges_abs):
            out.append(b)
    return out


def find_block(blocks: list[CfiBlock], offset: int) -> CfiBlock | None:
    lo, hi = 0, len(blocks)
    while lo < hi:
        mid = (lo + hi) // 2
        if blocks[mid].start <= offset:
            lo = mid + 1
        else:
            hi = mid
    i = lo - 1
    if i >= 0 and blocks[i].applies(offset):
        return blocks[i]
    return None


# ---------------- 求值 ----------------

def eval_expr(tokens: list[str], rsp: int, cfa: int | None,
              mem) -> int:
    """后缀表达式求值。mem(addr) 按绝对地址读 64 位栈字，缺失抛 CfiEvalError。"""
    stack: list[int] = []
    for t in tokens:
        if t == "+":
            b, a = stack.pop(), stack.pop()
            stack.append((a + b) & MASK64)
        elif t == "-":
            b, a = stack.pop(), stack.pop()
            stack.append((a - b) & MASK64)
        elif t == "^":
            stack.append(mem(stack.pop()))
        elif t == "$rsp":
            stack.append(rsp & MASK64)
        elif t == ".cfa":
            if cfa is None:
                raise CfiEvalError(".cfa 尚未定义就被引用")
            stack.append(cfa)
        else:
            stack.append(_parse_int(t) & MASK64)
    if len(stack) != 1:
        raise CfiEvalError("表达式求值结果不唯一")
    return stack[0]
