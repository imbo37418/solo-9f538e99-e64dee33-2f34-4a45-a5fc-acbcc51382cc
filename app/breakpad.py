"""Breakpad .sym 解析与裁剪。

处理记录：
  MODULE <os> <arch> <module_id> <name>
  FUNC [m] <start> <size> <param_size> <name>   （地址为模块内偏移，十六进制）
  STACK CFI INIT / STACK CFI                    （交由 app.cfi 处理，仅在要求时收录）

FILE / 行号 / PUBLIC 等记录不处理。
FUNC 区间按 [start, start+size) 理解（含起点、不含终点），
互不重叠的 FUNC 才被保留：排序后与前一区间重叠的记录直接丢弃。
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .cfi import CfiBlock, CfiError, parse_cfi_text, render_cfi, trim_cfi


@dataclass
class ModuleInfo:
    os: str
    arch: str
    id: str
    name: str


@dataclass
class Func:
    start: int  # 模块内偏移，含
    size: int
    param: int
    name: str

    @property
    def end(self) -> int:  # 不含
        return self.start + self.size


@dataclass
class SymFile:
    module: ModuleInfo
    funcs: list[Func]  # 已按起点排序、互不重叠
    raw_text: str
    cfi_blocks: list[CfiBlock] = field(default_factory=list)
    cfi_lines: list[str] = field(default_factory=list)  # 原始 STACK CFI 行

    @property
    def cfi_text(self) -> str:
        """规范化 CFI 文本（制件与索引行号都以此为准）。"""
        return render_cfi(self.cfi_blocks)


def parse_sym(text: str) -> SymFile:
    module: ModuleInfo | None = None
    funcs: list[Func] = []
    cfi_lines: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.startswith("MODULE "):
            parts = line.split(" ", 4)
            if len(parts) < 5 or not parts[3].strip():
                raise ValueError(f"第 {lineno} 行 MODULE 格式错误: {line!r}")
            module = ModuleInfo(os=parts[1], arch=parts[2],
                                id=parts[3].strip(), name=parts[4].strip())
        elif line.startswith("FUNC "):
            body = line[5:]
            if body.startswith("m "):  # FUNC m ...（multiple 标记），同样处理
                body = body[2:]
            parts = body.split(" ", 3)
            if len(parts) < 4:
                raise ValueError(f"第 {lineno} 行 FUNC 格式错误: {line!r}")
            try:
                start = int(parts[0], 16)
                size = int(parts[1], 16)
                param = int(parts[2], 16)
            except ValueError:
                raise ValueError(f"第 {lineno} 行 FUNC 地址非十六进制: {line!r}")
            funcs.append(Func(start=start, size=size, param=param,
                              name=parts[3].strip()))
        elif line.startswith("STACK CFI"):
            cfi_lines.append(line)
        # 其它记录（FILE、行号、PUBLIC 等）不处理
    if module is None:
        raise ValueError("缺少 MODULE 行")
    # 仅保留互不重叠的 FUNC
    funcs.sort(key=lambda f: (f.start, f.end))
    kept: list[Func] = []
    for f in funcs:
        if kept and f.start < kept[-1].end:
            continue  # 与前一区间重叠，丢弃
        kept.append(f)
    # STACK CFI：存在即按子集严格解析（不支持的语法在此报错）
    try:
        cfi_blocks = parse_cfi_text("\n".join(cfi_lines)) if cfi_lines else []
    except CfiError as e:
        raise ValueError(str(e)) from None
    return SymFile(module=module, funcs=kept, raw_text=text,
                   cfi_blocks=cfi_blocks, cfi_lines=cfi_lines)


def render_sym(module: ModuleInfo, funcs: list[Func],
               cfi_blocks: list[CfiBlock] | None = None) -> str:
    """渲染裁剪后的符号片段：MODULE 行 + FUNC 行 + 可选 STACK CFI 行。"""
    lines = [f"MODULE {module.os} {module.arch} {module.id} {module.name}"]
    for f in funcs:
        lines.append(f"FUNC {f.start:X} {f.size:X} {f.param:X} {f.name}")
    if cfi_blocks:
        lines.append(render_cfi(cfi_blocks).rstrip("\n"))
    return "\n".join(lines) + "\n"


def trim_funcs(funcs: list[Func], ranges_abs: list[tuple[int, int]],
               load_base: int) -> list[Func]:
    """保留与任一待查区间相交的 FUNC。

    ranges_abs 为绝对地址区间 [start, end)。函数按现场装载起点换算成
    绝对地址后做相交判断，因此横跨区间端点的函数也会被保留。
    """
    out: list[Func] = []
    for f in funcs:
        a, b = load_base + f.start, load_base + f.end
        if any(a < r_end and r_start < b for r_start, r_end in ranges_abs):
            out.append(f)
    return out


def trim_cfi_blocks(blocks: list[CfiBlock],
                    ranges_abs: list[tuple[int, int]],
                    load_base: int) -> list[CfiBlock]:
    """保留与任一待查区间相交的 CFI 块（整块保留，继承链不拆）。"""
    return trim_cfi(blocks, ranges_abs, load_base)
