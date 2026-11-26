"""Breakpad .sym 解析与裁剪。

仅处理两类记录：
  MODULE <os> <arch> <module_id> <name>
  FUNC [m] <start> <size> <param_size> <name>   （地址为模块内偏移，十六进制）

FILE / 行号 / PUBLIC / STACK 等记录一律不处理。
FUNC 区间按 [start, start+size) 理解（含起点、不含终点），
互不重叠的 FUNC 才被保留：排序后与前一区间重叠的记录直接丢弃。
"""
from __future__ import annotations

from dataclasses import dataclass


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


def parse_sym(text: str) -> SymFile:
    module: ModuleInfo | None = None
    funcs: list[Func] = []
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
        # 其它记录（FILE、行号、PUBLIC、STACK 等）不处理
    if module is None:
        raise ValueError("缺少 MODULE 行")
    # 仅保留互不重叠的 FUNC
    funcs.sort(key=lambda f: (f.start, f.end))
    kept: list[Func] = []
    for f in funcs:
        if kept and f.start < kept[-1].end:
            continue  # 与前一区间重叠，丢弃
        kept.append(f)
    return SymFile(module=module, funcs=kept, raw_text=text)


def render_sym(module: ModuleInfo, funcs: list[Func]) -> str:
    """渲染裁剪后的符号片段：MODULE 行 + 给定 FUNC 行。"""
    lines = [f"MODULE {module.os} {module.arch} {module.id} {module.name}"]
    for f in funcs:
        lines.append(f"FUNC {f.start:X} {f.size:X} {f.param:X} {f.name}")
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
