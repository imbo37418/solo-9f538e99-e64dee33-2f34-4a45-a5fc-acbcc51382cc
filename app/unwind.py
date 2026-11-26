"""隔离端调用链展开：凭 RIP/RSP 与按地址给出的栈字，用 STACK CFI 走帧。

规则（与需求逐条对应）：
* 首帧用 RIP 查规则和函数；后续帧用「返回地址 − 1」查。
* `.cfa` 的求值结果作为下一帧的 RSP。
* 解引用（^）只认请求中按地址给出的 64 位栈字，缺栈字即停。
* 停止原因：零返回地址 / 缺规则 / 缺栈字 / 栈指针未前进；
  另补两类防御性原因：PC 跑出模块装载区间、帧上限保护。
* 每帧报告实读规则记录条数（resolve 合并的 INIT+delta 数）；
  读到的完整状态（INIT）或地址变更（delta）各计一条。
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass

from .cfi import CfiBlock, CfiEvalError, eval_expr, find_block

MASK64 = (1 << 64) - 1
MAX_FRAMES = 1024  # 防御性帧上限，防异常 CFI 造成的循环

# 需求规定的四类停止原因 + 两类防御性原因
REASON_ZERO_RA = "zero_return_address"
REASON_MISSING_RULE = "missing_rule"
REASON_MISSING_WORD = "missing_stack_word"
REASON_NO_PROGRESS = "stack_pointer_not_advancing"
REASON_OUT_OF_MODULE = "out_of_module"
REASON_FRAME_LIMIT = "frame_limit"


class MissingStackWord(CfiEvalError):
    def __init__(self, addr: int):
        super().__init__(f"缺栈字: 0x{addr:X}")
        self.address = addr


@dataclass
class Frame:
    index: int
    pc: int                  # 本帧查规则/函数用的 PC（首帧=RIP，后续=RA−1）
    module_id: str | None
    module_name: str
    module_offset: int | None
    function: str | None
    function_offset: int | None
    rsp: int                 # 本帧求值用的 RSP（上一帧 .cfa）
    cfa: int | None          # 本帧 .cfa 求值结果（= 下一帧 RSP）
    return_address: int | None
    ra_source_address: int | None  # .ra 经解引用取得时的栈地址；直接值为 None
    rules_read: int          # 实读规则记录条数
    cfi_index_line: int | None     # 命中 CFI 块在 cfi_text 中的起始行号


def _find_func(sym, offset: int):
    funcs = sym.funcs
    i = bisect_right([f.start for f in funcs], offset) - 1
    if i >= 0 and offset < funcs[i].end:
        return funcs[i], offset - funcs[i].start
    return None, None


def _find_module(modules: list[dict], addr: int) -> dict | None:
    for m in modules:
        if m["load_base"] <= addr < m["load_end"]:
            return m
    return None


def _line_of(m: dict, block: CfiBlock) -> int | None:
    for entry in m.get("cfi_index", []):
        if int(entry["start"], 16) == block.start:
            return entry["line_offset"]
    return None


def _ra_source(expr: list[str]) -> bool:
    """`.ra` 表达式是否以 `^` 结尾（返回地址经解引用取得）。

    为真时，被解引用的栈地址由调用方复用同一求值器对 `^` 前缀求值得到。
    """
    return len(expr) > 1 and expr[-1] == "^"


def unwind(modules: list[dict], rip: int, rsp: int,
           stack_words: dict[int, int]) -> dict:
    """展开调用链。返回 {frames: [...], stop_reason, stop_detail, stopped_at}。"""
    frames: list[Frame] = []
    mem = dict(stack_words)

    def read_mem(addr: int) -> int:
        addr &= MASK64
        if addr not in mem:
            raise MissingStackWord(addr)
        return mem[addr]

    def stop(reason: str, detail: str, depth: int) -> dict:
        return {"frames": frames, "stop_reason": reason,
                "stop_detail": detail, "stopped_at": depth}

    pc = rip
    cur_rsp = rsp & MASK64
    while True:
        depth = len(frames)
        if depth >= MAX_FRAMES:
            return stop(REASON_FRAME_LIMIT,
                        f"达到防御性帧上限 {MAX_FRAMES}", depth)

        m = _find_module(modules, pc)
        if m is None:
            return stop(REASON_OUT_OF_MODULE,
                        f"PC 0x{pc:X} 不在任何模块装载区间内", depth)

        off = pc - m["load_base"]
        func, func_off = _find_func(m["sym"], off)
        block: CfiBlock | None = find_block(m["cfi_blocks"], off)
        if block is None:
            return stop(REASON_MISSING_RULE,
                        f"模块 {m['name'] or m['id']} 偏移 0x{off:X} 处"
                        f"没有覆盖该地址的 STACK CFI 规则", depth)

        rules, rules_read = block.resolve(off)
        cfa_expr = rules.get(".cfa")
        ra_expr = rules.get(".ra")
        if cfa_expr is None:
            return stop(REASON_MISSING_RULE,
                        f"偏移 0x{off:X} 处生效规则缺少 .cfa", depth)
        if ra_expr is None:
            return stop(REASON_MISSING_RULE,
                        f"偏移 0x{off:X} 处生效规则缺少 .ra", depth)
        try:
            cfa = eval_expr(cfa_expr, cur_rsp, None, read_mem)
        except MissingStackWord as e:
            # .cfa 都求不出来：本帧无法确认
            return stop(REASON_MISSING_WORD, str(e), depth)
        except CfiEvalError as e:
            return stop(REASON_MISSING_RULE, f"规则求值失败: {e}", depth)
        try:
            ra = eval_expr(ra_expr, cur_rsp, cfa, read_mem)
        except MissingStackWord as e:
            # .cfa 已确认、函数已命中：本帧成立，仅缺取下一帧所需的返回地址栈字
            frames.append(Frame(
                index=depth, pc=pc, module_id=m["id"],
                module_name=m["name"] or m["id"], module_offset=off,
                function=func.name if func else None,
                function_offset=func_off,
                rsp=cur_rsp, cfa=cfa, return_address=None,
                ra_source_address=None, rules_read=rules_read,
                cfi_index_line=_line_of(m, block)))
            return stop(REASON_MISSING_WORD, str(e), depth + 1)
        except CfiEvalError as e:
            return stop(REASON_MISSING_RULE, f"规则求值失败: {e}", depth)

        ra_src = None
        if _ra_source(ra_expr):
            try:  # 解引用前缀即为返回地址所在的栈地址
                ra_src = eval_expr(ra_expr[:-1], cur_rsp, cfa, read_mem)
            except CfiEvalError:
                ra_src = None

        frames.append(Frame(
            index=depth, pc=pc, module_id=m["id"],
            module_name=m["name"] or m["id"], module_offset=off,
            function=func.name if func else None,
            function_offset=func_off,
            rsp=cur_rsp, cfa=cfa, return_address=ra,
            ra_source_address=ra_src, rules_read=rules_read,
            cfi_index_line=_line_of(m, block)))

        if ra == 0:
            return stop(REASON_ZERO_RA,
                        f"第 {depth} 帧返回地址为零，调用链结束", depth + 1)
        next_pc = (ra - 1) & MASK64
        next_rsp = cfa  # .cfa 作下一帧 RSP
        if next_rsp <= cur_rsp:
            return stop(REASON_NO_PROGRESS,
                        f"下一帧 RSP 0x{next_rsp:X} 未超过当前 RSP 0x{cur_rsp:X}",
                        depth + 1)
        pc, cur_rsp = next_pc, next_rsp
