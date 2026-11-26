"""符号交接 API。

角色（环境变量 ROLE）：
  source    源端：挂符号目录，负责制件与下载
  isolated  隔离端：不挂源符号目录，负责导入交接件、查址与调用链展开
  both      本地调试：同时开放两组接口

源端接口：
  POST /handover/produce            制件（FUNC 条数/字节/每帧规则记录三项限额）
  GET  /handover/artifacts/{id}     下载交接件
隔离端接口：
  POST /handover/import             导入交接件（坏件不替换旧件）
  GET  /handover/current            当前交接件信息
  GET  /lookup?address=0x...        凭绝对地址查函数
  POST /unwind                      凭 RIP/RSP/栈字展开调用链
"""
from __future__ import annotations

import os
from bisect import bisect_right

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse

from . import breakpad
from . import package as pkg
from .cfi import build_index, render_cfi
from .schemas import ProduceRequest, UnwindRequest
from .state import IsolatedStore, SourceStore
from .unwind import unwind as run_unwind

DESC = """设备崩溃后，隔离网同事凭绝对地址找函数、凭 RIP/RSP/栈字找调用链。

* 源端读取本机 .sym（MODULE + 互不重叠 FUNC，可选 STACK CFI 子集），
  按现场装载区间与待查区间制件：整份优先，超限则裁剪；仍超限则告知原因。
* 隔离端只凭交接件查址/走帧：绝对地址 − 现场装载起点 = 模块内偏移；
  首帧用 RIP，后续用返回地址减一查 CFI 规则与函数，.cfa 作下一帧 RSP。
"""


def create_app(role: str | None = None, symbol_dir: str | None = None,
               data_dir: str | None = None) -> FastAPI:
    role = (role or os.getenv("ROLE", "both")).lower()
    symbol_dir = symbol_dir or os.getenv("SYMBOL_DIR", "/symbols")
    data_dir = data_dir or os.getenv("DATA_DIR", "/data")

    app = FastAPI(title="符号交接 API", description=DESC)
    app.state.role = role

    @app.get("/", include_in_schema=False)
    def index():
        return {"role": role, "docs": "/docs"}

    @app.get("/health", tags=["common"])
    def health():
        return {"status": "ok", "role": role}

    # ---------------- 源端 ----------------
    if role in ("source", "both"):
        src = SourceStore(os.path.join(data_dir, "source"))

        def find_sym_file(module_id: str) -> str | None:
            for root, _, files in os.walk(symbol_dir):
                for fn in sorted(files):
                    if not fn.endswith(".sym"):
                        continue
                    p = os.path.join(root, fn)
                    try:
                        with open(p, "r", encoding="utf-8",
                                  errors="replace") as f:
                            first = f.readline()
                    except OSError:
                        continue
                    if first.startswith("MODULE "):
                        parts = first.split(" ", 4)
                        if (len(parts) >= 4
                                and parts[3].strip().upper() == module_id.upper()):
                            return p
            return None

        @app.post("/handover/produce", tags=["source"],
                  summary="制件：按装载区间与待查区间打出交接件（可选 STACK CFI）")
        def produce(req: ProduceRequest):
            # 1) 定位并解析各模块的 .sym（MODULE + 互不重叠 FUNC；CFI 严格按子集解析）
            parsed: dict[str, breakpad.SymFile] = {}
            paths: dict[str, str] = {}
            total_funcs = 0
            for m in req.modules:
                path = find_sym_file(m.id)
                if path is None:
                    raise HTTPException(422, detail={
                        "reason": f"源端找不到模块 ID {m.id} 的 .sym 文件"})
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        text = f.read()
                    # 不带 CFI 制件时，STACK CFI 不参与解析，其语法不影响出件
                    if not req.include_cfi:
                        text = "\n".join(
                            ln for ln in text.splitlines()
                            if not ln.startswith("STACK CFI"))
                    sym = breakpad.parse_sym(text)
                except (OSError, ValueError) as e:
                    raise HTTPException(422, detail={
                        "reason": f"模块 {m.id} 符号解析失败: {e}"})
                parsed[m.id] = sym
                paths[m.id] = path
                total_funcs += len(sym.funcs)
            if total_funcs > req.max_funcs:
                raise HTTPException(422, detail={
                    "reason": "源端可解析的 FUNC 条数超限，未出件",
                    "needed_funcs": total_funcs, "max_funcs": req.max_funcs})

            ranges = [(r.start, r.end) for r in req.ranges]

            # 2) 每模块组装整份/裁剪两版（FUNC；CFI 整块保留，含区间外继承规则）
            whole_mods, trim_mods = [], []
            per_module = []
            for m in req.modules:
                sym = parsed[m.id]
                name = m.name or sym.module.name
                base_entry = {"id": m.id, "name": name,
                              "load_base": m.load_base, "load_end": m.load_end}

                kept_funcs = breakpad.trim_funcs(sym.funcs, ranges, m.load_base)
                whole_cfi = sym.cfi_blocks
                trim_cfi = (breakpad.trim_cfi_blocks(
                    sym.cfi_blocks, ranges, m.load_base)
                    if req.include_cfi else [])

                whole_entry = {**base_entry,
                               "symbols": breakpad.render_sym(sym.module, sym.funcs)}
                trim_entry = {**base_entry,
                              "symbols": breakpad.render_sym(
                                  sym.module, kept_funcs, trim_cfi)}
                if req.include_cfi:
                    whole_entry.update(
                        cfi_text=render_cfi(whole_cfi),
                        cfi_index=build_index(whole_cfi))
                    trim_entry.update(
                        cfi_text=render_cfi(trim_cfi),
                        cfi_index=build_index(trim_cfi))
                whole_mods.append(whole_entry)
                trim_mods.append(trim_entry)

                per_module.append({
                    "id": m.id, "name": name,
                    "load_base": hex(m.load_base),
                    "load_end": hex(m.load_end),
                    "funcs_parsed": len(sym.funcs),
                    "funcs_included_whole": len(sym.funcs),
                    "funcs_included_trimmed": len(kept_funcs),
                    "cfi_blocks": len(whole_cfi),
                    "cfi_records": sum(b.record_count for b in whole_cfi),
                    "cfi_blocks_trimmed": len(trim_cfi),
                    "cfi_records_trimmed": sum(b.record_count for b in trim_cfi),
                    "source": paths[m.id],
                })

            # 3) 每帧可读规则记录上限：任一保留块超 max_rules 即该版不能出件
            def rule_offenders(blocks_by_mod):
                out = []
                for mid, blocks in blocks_by_mod:
                    for b in blocks:
                        if b.record_count > req.max_rules:
                            out.append({"module_id": mid,
                                        "block_start": hex(b.start),
                                        "block_end": hex(b.end),
                                        "records": b.record_count,
                                        "max_rules": req.max_rules})
                return out

            whole_offenders = (
                rule_offenders([(m.id, parsed[m.id].cfi_blocks)
                                for m in req.modules])
                if req.include_cfi else [])
            trim_offenders = (
                rule_offenders([
                    (m.id, breakpad.trim_cfi_blocks(
                        parsed[m.id].cfi_blocks, ranges, m.load_base))
                    for m in req.modules])
                if req.include_cfi else [])
            whole_rule_ok = not whole_offenders
            trim_rule_ok = not trim_offenders

            stats_base = {"funcs_parsed": total_funcs,
                          "include_cfi": req.include_cfi,
                          "max_rules": req.max_rules}

            def cfi_totals(blocks_by_mod):
                return (sum(len(bs) for _, bs in blocks_by_mod),
                        sum(b.record_count for _, bs in blocks_by_mod
                            for b in bs))

            if req.include_cfi:
                whole_cfi_pairs = [(m.id, parsed[m.id].cfi_blocks)
                                   for m in req.modules]
                trim_cfi_pairs = [
                    (m.id, breakpad.trim_cfi_blocks(
                        parsed[m.id].cfi_blocks, ranges, m.load_base))
                    for m in req.modules]
            else:
                whole_cfi_pairs = [(m.id, []) for m in req.modules]
                trim_cfi_pairs = list(whole_cfi_pairs)

            whole_blob = pkg.build_package(
                whole_mods, ranges,
                {**stats_base, "mode": "whole",
                 "funcs_included": total_funcs,
                 "cfi_blocks_included": cfi_totals(whole_cfi_pairs)[0],
                 "cfi_records_included": cfi_totals(whole_cfi_pairs)[1]})
            trim_blob = pkg.build_package(
                trim_mods, ranges,
                {**stats_base, "mode": "trimmed",
                 "funcs_included": sum(pm["funcs_included_trimmed"]
                                       for pm in per_module),
                 "cfi_blocks_included": cfi_totals(trim_cfi_pairs)[0],
                 "cfi_records_included": cfi_totals(trim_cfi_pairs)[1]})

            whole_byte_ok = len(whole_blob) <= req.max_bytes
            trim_byte_ok = len(trim_blob) <= req.max_bytes

            if whole_byte_ok and whole_rule_ok:
                blob, mode = whole_blob, "whole"
                cfi_blocks_n, cfi_records_n = cfi_totals(whole_cfi_pairs)
                funcs_included = total_funcs
            elif trim_byte_ok and trim_rule_ok:
                blob, mode = trim_blob, "trimmed"
                cfi_blocks_n, cfi_records_n = cfi_totals(trim_cfi_pairs)
                funcs_included = sum(pm["funcs_included_trimmed"]
                                     for pm in per_module)
            else:
                reasons = []
                if not whole_byte_ok or not trim_byte_ok:
                    reasons.append("下载包字节超限：整份与裁剪片段均装不下")
                if whole_offenders or trim_offenders:
                    reasons.append("每帧可读规则记录超限："
                                   "存在 CFI 块记录条数（INIT+delta）大于 max_rules")
                raise HTTPException(422, detail={
                    "reason": "；".join(reasons) + "，未出件",
                    "whole_bytes": len(whole_blob),
                    "trimmed_bytes": len(trim_blob),
                    "max_bytes": req.max_bytes,
                    "max_rules": req.max_rules,
                    "whole_rule_offenders": whole_offenders,
                    "trimmed_rule_offenders": trim_offenders})

            aid = src.save(blob)
            covered, uncovered = [], []
            for s, e in ranges:
                hit = any(m.load_base <= s and e <= m.load_end
                          for m in req.modules)
                (covered if hit else uncovered).append(
                    {"start": hex(s), "end": hex(e)})
            return {
                "artifact_id": aid,
                "mode": mode,
                "include_cfi": req.include_cfi,
                "max_rules": req.max_rules,
                "funcs_parsed": total_funcs,      # 实耗：源端解析的 FUNC 条数
                "funcs_included": funcs_included,
                "cfi_blocks_included": cfi_blocks_n,
                "cfi_records_included": cfi_records_n,
                "package_bytes": len(blob),        # 实耗：下载包字节
                "max_funcs": req.max_funcs,
                "max_bytes": req.max_bytes,
                "download_url": f"/handover/artifacts/{aid}",
                "modules": per_module,
                "covered_ranges": covered,
                "uncovered_ranges": uncovered,
            }

        @app.get("/handover/artifacts/{aid}", tags=["source"],
                 summary="下载交接件")
        def download(aid: str):
            p = src.path(aid)
            if p is None:
                raise HTTPException(404, detail={"reason": "交接件不存在"})
            return FileResponse(p, media_type="application/gzip",
                                filename=f"handover-{aid}.sympkg.gz")

    # ---------------- 隔离端 ----------------
    if role in ("isolated", "both"):
        iso = IsolatedStore(os.path.join(data_dir, "isolated"))

        def _module_summary(m: dict) -> dict:
            return {"id": m["id"], "name": m["name"],
                    "load_base": hex(m["load_base"]),
                    "load_end": hex(m["load_end"]),
                    "funcs": len(m["sym"].funcs),
                    "cfi_blocks": len(m.get("cfi_blocks") or []),
                    "cfi_records": sum(b.record_count
                                       for b in (m.get("cfi_blocks") or []))}

        @app.post("/handover/import", tags=["isolated"],
                  summary="导入交接件（缺模块或损坏的件不会替换当前可查件）")
        async def import_package(file: UploadFile = File(...)):
            blob = await file.read()
            had_old = iso.current is not None
            try:
                parsed = iso.import_package(blob)
            except pkg.PackageError as e:
                raise HTTPException(400, detail={
                    "reason": f"交接件无效，已保留当前可查件: {e}"})
            return {
                "status": "imported",
                "replaced_previous": had_old,
                "sha256": parsed["sha256"],
                "package_version": parsed["version"],
                "package_bytes": len(blob),
                "modules": [_module_summary(m) for m in parsed["modules"]],
                "ranges": [{"start": hex(s), "end": hex(e)}
                           for s, e in parsed["ranges"]],
            }

        @app.get("/handover/current", tags=["isolated"],
                 summary="当前交接件信息")
        def current():
            art = iso.current
            if art is None:
                raise HTTPException(404, detail={"reason": "尚未导入可查的交接件"})
            return {
                "sha256": art["sha256"],
                "version": art["version"],
                "modules": [_module_summary(m) for m in art["modules"]],
                "ranges": [{"start": hex(s), "end": hex(e)}
                           for s, e in art["ranges"]],
                "stats": art["stats"],
            }

        @app.get("/lookup", tags=["isolated"],
                 summary="凭绝对地址查函数（按现场装载起点换算偏移）")
        def lookup(address: str = Query(
            ..., description="绝对地址，十六进制 0x... 或十进制",
            examples=["0x7F001040"])):
            try:
                addr = pkg.parse_address(address)
            except pkg.PackageError as e:
                raise HTTPException(400, detail={"reason": str(e)})
            art = iso.current
            if art is None:
                raise HTTPException(409, detail={
                    "reason": "尚未导入可查的交接件"})
            for m in art["modules"]:
                if m["load_base"] <= addr < m["load_end"]:
                    off = addr - m["load_base"]
                    funcs = m["sym"].funcs
                    i = bisect_right(m["starts"], off) - 1
                    if i >= 0 and off < funcs[i].end:
                        f = funcs[i]
                        return {
                            "status": "hit",
                            "address": hex(addr),
                            "module_id": m["id"],
                            "module_name": m["name"],
                            "module_offset": hex(off),
                            "function": f.name,
                            "function_offset": hex(off - f.start),
                        }
                    return {
                        "status": "no_symbol",
                        "detail": f"地址在模块 {m['name'] or m['id']} 的装载区间内，"
                                  f"但交接件中没有覆盖该偏移的 FUNC",
                        "address": hex(addr),
                        "module_id": m["id"],
                        "module_offset": hex(off),
                    }
            return {
                "status": "out_of_range",
                "detail": "地址不在交接件的任何模块装载区间内",
                "address": hex(addr),
            }

        @app.post("/unwind", tags=["isolated"],
                  summary="凭 RIP/RSP 与 64 位栈字展开调用链（STACK CFI 走帧）")
        def unwind(req: UnwindRequest):
            art = iso.current
            if art is None:
                raise HTTPException(409, detail={
                    "reason": "尚未导入可查的交接件"})
            mem = {w.address: w.value for w in req.stack_words}
            result = run_unwind(art["modules"], req.rip, req.rsp, mem)
            return {
                "request": {"rip": hex(req.rip), "rsp": hex(req.rsp),
                            "stack_words": [{"address": hex(w.address),
                                             "value": hex(w.value)}
                                            for w in req.stack_words]},
                "frames_confirmed": len(result["frames"]),
                "stop_reason": result["stop_reason"],
                "stop_detail": result["stop_detail"],
                "stopped_at": result["stopped_at"],
                "frames": [
                    {
                        "index": f.index,
                        "pc": hex(f.pc),
                        "module_id": f.module_id,
                        "module_name": f.module_name,
                        "module_offset": (hex(f.module_offset)
                                          if f.module_offset is not None else None),
                        "function": f.function,
                        "function_offset": (hex(f.function_offset)
                                            if f.function_offset is not None else None),
                        "rsp": hex(f.rsp),
                        "cfa": hex(f.cfa) if f.cfa is not None else None,
                        "return_address": (hex(f.return_address)
                                           if f.return_address is not None else None),
                        "ra_source_address": (hex(f.ra_source_address)
                                              if f.ra_source_address is not None
                                              else None),
                        "rules_read": f.rules_read,
                        "cfi_index_line": f.cfi_index_line,
                    }
                    for f in result["frames"]
                ],
            }

    return app


app = create_app()
