"""符号交接 API。

角色（环境变量 ROLE）：
  source    源端：挂符号目录，负责制件与下载
  isolated  隔离端：不挂源符号目录，负责导入交接件与查址
  both      本地调试：同时开放两组接口

源端接口：
  POST /handover/produce            制件（填 FUNC 条数与字节上限，返回实耗）
  GET  /handover/artifacts/{id}     下载交接件
隔离端接口：
  POST /handover/import             导入交接件（坏件不替换旧件）
  GET  /handover/current            当前交接件信息
  GET  /lookup?address=0x...        凭绝对地址查函数
"""
from __future__ import annotations

import os
from bisect import bisect_right

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse

from . import breakpad
from . import package as pkg
from .schemas import ProduceRequest
from .state import IsolatedStore, SourceStore

DESC = """设备崩溃后，隔离网同事凭绝对地址找函数的交接 API。

* 源端读取本机 .sym（仅处理 MODULE 与互不重叠的 FUNC），按现场装载区间
  与待查区间制件：整份符号优先，超限则裁剪片段；仍超限则告知原因。
* 隔离端只凭交接件查址：绝对地址 − 现场装载起点 = 模块内偏移，
  用相符模块 ID 的符号命中函数，返回函数名与函数内偏移。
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
                  summary="制件：按装载区间与待查区间打出交接件")
        def produce(req: ProduceRequest):
            # 1) 定位并解析各模块的 .sym（仅 MODULE 与互不重叠的 FUNC）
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
                        sym = breakpad.parse_sym(f.read())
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

            # 2) 组装整份与裁剪两版：整份能装就整份，否则裁剪片段
            whole_mods, trim_mods = [], []
            per_module = []
            for m in req.modules:
                sym = parsed[m.id]
                name = m.name or sym.module.name
                base_entry = {"id": m.id, "name": name,
                              "load_base": m.load_base, "load_end": m.load_end}
                whole_mods.append({**base_entry, "symbols": sym.raw_text})
                kept = breakpad.trim_funcs(sym.funcs, ranges, m.load_base)
                trim_mods.append({**base_entry,
                                  "symbols": breakpad.render_sym(sym.module, kept)})
                per_module.append({"id": m.id, "name": name,
                                   "load_base": hex(m.load_base),
                                   "load_end": hex(m.load_end),
                                   "funcs_parsed": len(sym.funcs),
                                   "funcs_included": len(kept),
                                   "source": paths[m.id]})

            stats = {"funcs_parsed": total_funcs}
            whole_blob = pkg.build_package(
                whole_mods, ranges,
                {**stats, "mode": "whole",
                 "funcs_included": total_funcs})
            if len(whole_blob) <= req.max_bytes:
                blob, mode = whole_blob, "whole"
                funcs_included = total_funcs
            else:
                trim_blob = pkg.build_package(
                    trim_mods, ranges,
                    {**stats, "mode": "trimmed",
                     "funcs_included": sum(pm["funcs_included"]
                                           for pm in per_module)})
                if len(trim_blob) > req.max_bytes:
                    raise HTTPException(422, detail={
                        "reason": "下载包字节超限：整份与裁剪片段均装不下，未出件",
                        "whole_bytes": len(whole_blob),
                        "trimmed_bytes": len(trim_blob),
                        "max_bytes": req.max_bytes})
                blob, mode = trim_blob, "trimmed"
                funcs_included = sum(pm["funcs_included"] for pm in per_module)

            aid = src.save(blob)
            covered = []
            uncovered = []
            for s, e in ranges:
                hit = any(m.load_base <= s and e <= m.load_end
                          for m in req.modules)
                (covered if hit else uncovered).append(
                    {"start": hex(s), "end": hex(e)})
            return {
                "artifact_id": aid,
                "mode": mode,
                "funcs_parsed": total_funcs,      # 实耗：源端解析的 FUNC 条数
                "funcs_included": funcs_included,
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
                "package_bytes": len(blob),
                "modules": [{"id": m["id"], "name": m["name"],
                             "load_base": hex(m["load_base"]),
                             "load_end": hex(m["load_end"]),
                             "funcs": len(m["sym"].funcs)}
                            for m in parsed["modules"]],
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
                "modules": [{"id": m["id"], "name": m["name"],
                             "load_base": hex(m["load_base"]),
                             "load_end": hex(m["load_end"]),
                             "funcs": len(m["sym"].funcs)}
                            for m in art["modules"]],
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

    return app


app = create_app()
