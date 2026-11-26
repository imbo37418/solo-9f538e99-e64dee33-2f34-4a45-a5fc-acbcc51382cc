"""交接件（下载包）的构建与校验。

交接件 = gzip(JSON)。JSON 内含：
  format/version     格式标识
  modules[]          id、name、load_base、load_end（十六进制字符串）、symbols 文本
  ranges[]           待查绝对地址区间 [start, end)
  stats              制件统计（解析/收录 FUNC 条数、整份或裁剪）
  sha256             对其余字段规范化序列化的 SHA-256

任何损坏（gzip 坏、JSON 坏、校验不符、缺模块、模块 ID 与符号不符、
区间非法或重叠）都抛 PackageError，调用方据此拒绝替换旧件。
"""
from __future__ import annotations

import gzip
import hashlib
import json

from .breakpad import parse_sym

FORMAT = "sym-handover"
VERSION = 1


class PackageError(ValueError):
    """交接件无效。"""


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def build_package(modules: list[dict], ranges: list[tuple[int, int]],
                  stats: dict) -> bytes:
    """modules 项：{id, name, load_base:int, load_end:int, symbols:str}。"""
    payload = {
        "format": FORMAT,
        "version": VERSION,
        "modules": [
            {
                "id": m["id"],
                "name": m["name"],
                "load_base": hex(m["load_base"]),
                "load_end": hex(m["load_end"]),
                "symbols": m["symbols"],
            }
            for m in modules
        ],
        "ranges": [{"start": hex(s), "end": hex(e)} for s, e in ranges],
        "stats": stats,
    }
    payload["sha256"] = hashlib.sha256(_canonical(payload)).hexdigest()
    return gzip.compress(json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                         mtime=0)


def parse_address(v, what="地址") -> int:
    if isinstance(v, bool):
        raise PackageError(f"{what}非法: {v!r}")
    if isinstance(v, int):
        n = v
    elif isinstance(v, str):
        s = v.strip().replace("_", "")
        try:
            n = int(s, 16) if s.lower().startswith("0x") else int(s, 10)
        except ValueError:
            raise PackageError(f"{what}非法: {v!r}")
    else:
        raise PackageError(f"{what}非法: {v!r}")
    if n < 0:
        raise PackageError(f"{what}不能为负: {v!r}")
    return n


def parse_package(blob: bytes) -> dict:
    """解压并校验交接件，返回 {modules, ranges, sha256, stats}。

    modules 项附加解析结果：sym（SymFile）与 starts（FUNC 起点表，供二分）。
    """
    data = blob
    if data[:2] == b"\x1f\x8b":
        try:
            data = gzip.decompress(data)
        except Exception as e:  # OSError / EOFError / zlib.error 等
            raise PackageError(f"gzip 解压失败: {e}")
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise PackageError(f"JSON 解析失败: {e}")
    if not isinstance(payload, dict):
        raise PackageError("交接件不是 JSON 对象")
    if payload.get("format") != FORMAT or payload.get("version") != VERSION:
        raise PackageError("格式或版本不符")
    sha = payload.get("sha256")
    if not isinstance(sha, str) or not sha:
        raise PackageError("缺少 sha256")
    body = {k: v for k, v in payload.items() if k != "sha256"}
    if hashlib.sha256(_canonical(body)).hexdigest() != sha.lower():
        raise PackageError("sha256 校验不符，交接件已损坏")

    modules = payload.get("modules")
    if not isinstance(modules, list) or not modules:
        raise PackageError("交接件缺少模块")
    seen: list[tuple[int, int]] = []
    out_modules: list[dict] = []
    for i, m in enumerate(modules):
        if not isinstance(m, dict):
            raise PackageError(f"模块[{i}] 不是对象")
        try:
            mid = str(m["id"])
            name = str(m.get("name") or "")
            base = parse_address(m["load_base"], "load_base")
            end = parse_address(m["load_end"], "load_end")
            symbols = m["symbols"]
        except KeyError as e:
            raise PackageError(f"模块[{i}] 缺字段 {e}")
        if not isinstance(symbols, str) or not symbols.strip():
            raise PackageError(f"模块 {mid} 缺符号")
        if not base < end:
            raise PackageError(f"模块 {mid} 装载区间非法（含起点不含终点）")
        try:
            sym = parse_sym(symbols)
        except ValueError as e:
            raise PackageError(f"模块 {mid} 符号解析失败: {e}")
        if sym.module.id.upper() != mid.upper():
            raise PackageError(
                f"模块 {mid} 的符号 MODULE ID 不符: {sym.module.id}")
        for pb, pe in seen:
            if base < pe and pb < end:
                raise PackageError("模块装载区间互相重叠")
        seen.append((base, end))
        out_modules.append({
            "id": mid, "name": name, "load_base": base, "load_end": end,
            "symbols": symbols, "sym": sym,
            "starts": [f.start for f in sym.funcs],
        })

    out_ranges: list[tuple[int, int]] = []
    for r in payload.get("ranges") or []:
        s = parse_address(r["start"], "range.start")
        e = parse_address(r["end"], "range.end")
        if not s < e:
            raise PackageError("待查区间非法（含起点不含终点）")
        out_ranges.append((s, e))
    return {
        "modules": out_modules,
        "ranges": out_ranges,
        "sha256": sha.lower(),
        "stats": payload.get("stats") or {},
    }
