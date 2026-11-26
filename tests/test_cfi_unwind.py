"""STACK CFI 制件/导入与调用链展开测试。

覆盖：
  - CFI 子集解析（支持/不支持 token、后缀表达式、区间外继承）
  - 制件三项限额（max_funcs/max_bytes/max_rules）与整份/裁剪实耗
  - 索引只存定位信息、导入逐项校验、坏件不顶掉当前件、v1 旧件照常查址
  - /unwind：跨模块跨区间 3 帧展开、零返回地址/缺规则/缺栈字/栈指针未前进
"""
import gzip
import json
import os
import tempfile

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="handover-cfi-idle-"))

import pytest
from fastapi.testclient import TestClient

from app.cfi import (CfiError, build_index, eval_expr, parse_cfi_text,
                     render_cfi, trim_cfi)
from app.main import create_app

APP_ID = "AA11BB22CC33DD44EE55FF66001122330"
LIB_ID = "00112233445566778899AABBCCDDEEFF0"
SYMBOLS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "symbols")

APP_BASE = 0x7F000000
LIB_BASE = 0x7F100000

# 待查区间跨两个模块、且覆盖 main/parse_config/core_init 的 CFI 块
RANGES = [
    {"start": "0x7F001000", "end": "0x7F001080"},   # main + parse_config
    {"start": "0x7F100800", "end": "0x7F100860"},   # core_init 完整落入
]
REQ_CFI = {
    "modules": [
        {"id": APP_ID, "name": "app", "load_base": hex(APP_BASE),
         "load_end": "0x7F004000"},
        {"id": LIB_ID, "name": "libcore.so", "load_base": hex(LIB_BASE),
         "load_end": "0x7F102000"},
    ],
    "ranges": RANGES,
    "max_funcs": 100,
    "max_bytes": 1_000_000,
    "include_cfi": True,
    "max_rules": 10,
}


# ---------------- CFI 解析单元测试 ----------------

def test_cfi_parse_supported_subset_and_eval():
    blocks = parse_cfi_text(
        "STACK CFI INIT 1000 50 .cfa: $rsp 8 + .ra: .cfa -8 + ^\n"
        "STACK CFI 1020 .cfa: $rsp 16 + .ra: .cfa -16 + ^\n")
    assert len(blocks) == 1
    b = blocks[0]
    assert (b.start, b.size, b.end) == (0x1000, 0x50, 0x1050)
    assert b.record_count == 2
    # 区间外（INIT 之后、delta 之前）只能读到 INIT 完整状态
    rules, read = b.resolve(0x1000)
    assert read == 1 and set(rules) == {".cfa", ".ra"}
    # 区间内 delta 之后：INIT 继承 + delta 覆盖，读两条
    rules, read = b.resolve(0x1030)
    assert read == 2
    mem = {0x7F7FFFF0: 0xDEADBEEF}
    cfa = eval_expr(rules[".cfa"], 0x7F7FFFF0, None, mem.get)
    assert cfa == 0x7F800000
    ra = eval_expr(rules[".ra"], 0x7F7FFFF0, cfa, mem.get)
    assert ra == 0xDEADBEEF
    # 渲染往返一致
    assert parse_cfi_text(render_cfi(blocks))[0].record_count == 2


def test_cfi_unsupported_register_and_bad_tokens_rejected():
    bad = [
        "STACK CFI INIT 1000 50 .cfa: $rbp 8 + .ra: .cfa -8 + ^",   # 不支持的寄存器
        "STACK CFI INIT 1000 50 .cfa: $rsp .ra + .ra: .cfa -8 + ^",  # .ra 入表达式
        "STACK CFI INIT 1000 50 .cfa: 8 + .ra: .cfa -8 + ^",         # 后缀非法
        "STACK CFI INIT 1000 50 .ra: .cfa -8 + ^",                   # INIT 缺 .cfa
        "STACK CFI 2000 .cfa: $rsp 8 +",                             # delta 先于 INIT
        "STACK CFI INIT 1000 50 .cfa: $rsp 8 +\n"
        "STACK CFI 1010 .cfa: $rsp 8 +\n"
        "STACK CFI 1008 .cfa: $rsp 8 +",                             # delta 未递增
        "STACK CFI INIT 1000 50 .cfa: .cfa 8 +",                     # .cfa 自引用
    ]
    for text in bad:
        with pytest.raises(CfiError):
            parse_cfi_text(text)


def test_cfi_trim_keeps_whole_block_for_inherited_rules():
    blocks = parse_cfi_text(
        "STACK CFI INIT 1000 50 .cfa: $rsp 8 + .ra: .cfa -8 + ^\n"
        "STACK CFI 1020 .cfa: $rsp 16 + .ra: .cfa -16 + ^\n"
        "STACK CFI INIT 2000 40 .cfa: $rsp 8 + .ra: .cfa -8 + ^\n")
    # 待查区间只落在 delta 之后，整块仍须保留（INIT 规则从区间外继承）
    kept = trim_cfi(blocks, [(APP_BASE + 0x1030, APP_BASE + 0x1040)], APP_BASE)
    assert len(kept) == 1 and kept[0].record_count == 2
    # 不相交的块丢弃
    assert trim_cfi(blocks, [(APP_BASE + 0x3000, APP_BASE + 0x3010)],
                    APP_BASE) == []


def test_cfi_unsupported_rule_keys_are_skipped_not_rejected():
    # $rbx: 等非 .cfa/.ra 规则键整组跳过，不影响 .cfa/.ra 解析
    blocks = parse_cfi_text(
        "STACK CFI INIT 1000 50 .cfa: $rsp 8 + $rbx: $rsp ^ .ra: .cfa -8 + ^\n"
        "STACK CFI 1020 $rbx: $rsp ^ .cfa: $rsp 16 + .ra: .cfa -16 + ^\n")
    b = blocks[0]
    rules, read = b.resolve(0x1030)
    assert read == 2 and set(rules) == {".cfa", ".ra"}
    text = render_cfi(blocks)
    assert "$rbx" not in text  # 不处理的规则不进入交接件


def test_cfi_index_only_location_info():
    blocks = parse_cfi_text(
        "STACK CFI INIT 1000 50 .cfa: $rsp 8 + .ra: .cfa -8 + ^\n"
        "STACK CFI 1020 .cfa: $rsp 16 +\n")
    idx = build_index(blocks)
    assert idx == [
        {"start": "0x1000", "size": "0x50", "end": "0x1050",
         "line_offset": 0, "records": 2},
    ]
    for entry in idx:
        assert set(entry) == {"start", "size", "end", "line_offset", "records"}


# ---------------- 端到端夹具 ----------------

@pytest.fixture()
def clients(tmp_path):
    src = TestClient(create_app(role="source", symbol_dir=SYMBOLS,
                                data_dir=str(tmp_path / "src")))
    iso = TestClient(create_app(role="isolated",
                                data_dir=str(tmp_path / "iso")))
    return src, iso


def produce(src, **over):
    return src.post("/handover/produce", json={**REQ_CFI, **over})


def transfer(src, iso, **over):
    r = produce(src, **over)
    assert r.status_code == 200, r.text
    aid = r.json()["artifact_id"]
    blob = src.get(f"/handover/artifacts/{aid}").content
    r2 = iso.post("/handover/import",
                  files={"file": ("handover.sympkg.gz", blob,
                                  "application/gzip")})
    assert r2.status_code == 200, r2.text
    return r.json(), blob


def payload_of(blob):
    return json.loads(gzip.decompress(blob).decode())


# ---------------- 制件 ----------------

def test_produce_cfi_whole_mode_stats(clients):
    src, _ = clients
    r = produce(src)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mode"] == "whole"
    assert body["include_cfi"] is True
    # app 4 块 + libcore 1 块；记录 4+1+1+1 + 3 = 10
    assert body["cfi_blocks_included"] == 5
    assert body["cfi_records_included"] == 10
    assert body["funcs_parsed"] == 6
    assert body["package_bytes"] <= body["max_bytes"]


def test_produce_cfi_trimmed_keeps_cross_range_blocks(clients):
    src, _ = clients
    whole = produce(src).json()["package_bytes"]
    r = produce(src, max_bytes=whole - 1)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mode"] == "trimmed"
    # 保留 main/parse_config/core_init 三个 CFI 块（含各自 delta，继承链不拆）
    assert body["cfi_blocks_included"] == 3
    assert body["cfi_records_included"] == 2 + 2 + 3
    mod = next(m for m in body["modules"] if m["id"] == APP_ID)
    assert mod["cfi_blocks_trimmed"] == 2


def test_produce_cfi_index_is_location_only_in_package(clients):
    src, iso = clients
    _, blob = transfer(src, iso)
    p = payload_of(blob)
    assert p["version"] == 2
    for m in p["modules"]:
        for entry in m.get("cfi_index", []):
            assert set(entry) == {"start", "size", "end",
                                  "line_offset", "records"}
        # CFI 文本里才有规则表达式
        if m["cfi_text"]:
            assert ".cfa:" in m["cfi_text"]


def test_produce_without_cfi_strips_stack_lines(clients):
    src, iso = clients
    req = {**REQ_CFI, "include_cfi": False}
    req.pop("max_rules")
    r = src.post("/handover/produce", json=req)
    assert r.status_code == 200, r.text
    aid = r.json()["artifact_id"]
    blob = src.get(f"/handover/artifacts/{aid}").content
    text = gzip.decompress(blob).decode()
    assert "STACK CFI" not in text
    r2 = iso.post("/handover/import",
                  files={"file": ("h.sympkg.gz", blob, "application/gzip")})
    assert r2.status_code == 200
    assert r2.json()["modules"][0]["cfi_blocks"] == 0


def test_produce_requires_max_rules_when_cfi_enabled(clients):
    src, _ = clients
    req = {**REQ_CFI}
    req.pop("max_rules")
    r = src.post("/handover/produce", json=req)
    assert r.status_code == 422


def test_produce_max_rules_whole_and_trim(clients):
    src, _ = clients
    # max_rules=2：整份含 core_init 块（3 条）超限 -> 422，附超标块明细
    r = produce(src, max_rules=2)
    assert r.status_code == 422
    d = r.json()["detail"]
    assert d["whole_rule_offenders"]
    assert any(o["records"] == 3 for o in d["whole_rule_offenders"])
    # 裁剪版同样含 core_init（区间完整落入），也超限
    assert d["trimmed_rule_offenders"]
    # 放宽到 3：两版都合规，可出件
    assert produce(src, max_rules=3).status_code == 200


def test_produce_max_rules_trimmed_can_pass_when_whole_fails(clients):
    src, _ = clients
    # 只查 main（2 条记录）；整份含 core_init 3 条超 max_rules=2，
    # 裁剪版只留 main，合规可出件
    r = produce(src, max_rules=2,
                ranges=[{"start": "0x7F001000", "end": "0x7F001050"}])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mode"] == "trimmed"
    assert body["cfi_blocks_included"] == 1
    assert body["cfi_records_included"] == 2


def test_produce_byte_limit_still_enforced_with_cfi(clients):
    src, _ = clients
    r = produce(src, max_bytes=100)
    assert r.status_code == 422
    d = r.json()["detail"]
    assert d["trimmed_bytes"] > 100 and d["whole_bytes"] > d["trimmed_bytes"]


def test_produce_unsupported_cfi_syntax_rejected_with_reason(tmp_path):
    """include_cfi=true 且源符号含超子集语法：422 并说明不支持的 token。"""
    sym_dir = tempfile.mkdtemp(prefix="cfi-bad-")
    with open(os.path.join(sym_dir, "bad.sym"), "w") as f:
        f.write("MODULE Linux x86_64 %s app\n"
                "FUNC 1000 50 0 main\n"
                "STACK CFI INIT 1000 50 .cfa: $rbp 8 + .ra: .cfa -8 + ^\n"
                % APP_ID)
    src = TestClient(create_app(role="source", symbol_dir=sym_dir,
                                data_dir=str(tmp_path / "src")))
    r = src.post("/handover/produce", json=REQ_CFI | {
        "modules": [{"id": APP_ID, "name": "app",
                     "load_base": hex(APP_BASE), "load_end": "0x7F004000"}]})
    assert r.status_code == 422
    reason = r.json()["detail"]["reason"]
    assert "符号解析失败" in reason and "$rbp" in reason
    # 同一份符号在 include_cfi=false 时不受影响（STACK CFI 不参与解析）
    req = {**REQ_CFI, "modules": [
        {"id": APP_ID, "name": "app",
         "load_base": hex(APP_BASE), "load_end": "0x7F004000"}],
        "include_cfi": False}
    req.pop("max_rules")
    assert src.post("/handover/produce", json=req).status_code == 200


# ---------------- 导入校验 ----------------

def _repack(payload):
    import hashlib
    from app.package import _canonical
    payload = dict(payload)
    payload.pop("sha256", None)
    payload["sha256"] = hashlib.sha256(_canonical(payload)).hexdigest()
    return gzip.compress(json.dumps(payload).encode(), mtime=0)


def _import(iso, blob):
    return iso.post("/handover/import",
                    files={"file": ("bad.sympkg.gz", blob,
                                    "application/gzip")})


def test_bad_cfi_package_never_replaces_current(clients):
    src, iso = clients
    _, good = transfer(src, iso)
    good_sha = iso.get("/handover/current").json()["sha256"]

    p = payload_of(good)
    # 1) CFI 文本含不支持寄存器（sha 重算后仍应在 CFI 校验处被拒）
    p1 = json.loads(json.dumps(p))
    p1["modules"][0]["cfi_text"] = \
        "STACK CFI INIT 1000 50 .cfa: $rbp 8 + .ra: .cfa -8 + ^\n"
    # 2) 索引与文本不符
    p2 = json.loads(json.dumps(p))
    p2["modules"][0]["cfi_index"][0]["records"] = 999
    # 3) 索引夹带规则内容
    p3 = json.loads(json.dumps(p))
    p3["modules"][0]["cfi_index"][0]["expr"] = ".cfa: $rsp 8 +"

    for bad in (_repack(p1), _repack(p2), _repack(p3)):
        r = _import(iso, bad)
        assert r.status_code == 400, r.text
        assert "已保留" in r.json()["detail"]["reason"]
    assert iso.get("/handover/current").json()["sha256"] == good_sha


def test_v1_legacy_package_still_imports_and_looks_up(clients):
    _, iso = clients
    # 手工构造 v1 旧件：无 cfi 字段，查址照常，/unwind 给缺规则停止原因
    legacy = {
        "format": "sym-handover", "version": 1,
        "modules": [{
            "id": APP_ID, "name": "app",
            "load_base": hex(APP_BASE), "load_end": "0x7F004000",
            "symbols": ("MODULE Linux x86_64 %s app\n"
                        "FUNC 1000 50 0 main\n") % APP_ID,
        }],
        "ranges": [{"start": "0x7F001000", "end": "0x7F001050"}],
        "stats": {"mode": "whole"},
    }
    blob = _repack(legacy)
    r = _import(iso, blob)
    assert r.status_code == 200, r.text
    assert r.json()["package_version"] == 1
    r = iso.get("/lookup", params={"address": "0x7F001040"})
    assert r.json()["function"] == "main"
    r = iso.post("/unwind", json={
        "rip": "0x7F001020", "rsp": "0x7F800000",
        "stack_words": [{"address": "0x7F800000", "value": "0x0"}]})
    assert r.status_code == 200
    assert r.json()["stop_reason"] == "missing_rule"
    assert r.json()["frames"] == []


def test_restart_keeps_last_good_package(clients, tmp_path):
    src, _ = clients
    iso_dir = str(tmp_path / "iso-restart")
    iso1 = TestClient(create_app(role="isolated", data_dir=iso_dir))
    transfer(src, iso1)
    iso2 = TestClient(create_app(role="isolated", data_dir=iso_dir))
    r = iso2.post("/unwind", json={
        "rip": "0x7F001020", "rsp": "0x7F800000",
        "stack_words": [{"address": "0x7F800000", "value": "0x0"}]})
    assert r.status_code == 200
    assert r.json()["frames"][0]["function"] == "main"


# ---------------- /unwind 调用链 ----------------

@pytest.fixture()
def loaded(clients):
    src, iso = clients
    whole = produce(src).json()["package_bytes"]
    _, blob = transfer(src, iso, max_bytes=whole - 1)  # 用裁剪件验证
    return src, iso, blob


def unwind(iso, rip, rsp, words):
    return iso.post("/unwind", json={
        "rip": hex(rip), "rsp": hex(rsp),
        "stack_words": [{"address": hex(a), "value": hex(v)}
                        for a, v in words.items()]})


def test_unwind_three_frames_across_modules_and_ranges(loaded):
    """main -> parse_config -> core_init，零返回地址收尾；跨模块、跨待查区间。

    栈布局按各帧 CFI 实算（delta 帧 CFA=RSP+16、INIT 帧 CFA=RSP+8、
    core_init@0x840 帧 CFA=RSP+24），.ra 位于 CFA-调整量 == 当帧 RSP。
    """
    _, iso, _ = loaded
    words = {
        0x7F800000: 0x7F001051,   # RA(main)   -> parse_config，查址 0x7F001050
        0x7F800010: 0x7F100841,   # RA(parse)  -> core_init，查址 0x7F100840
        0x7F800018: 0x0,          # RA(core_init)=0，零返回地址
        0x7F800030: 0xCAFE,       # 干扰栈字
    }
    r = unwind(iso, 0x7F001020, 0x7F800000, words)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["stop_reason"] == "zero_return_address"
    assert body["frames_confirmed"] == 3

    f0, f1, f2 = body["frames"]
    # 帧 0：main，命中 delta 0x1020，实读 INIT+delta 两条
    assert f0["function"] == "main" and f0["module_id"] == APP_ID
    assert f0["pc"] == "0x7f001020" and f0["rules_read"] == 2
    assert f0["cfa"] == "0x7f800010" and f0["rsp"] == "0x7f800000"
    assert f0["return_address"] == "0x7f001051"
    assert f0["ra_source_address"] == "0x7f800000"
    # 帧 1：parse_config，PC=RA−1，仅 INIT 生效，读一条
    assert f1["function"] == "parse_config"
    assert f1["pc"] == "0x7f001050" and f1["rules_read"] == 1
    assert f1["rsp"] == f0["cfa"] and f1["cfa"] == "0x7f800018"
    assert f1["return_address"] == "0x7f100841"
    assert f1["ra_source_address"] == "0x7f800010"
    # 帧 2：core_init（另一模块），PC=RA−1=0x7F100840，命中 delta 0x840，读三条
    assert f2["function"] == "core_init" and f2["module_id"] == LIB_ID
    assert f2["pc"] == "0x7f100840" and f2["rules_read"] == 3
    assert f2["rsp"] == f1["cfa"] and f2["cfa"] == "0x7f800030"
    assert f2["return_address"] == "0x0" and f2["ra_source_address"] == "0x7f800018"
    # 每帧都带索引定位行号，且索引不含规则
    assert all(isinstance(f["cfi_index_line"], int) for f in body["frames"])


def test_unwind_first_frame_uses_rip_and_inherited_init_rule(loaded):
    """首帧 RIP 落在 delta 之前：只读到从区间外继承的 INIT 一条。"""
    _, iso, _ = loaded
    r = unwind(iso, 0x7F001005, 0x7F800000,
               {0x7F800000: 0x0})  # RA=0 直接收尾
    body = r.json()
    assert body["frames_confirmed"] == 1
    f = body["frames"][0]
    assert f["function"] == "main" and f["rules_read"] == 1
    assert f["cfa"] == "0x7f800008" and body["stop_reason"] == "zero_return_address"

def test_unwind_missing_stack_word(loaded):
    _, iso, _ = loaded
    # 只给无关地址的栈字：.ra 解引用所需地址 0x7F800000 缺失
    r = unwind(iso, 0x7F001020, 0x7F800000,
               {0x7FFFFFF0: 0x1234})
    body = r.json()
    assert body["stop_reason"] == "missing_stack_word"
    assert body["frames_confirmed"] == 1       # 帧本身已确认，卡在取下一帧数据
    assert body["frames"][0]["cfa"] == "0x7f800010"
    assert body["frames"][0]["return_address"] is None
    assert "0x7f800000" in body["stop_detail"].lower()


def test_unwind_missing_rule(loaded):
    _, iso, _ = loaded
    # 0x7F002000 是 render_frame：裁剪件未保留其 CFI 块
    r = unwind(iso, 0x7F002000, 0x7F800000,
               {0x7F800000: 0x0})
    body = r.json()
    assert body["stop_reason"] == "missing_rule"
    assert body["frames_confirmed"] == 0


def test_unwind_pc_out_of_module(loaded):
    _, iso, _ = loaded
    r = unwind(iso, 0x7F090000, 0x7F800000,
               {0x7F800000: 0x0})
    body = r.json()
    assert body["stop_reason"] == "out_of_module"
    assert body["frames_confirmed"] == 0


def test_unwind_stack_pointer_not_advancing(clients, tmp_path):
    """构造自循环 CFI：.cfa 求值得与当前 RSP 相同，栈指针不前进即停。"""
    _, iso = clients
    # 独立 symbols 目录造一个 .cfa: $rsp（不前进）的件
    sym_dir = tempfile.mkdtemp(prefix="cfi-noprog-")
    with open(os.path.join(sym_dir, "a.sym"), "w") as f:
        f.write("MODULE Linux x86_64 %s app\n"
                "FUNC 1000 50 0 main\n"
                "STACK CFI INIT 1000 50 .cfa: $rsp .ra: .cfa -8 + ^\n"
                % APP_ID)
    s2 = TestClient(create_app(role="source", symbol_dir=sym_dir,
                               data_dir=str(tmp_path / "np-src")))
    req = {
        "modules": [{"id": APP_ID, "name": "app",
                     "load_base": hex(APP_BASE), "load_end": "0x7F004000"}],
        "ranges": [{"start": "0x7F001000", "end": "0x7F001050"}],
        "max_funcs": 10, "max_bytes": 1_000_000,
        "include_cfi": True, "max_rules": 5,
    }
    rp = s2.post("/handover/produce", json=req)
    assert rp.status_code == 200, rp.text
    blob = s2.get(f"/handover/artifacts/{rp.json()['artifact_id']}").content
    assert _import(iso, blob).status_code == 200
    # RA−1 回到同函数，而 .cfa == 当前 RSP：栈指针未前进
    r = unwind(iso, 0x7F001000, 0x7F800000,
               {0x7F7FFFF8: 0x7F001001})
    body = r.json()
    assert body["stop_reason"] == "stack_pointer_not_advancing"
    assert body["frames_confirmed"] == 1


def test_unwind_without_artifact(clients):
    _, iso = clients
    r = unwind(iso, 0x7F001020, 0x7F800000, {0x7F800000: 0})
    assert r.status_code == 409


def test_unwind_cfa_deref_missing_word_frame_not_confirmed():
    """`.cfa` 自身解引用缺栈字：帧无法确认（0 帧）；仅 `.ra` 缺字则帧保留。"""
    from app.breakpad import parse_sym
    from app.unwind import unwind as engine
    sym = parse_sym(
        "MODULE Linux x86_64 AAAA00000000000000000000000000000 m\n"
        "FUNC 0 10 0 f\n"
        "STACK CFI INIT 0 10 .cfa: $rsp ^ 8 + .ra: .cfa -8 + ^\n")
    mods = [{"id": "AAAA00000000000000000000000000000", "name": "m",
             "load_base": 0x1000, "load_end": 0x2000, "sym": sym,
             "starts": [0], "cfi_blocks": sym.cfi_blocks,
             "cfi_index": [], "cfi_text": ""}]
    r = engine(mods, 0x1000, 0x2000, {0x3000: 1})
    assert r["frames"] == [] and r["stop_reason"] == "missing_stack_word"
    # 补齐 .cfa 依赖（[0x2000]=0x2008 -> cfa=0x2010），但 .ra 读 [0x2008] 缺
    r = engine(mods, 0x1000, 0x2000, {0x2000: 0x2008})
    assert len(r["frames"]) == 1 and r["stop_reason"] == "missing_stack_word"
    assert r["frames"][0].cfa == 0x2010
    assert r["frames"][0].return_address is None


def test_unwind_frame_limit_guard():
    from app.breakpad import parse_sym
    from app.unwind import unwind as engine, MAX_FRAMES
    sym = parse_sym(
        "MODULE Linux x86_64 BBBB00000000000000000000000000000 m2\n"
        "FUNC 0 10 0 g\n"
        "STACK CFI INIT 0 10 .cfa: $rsp 8 + .ra: $rsp ^\n")
    mods = [{"id": "BBBB00000000000000000000000000000", "name": "m2",
             "load_base": 0x1000, "load_end": 0x2000, "sym": sym,
             "starts": [0], "cfi_blocks": sym.cfi_blocks,
             "cfi_index": [], "cfi_text": ""}]
    words = {0x2000 + 8 * i: 0x1001 for i in range(MAX_FRAMES + 100)}
    r = engine(mods, 0x1000, 0x2000, words)
    assert r["stop_reason"] == "frame_limit"
    assert len(r["frames"]) == MAX_FRAMES


def test_unwind_rejects_bad_inputs(loaded):
    _, iso, _ = loaded
    # 栈字地址重复
    r = iso.post("/unwind", json={
        "rip": "0x7F001020", "rsp": "0x7F800000",
        "stack_words": [{"address": "0x1000", "value": "0x1"},
                        {"address": "0x1000", "value": "0x2"}]})
    assert r.status_code == 422
    # 地址非法
    r = iso.post("/unwind", json={
        "rip": "not-an-addr", "rsp": "0x1",
        "stack_words": [{"address": "0x1000", "value": "0x1"}]})
    assert r.status_code == 422
