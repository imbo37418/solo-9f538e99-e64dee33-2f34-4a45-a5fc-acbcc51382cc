"""端到端测试：源端制件 -> 隔离端导入 -> 查址；坏件与限额。"""
import gzip
import hashlib
import json
import os
import tempfile

# 模块级 app = create_app() 会在 import 时建数据目录，先指到可写位置
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="handover-idle-"))

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.package import _canonical

APP_ID = "AA11BB22CC33DD44EE55FF66001122330"
LIB_ID = "00112233445566778899AABBCCDDEEFF0"
SYMBOLS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "symbols")

# 现场布局：app [0x7F000000,0x7F004000)  libcore [0x7F100000,0x7F102000)
# app.sym:  main[1000,1050) parse_config[1050,1080) render_frame[2000,2180) log_helper[3000,3040)
# libcore:  core_init[800,860) core_tick[900,920)
REQ = {
    "modules": [
        {"id": APP_ID, "name": "app", "load_base": "0x7F000000", "load_end": "0x7F004000"},
        {"id": LIB_ID, "name": "libcore.so", "load_base": "0x7F100000", "load_end": "0x7F102000"},
    ],
    "ranges": [
        {"start": "0x7F001040", "end": "0x7F001060"},   # main 跨起点，parse_config 跨终点
        {"start": "0x7F002000", "end": "0x7F002100"},   # render_frame 跨终点
        {"start": "0x7F100800", "end": "0x7F100860"},   # core_init 完整落入
    ],
    "max_funcs": 100,
    "max_bytes": 1_000_000,
}


@pytest.fixture()
def clients(tmp_path):
    src = TestClient(create_app(role="source", symbol_dir=SYMBOLS,
                                data_dir=str(tmp_path / "src")))
    iso = TestClient(create_app(role="isolated",
                                data_dir=str(tmp_path / "iso")))
    return src, iso


def produce(src, **over):
    req = {**REQ, **over}
    return src.post("/handover/produce", json=req)


def transfer(src, iso, **over):
    r = produce(src, **over)
    assert r.status_code == 200, r.text
    aid = r.json()["artifact_id"]
    blob = src.get(f"/handover/artifacts/{aid}").content
    r2 = iso.post("/handover/import",
                  files={"file": ("handover.sympkg.gz", blob, "application/gzip")})
    assert r2.status_code == 200, r2.text
    return r.json(), blob


def force_trimmed_kwargs(src):
    """求出让整份超限、裁剪可装的 max_bytes。"""
    whole = produce(src).json()["package_bytes"]
    return {"max_bytes": whole - 1}


def lookup(iso, addr):
    return iso.get("/lookup", params={"address": addr})


# ---------- 制件 ----------

def test_produce_whole_mode(clients):
    src, _ = clients
    r = produce(src)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mode"] == "whole"
    assert body["funcs_parsed"] == 6          # 实耗：app 4 + libcore 2
    assert body["funcs_included"] == 6
    assert body["package_bytes"] <= body["max_bytes"]
    assert body["uncovered_ranges"] == []


def test_produce_trimmed_mode_and_content(clients):
    src, _ = clients
    kw = force_trimmed_kwargs(src)
    r = produce(src, **kw)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mode"] == "trimmed"
    assert body["funcs_parsed"] == 6          # 解析量不变
    assert body["funcs_included"] == 4        # main/parse_config/render_frame/core_init
    assert body["package_bytes"] <= kw["max_bytes"]
    # 裁剪件里不应出现 log_helper / core_tick
    aid = body["artifact_id"]
    blob = src.get(f"/handover/artifacts/{aid}").content
    text = gzip.decompress(blob).decode()
    assert "log_helper" not in text and "core_tick" not in text
    assert "render_frame" in text and "core_init" in text


def test_produce_byte_limit_exceeded(clients):
    src, _ = clients
    r = produce(src, max_bytes=100)
    assert r.status_code == 422
    d = r.json()["detail"]
    assert "超限" in d["reason"]
    assert d["trimmed_bytes"] > 100 and d["whole_bytes"] > d["trimmed_bytes"]


def test_produce_func_limit_exceeded(clients):
    src, _ = clients
    r = produce(src, max_funcs=5)             # 需要 6 条
    assert r.status_code == 422
    d = r.json()["detail"]
    assert d["needed_funcs"] == 6 and d["max_funcs"] == 5
    r = produce(src, max_funcs=6)
    assert r.status_code == 200
    assert r.json()["funcs_parsed"] == 6


def test_produce_unknown_module(clients):
    src, _ = clients
    bad = {"modules": [{"id": "F" * 33, "load_base": "0x7F200000",
                        "load_end": "0x7F201000"}],
           "ranges": REQ["ranges"], "max_funcs": 10, "max_bytes": 10000}
    r = src.post("/handover/produce", json=bad)
    assert r.status_code == 422
    assert "找不到" in r.json()["detail"]["reason"]


def test_produce_uncovered_range_reported(clients):
    src, _ = clients
    r = produce(src, ranges=REQ["ranges"] + [{"start": "0x7F300000",
                                              "end": "0x7F300100"}])
    assert r.status_code == 200
    assert r.json()["uncovered_ranges"] == [{"start": "0x7f300000",
                                             "end": "0x7f300100"}]


# ---------- 查址 ----------

@pytest.fixture()
def loaded(clients):
    src, iso = clients
    kw = force_trimmed_kwargs(src)
    _, blob = transfer(src, iso, **kw)        # 用裁剪件验证
    return src, iso, blob


def test_lookup_hit_and_function_offset(loaded):
    _, iso, _ = loaded
    r = lookup(iso, "0x7F001040")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "hit"
    assert body["function"] == "main"
    assert body["function_offset"] == "0x40"
    assert body["module_id"] == APP_ID
    assert body["module_offset"] == "0x1040"


def test_lookup_function_spanning_range_endpoints(loaded):
    _, iso, _ = loaded
    # main 横跨待查区间起点：区间起点处命中
    assert lookup(iso, "0x7F001040").json()["function"] == "main"
    # parse_config 横跨区间终点：区间终点（不含）之后仍在函数内，整条 FUNC 保留故可解
    r = lookup(iso, "0x7F001060").json()
    assert r["status"] == "hit" and r["function"] == "parse_config"
    assert r["function_offset"] == "0x10"
    # render_frame 横跨区间终点：区间外 0x217F 处仍可解
    r = lookup(iso, "0x7F00217F").json()
    assert r["status"] == "hit" and r["function"] == "render_frame"
    assert r["function_offset"] == "0x17f"


def test_lookup_module_load_range_endpoints(loaded):
    _, iso, _ = loaded
    # 装载起点（含）：在模块区间内，但偏移 0 处无 FUNC -> 区间内无符号
    r = lookup(iso, "0x7F000000").json()
    assert r["status"] == "no_symbol" and r["module_offset"] == "0x0"
    # 函数起点：main 偏移 0x1000 处命中，函数内偏移为 0
    r = lookup(iso, "0x7F001000").json()
    assert r["status"] == "hit" and r["function"] == "main"
    assert r["function_offset"] == "0x0"
    # 装载终点（不含）-> 区间外
    assert lookup(iso, "0x7F004000").json()["status"] == "out_of_range"
    # 函数终点（不含）：core_init [0x800,0x860)，0x860 无符号
    assert lookup(iso, "0x7F100860").json()["status"] == "no_symbol"
    # core_init 最后一字节仍命中
    r = lookup(iso, "0x7F10085F").json()
    assert r["status"] == "hit" and r["function"] == "core_init"


def test_lookup_no_symbol_vs_out_of_range(loaded):
    _, iso, _ = loaded
    # 区间内无符号：log_helper / core_tick 已被裁掉
    r = lookup(iso, "0x7F003000").json()
    assert r["status"] == "no_symbol" and r["module_id"] == APP_ID
    r = lookup(iso, "0x7F100900").json()
    assert r["status"] == "no_symbol" and r["module_id"] == LIB_ID
    # 区间外：模块间隙与装载区之外
    assert lookup(iso, "0x7F080000").json()["status"] == "out_of_range"
    assert lookup(iso, "0x7F200000").json()["status"] == "out_of_range"


def test_lookup_decimal_address(loaded):
    _, iso, _ = loaded
    r = lookup(iso, str(0x7F001040))
    assert r.json()["status"] == "hit"


def test_lookup_without_artifact(clients):
    _, iso = clients
    r = lookup(iso, "0x7F001040")
    assert r.status_code == 409


# ---------- 坏件导入 ----------

def _fix_sha(payload):
    body = {k: v for k, v in payload.items() if k != "sha256"}
    payload["sha256"] = hashlib.sha256(_canonical(body)).hexdigest()
    return payload


def _repack(payload):
    return gzip.compress(json.dumps(payload).encode(), mtime=0)


def _tamper(blob, fn, fix_sha=False):
    payload = json.loads(gzip.decompress(blob).decode())
    fn(payload)
    if fix_sha:
        _fix_sha(payload)
    return _repack(payload)


def _import(iso, blob):
    return iso.post("/handover/import",
                    files={"file": ("bad.sympkg.gz", blob, "application/gzip")})


def test_bad_imports_never_replace_working_one(loaded):
    _, iso, good_blob = loaded
    good_sha = iso.get("/handover/current").json()["sha256"]

    cases = {
        "垃圾字节": b"\x00\x01\x02 not a package",
        "截断的 gzip": good_blob[: len(good_blob) // 2],
        "sha 不符": _tamper(good_blob,
                            lambda p: p["modules"][0].update(name="evil")),
        "缺模块": _tamper(good_blob, lambda p: p.update(modules=[]),
                          fix_sha=True),
        "模块缺符号": _tamper(good_blob,
                              lambda p: p["modules"][0].update(symbols=""),
                              fix_sha=True),
        "模块ID与符号不符": _tamper(
            good_blob, lambda p: p["modules"][0].update(id="F" * 33),
            fix_sha=True),
    }
    for name, bad in cases.items():
        r = _import(iso, bad)
        assert r.status_code == 400, f"{name}: {r.status_code} {r.text}"
        assert "已保留" in r.json()["detail"]["reason"], name

    # 当前件未被替换，查址结果不变
    assert iso.get("/handover/current").json()["sha256"] == good_sha
    r = lookup(iso, "0x7F001040").json()
    assert r["status"] == "hit" and r["function"] == "main"


def test_import_replaces_with_newer_good_package(loaded):
    src, iso, _ = loaded
    ranges = [{"start": "0x7F003000", "end": "0x7F003040"}]
    whole = produce(src, ranges=ranges).json()["package_bytes"]
    r = produce(src, ranges=ranges, max_bytes=whole - 1)
    assert r.json()["mode"] == "trimmed"
    aid = r.json()["artifact_id"]
    blob = src.get(f"/handover/artifacts/{aid}").content
    r = _import(iso, blob)
    assert r.status_code == 200 and r.json()["replaced_previous"] is True
    # 新件只含 log_helper
    assert lookup(iso, "0x7F003000").json()["function"] == "log_helper"
    assert lookup(iso, "0x7F001040").json()["status"] == "no_symbol"


# ---------- 持久化 ----------

def test_isolated_store_survives_restart(tmp_path):
    src = TestClient(create_app(role="source", symbol_dir=SYMBOLS,
                                data_dir=str(tmp_path / "src")))
    iso_dir = str(tmp_path / "iso")
    iso1 = TestClient(create_app(role="isolated", data_dir=iso_dir))
    transfer(src, iso1)
    iso2 = TestClient(create_app(role="isolated", data_dir=iso_dir))  # 重启
    r = iso2.get("/lookup", params={"address": "0x7F001040"})
    assert r.json()["function"] == "main"


# ---------- 角色隔离 ----------

def test_role_isolation(tmp_path):
    src = TestClient(create_app(role="source", symbol_dir=SYMBOLS,
                                data_dir=str(tmp_path / "s")))
    iso = TestClient(create_app(role="isolated", data_dir=str(tmp_path / "i")))
    assert src.get("/lookup", params={"address": "0x1"}).status_code == 404
    assert iso.post("/handover/produce", json=REQ).status_code == 404
