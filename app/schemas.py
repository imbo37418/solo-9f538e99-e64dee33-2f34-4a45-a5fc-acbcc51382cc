"""请求模型。地址可填十进制整数或 "0x..." 十六进制字符串。"""
from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

from .package import parse_address


class ModuleSpec(BaseModel):
    id: str = Field(..., description="Breakpad 模块 ID（与 .sym 的 MODULE 行一致）",
                    examples=["AA11BB22CC33DD44EE55FF66001122330"])
    name: Optional[str] = Field(None, description="模块名（仅展示用）")
    load_base: int = Field(..., description="现场装载起点（绝对地址，含）",
                           examples=["0x7F000000"])
    load_end: int = Field(..., description="现场装载终点（绝对地址，不含）",
                          examples=["0x7F004000"])

    @field_validator("load_base", "load_end", mode="before")
    @classmethod
    def _addr(cls, v):
        return parse_address(v)

    @model_validator(mode="after")
    def _check(self):
        if not self.load_base < self.load_end:
            raise ValueError("load_base 必须小于 load_end（区间含起点、不含终点）")
        return self


class RangeSpec(BaseModel):
    start: int = Field(..., description="待查区间起点（绝对地址，含）",
                       examples=["0x7F001040"])
    end: int = Field(..., description="待查区间终点（绝对地址，不含）",
                     examples=["0x7F001060"])

    @field_validator("start", "end", mode="before")
    @classmethod
    def _addr(cls, v):
        return parse_address(v)

    @model_validator(mode="after")
    def _check(self):
        if not self.start < self.end:
            raise ValueError("start 必须小于 end（区间含起点、不含终点）")
        return self


class ProduceRequest(BaseModel):
    modules: List[ModuleSpec] = Field(..., min_length=1,
                                      description="现场模块装载区间与 Breakpad 模块 ID")
    ranges: List[RangeSpec] = Field(..., min_length=1,
                                    description="待查绝对地址区间，含起点不含终点")
    max_funcs: int = Field(..., ge=0,
                           description="源端可解析的 FUNC 条数上限")
    max_bytes: int = Field(..., gt=0,
                           description="下载包字节上限（沿用原下载字节限额）")
    include_cfi: bool = Field(False, description="是否把 Breakpad STACK CFI 一并制入交接件")
    max_rules: Optional[int] = Field(
        None, ge=1,
        description="每帧可读的规则记录上限（include_cfi=true 时必填）；"
                    "任一保留 CFI 块的记录条数（INIT+delta）超过它即不能出件")

    @model_validator(mode="after")
    def _check(self):
        ids = [m.id.upper() for m in self.modules]
        if len(ids) != len(set(ids)):
            raise ValueError("模块 ID 重复")
        mods = sorted(self.modules, key=lambda m: m.load_base)
        for a, b in zip(mods, mods[1:]):
            if b.load_base < a.load_end:
                raise ValueError("模块装载区间互相重叠")
        if self.include_cfi and self.max_rules is None:
            raise ValueError("include_cfi=true 时必须填写 max_rules（每帧可读规则记录上限）")
        return self


class StackWord(BaseModel):
    address: int = Field(..., description="栈字所在绝对地址", examples=["0x7F800000"])
    value: int = Field(..., description="该地址上的 64 位栈字", examples=["0x7F001065"])

    @field_validator("address", "value", mode="before")
    @classmethod
    def _addr(cls, v):
        n = parse_address(v)
        if n > (1 << 64) - 1:
            raise ValueError("栈地址/栈字必须为 64 位无符号值")
        return n


class UnwindRequest(BaseModel):
    rip: int = Field(..., description="崩溃线程 RIP（首帧指令地址，绝对地址）",
                     examples=["0x7F001020"])
    rsp: int = Field(..., description="崩溃线程 RSP（首帧栈指针，绝对地址）",
                     examples=["0x7F800000"])
    stack_words: List[StackWord] = Field(
        ..., min_length=1, description="按地址给出的 64 位栈字（解引用只认这些地址）")

    @field_validator("rip", "rsp", mode="before")
    @classmethod
    def _addr(cls, v):
        n = parse_address(v)
        if n > (1 << 64) - 1:
            raise ValueError("RIP/RSP 必须为 64 位无符号值")
        return n

    @model_validator(mode="after")
    def _check(self):
        addrs = [w.address for w in self.stack_words]
        if len(addrs) != len(set(addrs)):
            raise ValueError("栈字地址重复")
        return self
