#!/usr/bin/env python3
r"""
flue.dll -> WMPFDebugger 地址配置通用生成器

用途
====
从本地 `flue.dll` 中静态恢复 WMPFDebugger 所需的 win32 地址配置：

    LoadStartHookOffset
    CDPFilterHookOffset
    CastToJsonHookOffset        （现代布局）
    MiniAppConfigStructOffsets  （现代布局）
    SceneOffsets                （旧版布局）

脚本不加载、不注入、不运行 DLL，也不修改 DLL；只解析 PE、`.pdata`
函数边界、字符串交叉引用和 x86-64 汇编数据流。

支持范围
========
1. Windows x64 的 Tencent `flue.dll`。
2. 现代布局：带 DevToolsWebSocketServer::Start、CastToJson、
   MiniAppConfigStructOffsets 的版本。
3. 旧版布局：只使用 SceneOffsets 的版本。
4. 版本号优先读取 PE VERSIONINFO，文件名只作为后备。因此即使文件被改名，
   例如 `flue_5.10.7300.414.dll` 实际为 `2.4.4.20121`，也会输出
   `addresses.20121.json`。

这不是“任何未来版本都不改代码也保证成功”的魔法。它属于特征自适应：
只要腾讯仍保留当前调试字符串、场景号 1101、函数边界和关键调用关系，
脚本就能重新定位偏移；若上游改了这些语义，脚本会明确失败，不会静默
生成可能损坏客户端配置的假结果。

依赖
====
    Python 3.10+
    pip install pefile capstone

快速用法
========
不传任何参数：扫描脚本所在目录的 `flue*.dll`，并输出到脚本所在目录的
`generated_configs`：

    python flue_universal.py

传入目录：扫描该目录的 `flue*.dll`，仍输出到脚本所在目录的
`generated_configs`：

    python flue_universal.py <DLL目录>

传入具体 DLL：只分析该文件，仍输出到脚本所在目录的
`generated_configs\addresses.<版本号>.json`：

    python flue_universal.py <flue.dll>

显式覆盖输出目录：

    python flue_universal.py <DLL目录> --output-dir <输出目录>

直接写入 WMPFDebugger 的 win32 配置目录：

    python flue_universal.py <flue.dll> --config-dir <WMPF配置目录>

输出完整 JSON、证据和错误信息：

    python flue_universal.py <DLL目录> --json --verbose

返回值
======
    0 = 所有输入均成功
    1 = 至少一个输入失败
    2 = 参数错误或没有找到 DLL
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import re
import struct
import sys
from pathlib import Path
from typing import Any, Iterable, Sequence

try:
    import pefile
    from capstone import CS_AC_WRITE, CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
except ImportError as exc:  # pragma: no cover - dependency check
    raise SystemExit(
        "缺少依赖：%s\n请执行：python -m pip install pefile capstone" % exc.name
    ) from exc


SCENE_ID = 1101
REMOTE_DEBUG_MODE = 1
MAX_POINTER_OFFSET = 0x10000
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT_DIRNAME = "generated_configs"

REGISTER_ALIASES = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "rsp": "rsp", "esp": "rsp", "sp": "rsp", "spl": "rsp",
    "r8": "r8", "r8d": "r8", "r8w": "r8", "r8b": "r8",
    "r9": "r9", "r9d": "r9", "r9w": "r9", "r9b": "r9",
    "r10": "r10", "r10d": "r10", "r10w": "r10", "r10b": "r10",
    "r11": "r11", "r11d": "r11", "r11w": "r11", "r11b": "r11",
    "r12": "r12", "r12d": "r12", "r12w": "r12", "r12b": "r12",
    "r13": "r13", "r13d": "r13", "r13w": "r13", "r13b": "r13",
    "r14": "r14", "r14d": "r14", "r14w": "r14", "r14b": "r14",
    "r15": "r15", "r15d": "r15", "r15w": "r15", "r15b": "r15",
}
ARGUMENT_REGISTERS = {"rcx": 0, "rdx": 1, "r8": 2, "r9": 3}
VOLATILE_REGISTERS = {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"}


class AnalysisError(RuntimeError):
    """表示这个 DLL 不满足当前可验证的 WMPF 布局。"""


def canonical_register(md: Cs, register_id: int) -> str | None:
    if register_id == 0:
        return None
    return REGISTER_ALIASES.get(md.reg_name(register_id).lower())


def arg(index: int) -> tuple[str, int]:
    return ("arg", index)


def load(base: tuple, offset: int) -> tuple:
    return ("load", base, offset)


def add(base: tuple, offset: int) -> tuple:
    if offset == 0:
        return base
    if base[0] == "add":
        return ("add", base[1], base[2] + offset)
    return ("add", base, offset)


def expression_key(expression: tuple | None) -> str:
    if expression is None:
        return "unknown"
    if expression[0] == "arg":
        return "arg%d" % expression[1]
    if expression[0] == "constant":
        return "constant:%d" % expression[1]
    if expression[0] == "load":
        return "load(%s,%d)" % (expression_key(expression[1]), expression[2])
    if expression[0] == "add":
        return "add(%s,%d)" % (expression_key(expression[1]), expression[2])
    return str(expression)


def unwrap_load_chain(expression: tuple | None) -> dict[str, Any] | None:
    """把 load(load(arg0,A),B) 还原成 {argument: 0, offsets: [A,B]}。"""
    if expression is None:
        return None
    if expression[0] == "arg":
        return {"argument": expression[1], "offsets": []}
    if expression[0] != "load":
        return None
    parent = unwrap_load_chain(expression[1])
    if parent is None:
        return None
    parent["offsets"].append(expression[2])
    return parent


def resolve_register(
    md: Cs,
    instructions: Sequence[Any],
    before_index: int,
    requested_register: str,
    depth: int = 0,
) -> tuple | None:
    """
    对单条指令前的寄存器做简单、保守的线性回溯。

    只在明确的 mov/movabs/lea/add/sub 链上恢复表达式；遇到 call 破坏的
    易失寄存器就停止。这里不追求完整符号执行，重点是让 WMPF 的常规
    MSVC 生成代码可重复恢复且不猜值。
    """
    register = REGISTER_ALIASES.get(str(requested_register).lower())
    if register is None or depth > 48:
        return None

    for index in range(before_index - 1, -1, -1):
        instruction = instructions[index]
        if instruction.mnemonic == "call" and register in VOLATILE_REGISTERS:
            return None
        if not instruction.operands:
            continue

        destination = instruction.operands[0]
        if destination.type != X86_OP_REG:
            continue
        if canonical_register(md, destination.reg) != register:
            continue
        if not (destination.access & CS_AC_WRITE):
            continue

        source = instruction.operands[1] if len(instruction.operands) > 1 else None
        if source is None:
            return None

        if instruction.mnemonic in ("mov", "movabs"):
            if source.type == X86_OP_REG:
                return resolve_register(
                    md, instructions, index, md.reg_name(source.reg), depth + 1
                )
            if source.type == X86_OP_MEM and source.size == 8 and source.mem.index == 0:
                base_register = canonical_register(md, source.mem.base)
                if base_register is None:
                    return None
                base = resolve_register(
                    md, instructions, index, base_register, depth + 1
                )
                return None if base is None else load(base, source.mem.disp)
            if source.type == X86_OP_IMM:
                return ("constant", source.imm)
            return None

        if instruction.mnemonic == "lea" and source.type == X86_OP_MEM:
            if source.mem.index != 0:
                return None
            base_register = canonical_register(md, source.mem.base)
            if base_register is None:
                return None
            base = resolve_register(md, instructions, index, base_register, depth + 1)
            return None if base is None else add(base, source.mem.disp)

        if instruction.mnemonic in ("add", "sub") and source.type == X86_OP_IMM:
            base = resolve_register(md, instructions, index, register, depth + 1)
            if base is None:
                return None
            value = source.imm if instruction.mnemonic == "add" else -source.imm
            return add(base, value)

        return None

    return arg(ARGUMENT_REGISTERS[register]) if register in ARGUMENT_REGISTERS else None


def direct_call_target(instruction: Any, image_base: int) -> int | None:
    if instruction.mnemonic != "call" or not instruction.operands:
        return None
    operand = instruction.operands[0]
    if operand.type != X86_OP_IMM:
        return None
    target = operand.imm - image_base
    return target if target >= 0 else None


def comparison_parts(instruction: Any) -> tuple[Any | None, int | None]:
    if instruction.mnemonic != "cmp":
        return None, None
    memory = next(
        (operand for operand in instruction.operands if operand.type == X86_OP_MEM),
        None,
    )
    immediate = next(
        (operand for operand in instruction.operands if operand.type == X86_OP_IMM),
        None,
    )
    return memory, None if immediate is None else immediate.imm


def recover_remote_guard(
    md: Cs, instructions: Sequence[Any], name: str
) -> dict[str, Any]:
    """恢复现代布局中同一个远端配置对象上的 scene==1101、mode==1。"""
    comparisons = []
    for index, instruction in enumerate(instructions):
        memory, immediate = comparison_parts(instruction)
        if (
            memory is None
            or immediate not in (REMOTE_DEBUG_MODE, SCENE_ID)
            or memory.mem.index != 0
        ):
            continue
        base_register = canonical_register(md, memory.mem.base)
        if base_register is None:
            continue
        base = resolve_register(md, instructions, index, base_register)
        chain = unwrap_load_chain(base)
        if base is None or chain is None or chain["argument"] != 0:
            continue
        comparisons.append(
            {
                "immediate": immediate,
                "field": memory.mem.disp,
                "base": base,
                "base_key": expression_key(base),
                "offsets": chain["offsets"],
            }
        )

    candidates = []
    for scene in (item for item in comparisons if item["immediate"] == SCENE_ID):
        for mode in (
            item
            for item in comparisons
            if item["immediate"] == REMOTE_DEBUG_MODE
            and item["base_key"] == scene["base_key"]
        ):
            candidates.append(
                (
                    tuple(scene["offsets"]),
                    scene["field"],
                    mode["field"],
                )
            )

    unique = sorted(set(candidates))
    if len(unique) != 1:
        raise AnalysisError("%s: expected one scene/mode guard, found %r" % (name, unique))
    offsets, scene_offset, mode_offset = unique[0]
    return {
        "root_offsets": list(offsets),
        "scene_offset": scene_offset,
        "mode_offset": mode_offset,
    }


def recover_scene_only(
    md: Cs, instructions: Sequence[Any], name: str
) -> tuple[list[int], int]:
    """
    旧版布局只要求 scene==1101。旧版 mode==1 的判断可能直接读取 this，
    不再和 scene 位于同一个远端配置对象上，因此不能套现代 guard 校验。
    """
    candidates = []
    for index, instruction in enumerate(instructions):
        memory, immediate = comparison_parts(instruction)
        if memory is None or immediate != SCENE_ID or memory.mem.index != 0:
            continue
        base_register = canonical_register(md, memory.mem.base)
        if base_register is None:
            continue
        chain = unwrap_load_chain(
            resolve_register(md, instructions, index, base_register)
        )
        if chain is None or chain["argument"] != 0:
            continue
        candidates.append((tuple(chain["offsets"]), memory.mem.disp))

    unique = sorted(set(candidates))
    if len(unique) != 1:
        raise AnalysisError("%s: expected one scene guard, found %r" % (name, unique))
    offsets, scene_offset = unique[0]
    return list(offsets), scene_offset


def recover_call_argument_chain(
    md: Cs,
    instructions: Sequence[Any],
    image_base: int,
    target: int,
    name: str,
) -> list[int]:
    candidates = []
    for index, instruction in enumerate(instructions):
        if direct_call_target(instruction, image_base) != target:
            continue
        chain = unwrap_load_chain(
            resolve_register(md, instructions, index, "rcx")
        )
        if chain is not None and chain["argument"] == 0:
            candidates.append(tuple(chain["offsets"]))
    unique = sorted(set(candidates))
    if len(unique) != 1:
        raise AnalysisError("%s: expected one call argument chain, found %r" % (name, unique))
    return list(unique[0])


def recover_websocket_offset(
    md: Cs, instructions: Sequence[Any], launch_expression: tuple
) -> int:
    """通过短字符串标记 + 数据/长度指针三重关联恢复 WebSocket URL 偏移。"""
    launch_key = expression_key(launch_expression)
    accesses = []
    for index, instruction in enumerate(instructions):
        for operand in instruction.operands:
            if operand.type != X86_OP_MEM or operand.mem.index != 0:
                continue
            base_register = canonical_register(md, operand.mem.base)
            if base_register is None:
                continue
            base = resolve_register(md, instructions, index, base_register)
            if base is not None:
                accesses.append(
                    {
                        "base_key": expression_key(base),
                        "base_register": base_register,
                        "displacement": operand.mem.disp,
                    }
                )

    launch_displacements = {
        item["displacement"]
        for item in accesses
        if item["base_key"] == launch_key
    }
    candidates = []
    for instruction in instructions:
        memory, immediate = comparison_parts(instruction)
        if (
            memory is None
            or immediate != 0
            or memory.size != 1
            or memory.mem.index != 0
        ):
            continue
        string_offset = memory.mem.disp - 23
        if string_offset < 0:
            continue
        base_register = canonical_register(md, memory.mem.base)
        same_base = any(
            item["base_register"] == base_register
            and item["displacement"] in (string_offset, string_offset + 8)
            for item in accesses
        )
        if (
            same_base
            and string_offset in launch_displacements
            and string_offset + 8 in launch_displacements
        ):
            candidates.append(string_offset)

    unique = sorted(set(candidates))
    if len(unique) != 1:
        raise AnalysisError("websocket URL string: expected one offset, found %r" % unique)
    return unique[0]


def assert_pointer_offsets(name: str, offsets: Sequence[int]) -> None:
    if not offsets or any(
        offset < 0 or offset > MAX_POINTER_OFFSET or offset % 8 != 0
        for offset in offsets
    ):
        raise AnalysisError("%s: implausible pointer chain %r" % (name, list(offsets)))


def assert_field_offset(name: str, offset: int, alignment: int) -> None:
    if offset < 0 or offset > MAX_POINTER_OFFSET or offset % alignment != 0:
        raise AnalysisError("%s: implausible field offset %#x" % (name, offset))


def require_unique(name: str, values: Iterable[int]) -> int:
    unique = sorted(set(values))
    if len(unique) != 1:
        raise AnalysisError(
            "%s: expected one function, found %s"
            % (name, ", ".join("0x%X" % value for value in unique) or "none")
        )
    return unique[0]


def read_file_version_info(pe: pefile.PE) -> dict[str, str]:
    """读取 PE VERSIONINFO 的 StringFileInfo。"""
    info: dict[str, str] = {}
    try:
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]
            ]
        )
    except Exception:
        return info
    for file_info in getattr(pe, "FileInfo", []) or []:
        for entry in file_info:
            if getattr(entry, "Key", b"") != b"StringFileInfo":
                continue
            for table in entry.StringTable:
                for key, value in table.entries.items():
                    info[key.decode(errors="replace")] = value.decode(errors="replace")
    return info


def version_from_metadata(
    file_version: str | None, path: Path
) -> tuple[int, str]:
    """
    返回 (BuildNumber, 来源)。优先 VERSIONINFO，避免把改名的文件写错。
    """
    if file_version:
        match = re.search(r"(?:^|\.)(\d+)$", file_version.strip())
        if match:
            return int(match.group(1)), "VERSIONINFO"

    match = re.search(r"(?:^|[_\-.])flue(?:[_\-.].*?)?(\d+)\.dll$", path.name, re.I)
    if match:
        return int(match.group(1)), "filename"

    match = re.search(r"(\d+)\.dll$", path.name, re.I)
    if match:
        return int(match.group(1)), "filename"
    raise AnalysisError("无法从 VERSIONINFO 或文件名确定版本号")


class PeAnalyzer:
    """静态 PE + Capstone 分析器。"""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.pe = pefile.PE(str(self.path), fast_load=True)
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        self.image = self.pe.get_memory_mapped_image()
        self.sections = {
            section.Name.rstrip(b"\0").decode(errors="replace"): section
            for section in self.pe.sections
        }
        self.file_info = read_file_version_info(self.pe)
        self.version, self.version_source = version_from_metadata(
            self.file_info.get("FileVersion"), self.path
        )
        self._functions = self._load_functions()
        self._starts = sorted(self._functions)
        self._md = Cs(CS_ARCH_X86, CS_MODE_64)
        self._md.detail = True

        if self.pe.FILE_HEADER.Machine != 0x8664:
            raise AnalysisError(
                "只支持 x64 PE，当前 Machine=0x%X" % self.pe.FILE_HEADER.Machine
            )
        if ".pdata" not in self.sections:
            raise AnalysisError("缺少 .pdata，无法可靠恢复函数边界")

    def _load_functions(self) -> dict[int, int]:
        """RVA_FUNCTION 每项 12 字节：Begin、End、Unwind。"""
        pdata = self.sections[".pdata"].get_data()
        functions: dict[int, int] = {}
        for offset in range(0, len(pdata) - 11, 12):
            begin, end, _ = struct.unpack_from("<III", pdata, offset)
            if begin and begin < end:
                functions[begin] = max(end, functions.get(begin, 0))
        return functions

    def function(self, address: int) -> tuple[int, int] | None:
        index = bisect.bisect_right(self._starts, address) - 1
        if index >= 0:
            begin = self._starts[index]
            if begin <= address < self._functions[begin]:
                return begin, self._functions[begin]
        return None

    def disassemble(self, address: int, maximum_size: int | None = None) -> list[Any]:
        owner = self.function(address)
        if owner is None:
            raise AnalysisError("0x%X 不在 .pdata 函数边界内" % address)
        begin, end = owner
        if maximum_size is not None:
            end = begin + min(end - begin, maximum_size)
        return list(self._md.disasm(self.image[begin:end], self.image_base + begin))

    def string_ranges(self, fragment: str) -> list[tuple[int, int]]:
        """返回字符串片段所在 C 字符串的 RVA 范围。"""
        needle = fragment.encode("utf-8")
        ranges = []
        for name, section in self.sections.items():
            if name in (".text", ".pdata"):
                continue
            data = section.get_data()
            offset = 0
            while True:
                match = data.find(needle, offset)
                if match < 0:
                    break
                start = match
                while start > 0 and data[start - 1] != 0 and match - start < 4096:
                    start -= 1
                ranges.append(
                    (
                        section.VirtualAddress + start,
                        section.VirtualAddress + match + len(needle) - 1,
                    )
                )
                offset = match + 1
        return ranges

    def xref_owners(
        self, targets: dict[str, list[tuple[int, int]]]
    ) -> dict[str, set[int]]:
        """
        扫描 REX.W LEA 的 RIP-relative 引用，再把引用点映射到 .pdata 函数入口。
        只扫描可执行节，比全文件字节匹配更可靠。
        """
        results = {name: set() for name in targets}
        for section in self.sections.values():
            if not (section.Characteristics & 0x20000000):
                continue
            data = section.get_data()
            for prefix in (b"\x48\x8d", b"\x4c\x8d"):
                offset = 0
                while True:
                    offset = data.find(prefix, offset)
                    if offset < 0 or offset + 7 > len(data):
                        break
                    # ModRM: mod=00, r/m=101 表示 RIP-relative。
                    if data[offset + 2] & 0xC7 == 0x05:
                        instruction = section.VirtualAddress + offset
                        target = (
                            instruction
                            + 7
                            + struct.unpack_from("<i", data, offset + 3)[0]
                        )
                        owner = self.function(instruction)
                        if owner is not None:
                            for name, ranges in targets.items():
                                if any(start <= target <= end for start, end in ranges):
                                    results[name].add(owner[0])
                    offset += 1
        return results

    def _collect_xrefs(self) -> dict[str, set[int]]:
        return self.xref_owners(
            {
                "load_file": self.string_ranges("applet_index_container.cc"),
                "load_name": self.string_ranges(
                    "AppletIndexContainer::OnLoadStart(bool"
                ),
                # 18163 的完整函数签名被编译器省掉，但 Perf 日志仍唯一。
                "load_perf": self.string_ranges(
                    "[Perf] AppletIndexContainer::OnLoadStart"
                ),
                "filter_name": self.string_ranges("SendToClientFilter"),
                "filter_file": self.string_ranges(
                    "devtools_message_filter_applet_webview.cc"
                ),
                "cast_name": self.string_ranges("CastToJson"),
                "cast_file": self.string_ranges(
                    "devtools_message_filter.cc"
                ),
                "start_url": self.string_ranges(" request.url="),
                "start_failure": self.string_ranges(
                    "create webview devtools failed."
                ),
            }
        )

    def _detect_modern(
        self,
        xrefs: dict[str, set[int]],
        load_start: int,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """恢复带 MiniAppConfigStructOffsets / CastToJson 的现代布局。"""
        start_function = require_unique(
            "DevToolsWebSocketServer::Start",
            xrefs["start_url"] & xrefs["start_failure"],
        )
        filter_function = require_unique(
            "CDPFilter",
            xrefs["filter_name"] & xrefs["filter_file"],
        )
        cast_to_json = require_unique(
            "CastToJson",
            xrefs["cast_name"] & xrefs["cast_file"],
        )

        if self.function(load_start) is None:
            raise AnalysisError("OnLoadStart owner is not in .pdata")
        if self.function(start_function) is None:
            raise AnalysisError("DevToolsWebSocketServer::Start owner is not in .pdata")
        if self.function(filter_function) is None:
            raise AnalysisError("CDPFilter owner is not in .pdata")
        if self.function(cast_to_json) is None:
            raise AnalysisError("CastToJson owner is not in .pdata")

        load_instructions = self.disassemble(load_start)
        start_instructions = self.disassemble(start_function, 0x1200)
        filter_instructions = self.disassemble(filter_function)
        cast_prefix = self.disassemble(cast_to_json, 0x100)

        server_chain = recover_call_argument_chain(
            self._md,
            load_instructions,
            self.image_base,
            start_function,
            "OnLoadStart -> DevToolsWebSocketServer::Start",
        )
        load_guard = recover_remote_guard(
            self._md, load_instructions, "OnLoadStart"
        )
        start_guard = recover_remote_guard(
            self._md, start_instructions, "DevToolsWebSocketServer::Start"
        )

        if len(server_chain) != 2:
            raise AnalysisError("unexpected server pointer-chain depth")
        if len(load_guard["root_offsets"]) != 3:
            raise AnalysisError("unexpected OnLoadStart guard depth")
        if len(start_guard["root_offsets"]) != 3:
            raise AnalysisError("unexpected Start guard depth")
        if server_chain[0] != load_guard["root_offsets"][0]:
            raise AnalysisError("server and OnLoadStart roots disagree")
        if load_guard["root_offsets"][1:] != start_guard["root_offsets"][1:]:
            raise AnalysisError("OnLoadStart and Start remote chains disagree")
        if load_guard["scene_offset"] != start_guard["scene_offset"]:
            raise AnalysisError("scene offsets disagree")
        if load_guard["mode_offset"] != start_guard["mode_offset"]:
            raise AnalysisError("mode offsets disagree")

        assert_pointer_offsets("server pointer chain", server_chain)
        assert_pointer_offsets(
            "OnLoadStart remote config chain", load_guard["root_offsets"]
        )
        assert_pointer_offsets(
            "Start remote config chain", start_guard["root_offsets"]
        )
        assert_field_offset("scene", start_guard["scene_offset"], 4)
        assert_field_offset(
            "remote debug mode", start_guard["mode_offset"], 4
        )

        launch_expression = load(arg(0), start_guard["root_offsets"][0])
        websocket_offset = recover_websocket_offset(
            self._md, start_instructions, launch_expression
        )
        assert_field_offset("websocket URL string", websocket_offset, 8)

        call_targets = {
            direct_call_target(instruction, self.image_base)
            for instruction in filter_instructions
            if instruction.mnemonic == "call"
        }
        if cast_to_json not in call_targets:
            raise AnalysisError("CDP filter does not directly call CastToJson")

        cast_accesses = set()
        for index, instruction in enumerate(cast_prefix):
            for operand in instruction.operands:
                if operand.type != X86_OP_MEM or operand.mem.index != 0:
                    continue
                base_register = canonical_register(self._md, operand.mem.base)
                if base_register != "rdx":
                    continue
                base = resolve_register(
                    self._md, cast_prefix, index, base_register
                )
                if expression_key(base) == expression_key(arg(1)):
                    cast_accesses.add(operand.mem.disp)
        if 0 not in cast_accesses or 8 not in cast_accesses:
            raise AnalysisError("CastToJson ABI validation failed")

        config = {
            "Version": self.version,
            "LoadStartHookOffset": "0x%X" % load_start,
            "CDPFilterHookOffset": "0x%X" % filter_function,
            "CastToJsonHookOffset": "0x%X" % cast_to_json,
            "MiniAppConfigStructOffsets": {
                "LaunchConfigOffsets": server_chain
                + [start_guard["root_offsets"][0]],
                "RemoteDebugConfigOffsets": start_guard["root_offsets"][1:],
                "SceneOffset": start_guard["scene_offset"],
                "WebSocketURLStringOffset": websocket_offset,
                "RemoteDebugModeOffset": start_guard["mode_offset"],
            },
        }
        evidence = {
            "layout": "modern",
            "devtools_start_offset": "0x%X" % start_function,
            "load_guard": load_guard,
            "start_guard": start_guard,
            "server_chain": server_chain,
            "cdp_calls_cast_to_json": True,
            "cast_to_json_reads_input_pair": True,
        }
        return config, evidence

    def _detect_legacy(
        self,
        xrefs: dict[str, set[int]],
        load_start: int,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """恢复只包含 SceneOffsets 的旧版布局。"""
        filter_owner = require_unique("SendToClientFilter", xrefs["filter_name"])
        filter_owner_instructions = self.disassemble(filter_owner)
        filter_target = next(
            (
                target
                for instruction in filter_owner_instructions
                if (target := direct_call_target(instruction, self.image_base))
                is not None
            ),
            None,
        )
        if filter_target is None or self.function(filter_target) is None:
            raise AnalysisError("legacy SendToClientFilter first direct call not found")

        load_instructions = self.disassemble(load_start)
        candidates = []
        for index, instruction in enumerate(load_instructions):
            target = direct_call_target(instruction, self.image_base)
            if target is None:
                continue
            call_chain = unwrap_load_chain(
                resolve_register(self._md, load_instructions, index, "rcx")
            )
            if (
                call_chain is None
                or call_chain["argument"] != 0
                or len(call_chain["offsets"]) != 2
            ):
                continue
            if self.function(target) is None:
                continue
            try:
                callee_instructions = self.disassemble(target, 0x1000)
                guard_offsets, scene_offset = recover_scene_only(
                    self._md,
                    callee_instructions,
                    "legacy scene helper 0x%X" % target,
                )
            except AnalysisError:
                continue
            if len(guard_offsets) != 3:
                continue
            candidates.append(
                {
                    "call_chain": list(call_chain["offsets"]),
                    "callee": target,
                    "guard_offsets": guard_offsets,
                    "scene_offset": scene_offset,
                }
            )

        unique: dict[tuple, dict[str, Any]] = {}
        for candidate in candidates:
            key = (
                tuple(candidate["call_chain"]),
                tuple(candidate["guard_offsets"]),
                candidate["scene_offset"],
            )
            unique[key] = candidate
        if len(unique) != 1:
            raise AnalysisError(
                "legacy scene path: expected one candidate, found %d" % len(unique)
            )
        chosen = next(iter(unique.values()))

        assert_pointer_offsets("legacy launch pointer chain", chosen["call_chain"])
        assert_pointer_offsets("legacy remote config chain", chosen["guard_offsets"])
        assert_field_offset("legacy scene", chosen["scene_offset"], 4)

        scene_offsets = (
            chosen["call_chain"] + chosen["guard_offsets"] + [chosen["scene_offset"]]
        )
        config = {
            "Version": self.version,
            "LoadStartHookOffset": "0x%X" % load_start,
            "CDPFilterHookOffset": "0x%X" % filter_target,
            "SceneOffsets": scene_offsets,
        }
        evidence = {
            "layout": "legacy",
            "scene_helper_offset": "0x%X" % chosen["callee"],
            "launch_pointer_chain": chosen["call_chain"],
            "remote_config_chain": chosen["guard_offsets"],
            "scene_offset": chosen["scene_offset"],
        }
        return config, evidence

    def analyze(self) -> tuple[dict[str, Any], dict[str, Any]]:
        xrefs = self._collect_xrefs()

        # 完整签名和 Perf 日志任取其一均可定位 OnLoadStart。
        load_names = xrefs["load_name"] | xrefs["load_perf"]
        load_start = require_unique(
            "AppletIndexContainer::OnLoadStart",
            xrefs["load_file"] & load_names,
        )

        modern_anchors_present = all(
            xrefs[name]
            for name in (
                "filter_file",
                "cast_name",
                "cast_file",
                "start_url",
                "start_failure",
            )
        )
        modern_error: AnalysisError | None = None
        if modern_anchors_present:
            try:
                config, evidence = self._detect_modern(xrefs, load_start)
                return self._with_metadata(config, evidence)
            except AnalysisError as exc:
                modern_error = exc
                # 只有在旧版特征明确时才回退，避免现代版本误选 SendToClientFilter。
                if len(xrefs["filter_name"]) != 1:
                    raise AnalysisError(
                        "modern WMPF layout validation failed: %s" % exc
                    ) from exc

        try:
            config, evidence = self._detect_legacy(xrefs, load_start)
        except AnalysisError:
            if modern_error is not None:
                raise AnalysisError(
                    "modern detection failed (%s), and legacy detection also failed"
                    % modern_error
                ) from modern_error
            raise
        return self._with_metadata(config, evidence)

    def _with_metadata(
        self, config: dict[str, Any], evidence: dict[str, Any]
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        evidence.update(
            {
                "input_file": str(self.path.resolve()),
                "sha256": sha256_file(self.path),
                "file_version": self.file_info.get("FileVersion"),
                "version_source": self.version_source,
                "image_base": "0x%X" % self.image_base,
            }
        )
        return config, evidence


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest().upper()


def entry_offsets_valid(config: dict[str, Any]) -> None:
    """写文件前再做一次整体一致性检查，防止部分结果被误用。"""
    required = ("LoadStartHookOffset", "CDPFilterHookOffset")
    for key in required:
        value = config.get(key)
        if not isinstance(value, str) or not re.fullmatch(r"0x[0-9A-Fa-f]+", value):
            raise AnalysisError("invalid %s: %r" % (key, value))
    has_modern = "MiniAppConfigStructOffsets" in config
    has_legacy = "SceneOffsets" in config
    if has_modern == has_legacy:
        raise AnalysisError("config must contain exactly one layout description")
    if has_modern and "CastToJsonHookOffset" not in config:
        raise AnalysisError("modern config is missing CastToJsonHookOffset")


def expand_inputs(
    values: Sequence[str], default_directory: Path = SCRIPT_DIR
) -> list[Path]:
    """
    接受 DLL 或目录。目录只收集顶层 `flue*.dll`，避免误扫数据库和临时副本。
    `values` 为空时扫描脚本所在目录，供无参数直接运行使用。
    """
    files: list[Path] = []
    raw_values = list(values) if values else [str(default_directory)]
    for raw in raw_values:
        path = Path(raw).expanduser()
        if path.is_dir():
            files.extend(
                item
                for item in path.iterdir()
                if item.is_file()
                and item.suffix.lower() == ".dll"
                and item.name.lower().startswith("flue")
            )
        elif path.is_file():
            files.append(path)
        else:
            raise argparse.ArgumentTypeError("路径不存在：%s" % path)

    deduplicated: dict[str, Path] = {}
    for path in files:
        deduplicated[str(path.resolve()).lower()] = path.resolve()
    return sorted(deduplicated.values(), key=lambda item: item.name.lower())


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=4, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, path)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="根据 flue.dll 静态生成 WMPFDebugger win32 地址配置",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例：\n"
            "  python flue_universal.py\n"
            "  python flue_universal.py <DLL目录>\n"
            "  python flue_universal.py <flue.dll>\n"
            "  python flue_universal.py <DLL目录> --output-dir <输出目录>\n"
            "  python flue_universal.py <flue.dll> --config-dir <WMPF配置目录>"
        ),
    )
    parser.add_argument(
        "inputs",
        nargs="*",
        help="DLL 路径或目录；省略时扫描脚本所在目录的 flue*.dll",
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "--output-dir",
        help="覆盖默认输出目录（默认：脚本目录下的 generated_configs）",
    )
    output.add_argument(
        "--config-dir",
        help="直接写入 WMPFDebugger 的 frida/config/win32 目录",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="最终输出机器可读 JSON（包含 config 与 evidence）",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="在普通输出中显示布局、版本来源和关键守卫证据",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="不打印成功明细，只保留错误和最终汇总",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    r"""
    CLI 入口。

    最常用命令
    ----------
    1. 不传参数，扫描脚本所在目录并自动生成配置：

           python flue_universal.py

    2. 指定目录，扫描该目录并输出到脚本目录的 generated_configs：

           python flue_universal.py <DLL目录>

    3. 指定单个 DLL：

           python flue_universal.py <flue.dll>

    4. 直接部署到 WMPFDebugger：

           python flue_universal.py <flue.dll> --config-dir <WMPF配置目录>

    5. 查看完整证据：

           python flue_universal.py <DLL目录> --json --verbose

    未指定 `--output-dir` 或 `--config-dir` 时，结果固定写到本脚本所在
    目录的 `generated_configs\addresses.<版本号>.json`。版本号来自 PE
    VERSIONINFO，而不是文件名，因此改名不会导致配置错位。

    执行过程
    --------
    - 读取 PE，检查 x64 和 .pdata；
    - 用调试字符串的 RIP-relative LEA 交叉引用锁定关键函数；
    - 现代布局恢复 scene/mode/WebSocket/CastToJson 链路；
    - 旧布局恢复 `SceneOffsets` 和旧式 CDP 首个调用；
    - 做长度、8 字节指针链、字段对齐及调用关系校验；
    - 只有全部校验通过后才写 JSON。

    注意
    ----
    这是静态适配。它不代表已在某个正在运行的微信进程里完成 Frida
    注入验证；运行验证仍需在目标客户端版本上完成。
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        inputs = expand_inputs(args.inputs)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    if not inputs:
        parser.error("没有找到匹配的 flue*.dll")

    destination_dir = SCRIPT_DIR / DEFAULT_OUTPUT_DIRNAME
    if args.output_dir:
        destination_dir = Path(args.output_dir).expanduser()
    elif args.config_dir:
        destination_dir = Path(args.config_dir).expanduser()

    results: list[dict[str, Any]] = []
    failures: list[dict[str, str]] = []
    versions: dict[int, Path] = {}

    for path in inputs:
        if not args.quiet:
            print("[+] 分析 %s" % path, file=sys.stderr)
        try:
            analyzer = PeAnalyzer(path)
            config, evidence = analyzer.analyze()
            entry_offsets_valid(config)

            version = int(config["Version"])
            if version in versions and versions[version] != path:
                raise AnalysisError(
                    "版本 %d 与上一个文件冲突：%s / %s"
                    % (version, versions[version], path)
                )
            versions[version] = path

            written: str | None = None
            if destination_dir is not None:
                output_path = destination_dir / ("addresses.%d.json" % version)
                atomic_write_json(output_path, config)
                written = str(output_path.resolve())

            result = {
                "ok": True,
                "input": str(path.resolve()),
                "version": version,
                "layout": evidence["layout"],
                "output": written,
                "config": config,
                "evidence": evidence,
            }
            results.append(result)

            if not args.quiet and not args.json:
                suffix = " -> %s" % written if written else ""
                print(
                    "    OK  version=%d layout=%s%s"
                    % (version, evidence["layout"], suffix)
                )
                if args.verbose:
                    print(
                        "        file_version=%s (%s)"
                        % (
                            evidence.get("file_version") or "unknown",
                            evidence.get("version_source"),
                        )
                    )
                    if evidence["layout"] == "modern":
                        offsets = config["MiniAppConfigStructOffsets"]
                        print(
                            "        scene=%d mode=%d websocket=%d"
                            % (
                                offsets["SceneOffset"],
                                offsets["RemoteDebugModeOffset"],
                                offsets["WebSocketURLStringOffset"],
                            )
                        )
                    else:
                        print("        SceneOffsets=%r" % config["SceneOffsets"])
        except (AnalysisError, OSError, pefile.PEFormatError) as exc:
            failures.append({"input": str(path.resolve()), "error": str(exc)})
            results.append({"ok": False, "input": str(path), "error": str(exc)})
            print("[-] %s: %s" % (path, exc), file=sys.stderr)

    if args.json:
        print(
            json.dumps(
                {
                    "ok": not failures,
                    "processed": len(inputs),
                    "succeeded": len(inputs) - len(failures),
                    "failed": len(failures),
                    "results": results,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    elif not args.json:
        print(
            "完成：成功 %d，失败 %d，共 %d。"
            % (len(inputs) - len(failures), len(failures), len(inputs))
        )
        if destination_dir is not None:
            print("配置目录：%s" % destination_dir.resolve())

    return 0 if not failures else 1


# 直接运行时执行 main。
#
# 不传参数：扫描脚本所在目录的 flue*.dll，
# 输出到脚本目录下的 generated_configs。
#
# 指定文件或目录时，默认输出位置仍然是脚本目录下的 generated_configs。
#
# 只有显式传入 --output-dir 或 --config-dir 时才改变默认输出位置。
if __name__ == "__main__":
    raise SystemExit(main())
