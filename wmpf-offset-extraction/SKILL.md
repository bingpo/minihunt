---
name: wmpf-offset-extraction
description: 从新版微信 Windows 小程序运行时 flue.dll 自动提取 WMPFDebugger 所需 Hook 偏移并生成 addresses.<ver>.json。当用户提到 WMPFDebugger 版本适配、微信小程序更新后偏移失效、提取 LoadStartHookOffset、CDPFilterHookOffset、CastToJsonHookOffset 或 SceneOffsets 时使用。不适用于非微信小程序的二进制逆向。
---

# WMPF flue.dll Hook 偏移自动提取

为新版微信小程序运行时 `flue.dll` 生成 WMPFDebugger 兼容的 `addresses.<版本号>.json`。脚本 `flue_universal.py` 已在 26134 / 26513 / 26318 三版实测全字段命中，含完整语义互证校验，**校验不过会明确报错而不是输出假结果**。

## 快速使用

1. 找到目标 DLL：`%APPDATA%\Tencent\xwechat\xplugin\Plugins\RadiumWMPF\<版本号>\extracted\runtime\flue.dll`
2. 依赖：Python 3.10+ 与 `pip install pefile capstone`
3. 执行（自带脚本，约 1-3 分钟）：

```powershell
# 单个 DLL, 输出到脚本目录 generated_configs\
python <skill_dir>/scripts/flue_universal.py "<flue.dll 路径>"

# 直接写入 WMPFDebugger 的 frida/config/win32 目录
python <skill_dir>/scripts/flue_universal.py "<flue.dll>" --config-dir "<WMPF配置目录>"

# 查看完整证据(JSON 含 config + evidence + sha256)
python <skill_dir>/scripts/flue_universal.py "<flue.dll>" --json --verbose
```

4. 版本号优先读 PE VERSIONINFO(文件改名也不出错)；支持现代布局(MiniAppConfigStructOffsets+CastToJson)与旧版布局(SceneOffsets)自动判别。

## ⚠️ 强制要求：脚本提取 + 手动复核双路验证

**脚本结果不能直接采信，必须与手动独立分析交叉验证后才可交付。** 26318 版实战中脚本曾把无关函数 `0x1BBB20` 误判为 CastToJson(滑窗裸字节巧合)，靠手动分析纠正。任何静态扫描手段都有误报可能，双路验证是最后防线。

交付前必须完成：

1. **手动复核**（AI 直接读字节/反汇编，不调用提取脚本，独立走证据链）：
   - `bytes.find` 定位锚点串 → 全 .text 滑窗 disp32 找引用 → 反汇编引用点上下文
   - 确认引用是**真实指令**：存在指令边界以 disp32 结尾、形态吻合（如 `lea rdx,[rip+...]` 紧跟 `mov r8d,0xa`，0xa=strlen("CastToJson")）
   - 用 `.pdata` 回溯引用所在函数起始，与脚本结果逐一比对
2. **语义证据抽查**：LoadStart 函数内应有 `cmp [x+0x1E0], 0x44D`（场景 1101）；CastToJson 引用应伴随串长度立即数；CDPFilter 应有 `cmp [x+8], 6` 过滤谓词。
3. **不一致时的裁决规则**：手动证据链（指令级铁证）优先于脚本计数/门控结论；两边一致才写最终 JSON。若手动无法建立证据链（如无 capstone 环境），明确告知用户"脚本结果未经独立复核"，不要包装成确定结论。

## 方法论完整版

### 背景与三个 hook 点

WMPFDebugger 通过 Frida hook 微信 Windows 小程序运行时(WMPF)的三个函数实现远程调试。微信每次更新重新编译 `flue.dll`,函数地址漂移,但**代码语义结构稳定**。

| 配置字段 | 目标函数 | 双锚点 |
|---|---|---|
| `LoadStartHookOffset` | `applet::AppletIndexContainer::OnLoadStart(bool, const std::string&)` | 签名串 `AppletIndexContainer::OnLoadStart(bool` ∩ 路径串 `applet_index_container.cc`(旧版可用 `[Perf] AppletIndexContainer::OnLoadStart`) |
| `CDPFilterHookOffset` | CDP 消息过滤器 | `SendToClientFilter` ∩ `devtools_message_filter_applet_webview.cc` |
| `CastToJsonHookOffset` | protobuf→JSON 序列化 | `CastToJson` ∩ `devtools_message_filter.cc` |

辅助锚点:` request.url=` ∩ `create webview devtools failed.` → `DevToolsWebSocketServer::Start`(用于指针链互证)。

输出格式(RVA = VA - ImageBase,`0x%X` 大写):

```json
{
  "Version": 26318,
  "LoadStartHookOffset": "0x2E876C0",
  "CDPFilterHookOffset": "0x3A90EA0",
  "CastToJsonHookOffset": "0xBBFF8C0",
  "MiniAppConfigStructOffsets": {
    "LaunchConfigOffsets": [64, 1616, 8],
    "RemoteDebugConfigOffsets": [1544, 16],
    "SceneOffset": 480,
    "WebSocketURLStringOffset": 648,
    "RemoteDebugModeOffset": 748
  }
}
```

### 核心管线(flue_universal.py 实现)

**1. 字符串锚定** — `string_ranges`:在非 `.text/.pdata` 节做 `bytes.find`,并向两侧扩展到完整 C 字符串(`\x00` 边界)。返回 (start_rva, end_rva) 区间——`lea` 指向串中间(日志前缀截断)也能命中。

**2. xref 扫描(铁律: 只认真实 lea 形态)** — 对可执行节扫描 `48 8d` / `4c 8d`(REX.W lea)前缀,并校验第三字节 ModRM `& 0xC7 == 0x05`(mod=00, r/m=101 即 RIP 相对),目标 = 指令地址 + 7 + disp32。再用 `.pdata` 把引用点归属到函数。

**反面教材(26318 实战教训)**:滑窗 disp32 暴力扫描在 `0x1BBC12` 产生了裸字节巧合(该处无任何指令边界),把无关函数 `0x1BBB20` 误判为 CastToJson。手动分析用 `lea rdx,[rip+0x1e70a77]` + `mov r8d,0xa`(长度 10=strlen)两条铁证纠正。扫描方式决定误报率,不要省这道约束。

**3. 函数选择: 双锚点交集 + require_unique** — `xrefs[签名串] & xrefs[路径串]` 取交集;`require_unique` 强制结果恰好一个函数,多个/零个都抛 `AnalysisError`。单锚点(如仅 `SendToClientFilter`)在多函数引用时无法判别,必须配对。

**4. 结构体偏移: 轻量符号执行 + 互证**

- `resolve_register`:对单条指令前的寄存器做保守线性回溯,只沿 `mov/movabs/lea/add/sub` 链恢复,遇 call 破坏易失寄存器即停。恢复出 `arg0` / `load(base,disp)` / `add(base,disp)` 表达式。
- `recover_remote_guard`:找 `cmp [mem], 1101` 与 `cmp [mem], 1`(scene 与 remote-debug-mode),二者必须基于**同一表达式基址**;从比较的基址回溯出 `load(load(arg0,64),1544)` 形指针链。
- 互证网(任何一条不过即失败):OnLoadStart 与 DevToolsWebSocketServer::Start 各自恢复的 remote 链、scene、mode 必须一致;OnLoadStart 里必须有 `call Start` 且 rcx 指针链可恢复(→ LaunchConfigOffsets);CDPFilter 函数体内必须有对 CastToJson 的直接 `call`;CastToJson 前 0x100 字节必须读 `[rdx+0]` 和 `[rdx+8]`(数据/长度对,ABI 校验);WebSocket URL 偏移:短字符串长度比较(`[base+disp-23]==0`)+ 数据/长度指针三重关联。
- 合理性断言:指针链非空、≤0x10000、8 字节对齐;字段偏移按 4/8 字节对齐校验。

**5. 布局判别** — 先探测现代布局锚点(cast_name/cast_file/start_url/start_failure 齐全);现代校验失败且 `SendToClientFilter` 引用不唯一时直接抛错,避免现代版误配旧版。旧版走 `recover_scene_only`(只需 scene==1101)+ filter 首个直接 call 目标。

### 版本间规律(实测)

| 字段 | 26134 | 26513 | 26318 |
|---|---|---|---|
| LoadStartHookOffset | 0x2DEDC70 | 0x2F4D760 | 0x2E876C0 |
| CDPFilterHookOffset | 0x39D4E80 | 0x3B6A9C0 | 0x3A90EA0 |
| CastToJsonHookOffset | 0xBB418E0 | 0xCB331E0 | 0xBBFF8C0 |
| 结构体偏移 5 组 | [64,1616,8]/[1544,16]/480/648/748 | 同左 | 同左 |

结构体布局跨版本稳定,每次更新只有三个函数地址漂移。

### 语义自检与人工介入

独立复核清单(不依赖提取器):
1. 三个 RVA 都在 `.pdata` 函数起始
2. LoadStart 函数内有 `cmp [x+0x1E0], 0x44D`(1101)
3. CastToJson 内 `lea` 指向 "CastToJson" 串,且常伴 `mov r8d, 0xa`
4. CDPFilter 内有 `cmp dword ptr [x+8], 6` 过滤谓词

失败决策树:
- `expected one ... found []` → 锚点串变了,IDA 字符串窗口搜对应文案,更新 `_collect_xrefs`
- `pointer-chain`/`guard` 类错误 → 微信改了取值路径,需要人工反汇编 LoadStart 看新链
- 运行时:连接即断=LoadStart 错;加载失败=Scene 错;CDP 不透传=CDPFilter 错;面板空白=CastToJson 错

### 环境与部署

- Python 3.10+,`pip install pefile capstone`,无需 IDA
- `--config-dir` 直写 WMPFDebugger `frida/config/win32`;原子写盘(.tmp + os.replace)
- 版本号读 PE VERSIONINFO StringFileInfo(改名的 DLL 也不会写错配置文件名)
