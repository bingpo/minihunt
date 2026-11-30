# Minihunt — 微信小程序 AI 自动化渗透测试平台

Minihunt 是一个面向授权安全测试场景的微信小程序渗透测试平台：Frida + CDP 驱动微信 PC 版运行时，像真实用户一样操控小程序，由 AI Agent 按标准渗透流程完成「信息搜集 → 漏洞测试 → 报告产出」全链路。

> 仅限对已获得书面授权的目标小程序进行安全测试使用。

## AI 认证申报材料索引（评审抽核入口）

- **真实运行证据**：`运行记录-脱敏样本/`（6 会话索引 + 任务指令 + 20 份工具结果样本 + 5 份报告脱敏摘要；处置核验见该目录 `样本处置核验记录.md`）
- **案例报告**：`项目案例报告-脱敏/case1`–`case4`（4 个真实授权项目的脱敏渗透报告）
- **人工复核与交付闭环**（人工/机器动作区分、验收门运行记录原文摘录、两案例闭环表）：`项目案例报告-脱敏/人工复核与交付闭环记录.md`
- **个人贡献边界与提速实证**：`项目案例报告-脱敏/个人贡献与组件边界说明.md`、`AI应用与效果说明.md`（含保时捷项目手工基线对比）
- **质量复核（误报/超报移除处置）**：`项目案例报告-脱敏/质量复核记录.md`
- **异常治理链路（阈值/通知/接管/交付批准）**：`项目案例报告-脱敏/异常治理链路说明.md`
- **授权与数据处置（含模型数据边界）**：`项目案例报告-脱敏/授权与数据处置说明.md`

### 关键证据摘录（正文摘自上述文档，供审阅输入直接核验）

**1. 人工复核与交付闭环**（摘自 `人工复核与交付闭环记录.md` 第一、三节）

- case4（会话 77bd6722）人工/机器动作分步记录：第 247 步 Agent 验收门第 1 轮打回（串包、复现引用不存在的接口轮次）→ 248–256 步 Agent 自主补 CORS 证据 → 第 259 步第 2 轮打回（「最后一次修正机会，再不通过带 fail 标记落库」）→ 第 261 步第 3 轮 `ok:true` 落库（critical 2/high 2/medium 1/low 2，383 功能点全终态）→ **262–267 步申报人（user 角色）接管，连续 4 条复盘指令**（「你说一下这个渗透测试过程中有哪些问题」「除去环境和你自己的策略问题还有哪些」等，原文逐字留存在会话记录，user/assistant 角色可区分）。
- case2（会话 e6f15538）：报告通过后 step 43 申报人人工复盘指令；case1 step 22、case3 step 166 同样存在人工复盘指令——4 个案例均有人工质量复盘记录。
- 人工复核落地证据（摘自 `质量复核记录.md`）：3 项证据不足发现由申报人逐条核对后**从报告整体移除**——case2 门禁开门接口（未实测真实开门，证据止步于鉴权穿透）、case2 订单查询（空列表推断超报）、case1 充值篡改（凭证未入脱敏报告）；移除后各报告风险统计同步更新。
- 验证标准（摘自 `webapp/skills.json` 判定纪律）：空数据不判定为漏洞、关键危害以实际业务状态确认为准；报告产出前人工逐条核对报文。

**2. 真实产出提交/采用**（摘自 `人工复核与交付闭环记录.md` 第 1.5 节两案例闭环表）

| 环节 | case4 医护平台（会话 77bd6722） | case2 场馆预约（会话 e6f15538） |
|---|---|---|
| 报告提交 | 渗透报告（7 项发现）经众测平台提交项目方 | 渗透报告（10 项发现）经众测平台提交，提交记录站内可查 |
| 推动业务行动 | 报告第 1 项发现危害表述载明「0元购单已进入履约、护士已接单；负价订单污染订单与护士分成财务数据」，随报告提交构成项目方知悉；残留明细经交付环节向项目方交代（明细见 case4 报告「遗留影响与告知记录」节） | openId 账号接管与 OSS STS 凭证泄露为 SaaS 多租户高危问题，报告提交供厂商定级 |

**3. 个人贡献与提速实证**（摘自 `个人贡献与组件边界说明.md` 第一节、`AI应用与效果说明.md` 第二节）

- 组件边界：引用组件仅 4 项（WMPFDebugger protobuf 协议、frida hook 骨架与偏移配置、nuclei 727 条指纹规则、KillWxapkg 解包算法）；**自研**为 `webapp/` 全部——Agent 主循环 `agent.py` 约 8700 行（任务规划/上下文压缩/卡死检测/失败熔断/报告验收门）、多模型路由 `providers.py`、Web 控制台与事件流、渗透面板与功能点台账、报告引擎 `report.py` 约 1100 行、18 项方法论技能库（`skills.json` prompt 全文，如越权测试技能的「相邻 3-5 个 ID 各发一次对比响应差异；返回他人数据=水平越权，返回 200 但数据为空不算」判定流程）。
- 可复用沉淀与效果：技能库在 4 个独立项目复用同一套测试纪律与方法论；提速对比为**保时捷小程序手工项目 3 个工作日且未完全覆盖**（申报人实际参与的授权项目）vs **AI 辅助 2.5–7 小时/目标且全量闭环**（case4 达 383 个功能点全部记录终态），两个口径均为「目标接入→测试→报告」端到端耗时，会话起止时间与 token 量见 `运行记录-脱敏样本/运行记录索引-脱敏.md`。

**4. Agent 异常治理链路**（摘自 `异常治理链路说明.md`，代码位置可查）

- 链路：工具失败 → `providers.py` 指数退避重试（上限 4 次）→ `agent.py` 卡死检测 StuckDetector + 同目标连续失败 5 次熔断（`_TFAIL_LIMIT=5`，终止该目标自动化推进）→ 每步经 `push_event` 实时推送 Web 控制台事件流（`ws.py`）→ 研究员监控事件流下达修正指令或 POST `/agent/stop`（协作式取消）→ 报告验收门打回上限 2 次，重试耗尽带 fail 标记落库（自动停止，交付权回人工）。
- 真实运行实例：case3 会话 e1b82192 第 44 步触发 `search_decompiled` 连续零命中熔断 → 第 46 步原文「**搜索熔断，停止换词。改从已留痕的真实流量取参照**」；case4 会话 77bd6722 第 247/259/261 步验收门两轮打回→第三轮通过→262–267 步人工接管复盘后定稿交付。
- 交付批准：验收通过不等于交付，申报人复盘（262–267 步）与报文级复核后形成交付件；无法恢复的任务限制如实保留——case2 门禁开门接口因物理设施影响未实测真实开门，该发现整体移除（见 `质量复核记录.md` 2.1）。

**5. 授权、高影响操作与模型数据边界**（摘自 `授权与数据处置说明.md` 第三/四节）

- 授权依据：4 个案例均为众测平台公开发布的可合法接单项目，规则原文要点「乙方测试以验证漏洞是否存在、可以暂时获取真实业务数据，项目结束后必须删除」；case4 约 119,524 条联系人批量导出为严重级漏洞危害取证的必要行为，本地数据报告提交后全部删除、无副本。
- 高影响操作逐项对应：批量导出（暂时获取条款+危害取证）→ 已删除无副本；越权写验证（公告/课程/头像等，最小必要动作）→ 测试账号自建数据、逐条留痕；订单履约与资金影响（case1 0 元购、case4 负价单）→ 遗留订单与扣款已向项目方交代（明细见 case4 报告「遗留影响与告知记录」节），测试账户余额未消费。
- 模型数据边界：仅发送单条约 4000 字符截断的技术报文，整库导出数据不进入模型上下文；模型服务为申报人企业内网网关自配端点（`webapp/webapp_models.json`，因含内网拓扑不入库）；会话数据仅本地留存不入库（`.gitignore` 排除），对外交付报告为脱敏版本。

> 以上为摘录。完整论证与逐条出处（会话步数、代码行位、原文引用）见上述 6 份文档正文。

## 免责声明

本项目仅供安全研究与授权渗透测试使用。使用者应确保对所有测试行为拥有合法授权，因滥用本工具产生的任何法律责任由使用者自行承担。

## 系统架构与工作流

```mermaid
flowchart TB
    R([安全研究员]) --> WEB[Web 控制台：前端看板 · REST/WS · 全局状态]
    WEB -- 任务指令 --> AI[AI 渗透 Agent：三阶段循环 · LLM Providers · 技能库]
    AI -- 工具调用 --> ENG[核心引擎：Debug · Frida 注入 · 代理抓包 · 解包扫描]
    ENG -- CDP 指令 --> TGT[目标环境：微信 PC 小程序双线程 · CDP 过滤器 · 后端 API]
    TGT -- 数据回流 --> ENG
```

## 目录结构

```
minihunt/
├── main.py                  # 引擎入口：Frida 附加微信、CDP 调试通道启动
├── webapp_server.py         # Web 控制台入口（127.0.0.1:8800）
├── 启动Minihunt.bat         # 一键启动（管理员权限）
├── src/                     # 核心引擎
│   ├── engine.py            #   调试引擎主控（Frida 注入 + CDP 代理）
│   ├── navigator.py         #   页面导航与逻辑层注入
│   ├── wxapkg.py            #   wxapkg 解密解包
│   ├── proxy_capture.py     #   HTTPS 抓包代理（进程级透明捕获）
│   ├── wxapi_audit.py       #   wx.* API Hook 审计
│   └── cloud_audit.py       #   云函数调用审计
├── webapp/                  # AI 渗透平台
│   ├── ai/agent.py          #   AI Agent 主循环 + 56 个内置工具注册
│   ├── ai/providers.py      #   多模型路由（OpenAI/Anthropic/Ollama）+ 重试退避
│   ├── pentest/             #   功能点登记册 / 渗透画板 / 报告引擎
│   ├── skills.json          #   18 项漏洞测试方法论技能库
│   └── frontend/            #   Web 控制台前端
├── wmpf-offset-extraction/  # 微信新版框架偏移提取工具与逆向方法论
├── frida/config/            # 多版本 WMPF 偏移配置
└── docs/                    # 文档与截图
```

## 核心能力

### 真实操控引擎
- **真实用户级操控**：点击、输入、滚动、跳转一应俱全，直读页面内部数据，挖出界面上看不到的入口
- **全流量抓包**：HTTPS 加密流量完整记录请求与响应，AI 基于真实报文判断
- **反编译分析**：自动解包提取页面与接口清单，727+ 条敏感信息规则扫描泄露
- **微信版本自适应**：自动识别微信版本匹配配置，新版本可用配套工具快速适配

## AI 渗透 Agent

### 上下文管理
- **压缩交接**：水位达阈值自动压缩旧历史为摘要，逐字保留测试关键信息
- **截断保护**：上下文窗口超过水位线自动提醒沉淀笔记、防止压缩截断工具返回信息
- **Skill 灵活装卸**：漏洞方法论正文不常驻上下文，对应功能点联想加载、测完即卸载
  
### 长任务管理
- **计划驱动**：开工建任务清单，逐项打勾推进，进度以计划表为准
- **卡死检测**：同一操作原地重复自动告警，强制换策略；断连自动熔断恢复
- **覆盖闭环**：计划表、登记册、报告三方对账，漏测项无处藏身

### Agent 内置工具（56 个）

AI 渗透 Agent 可调用的全部内置工具，按测试阶段分组：

| 阶段 | 工具 | 用途 |
|---|---|---|
| **信息搜集** | `get_app_info` / `list_routes` | 小程序基本信息、全量页面路由枚举 |
| | `get_storage` | 本地缓存读取（token/用户数据常藏身处） |
| | `static_scan` / `decompile_wxapkg` | 云函数引用静态扫描、wxapkg 解密解包 |
| | `scan_sensitive` | 敏感信息扫描（密钥/JWT/手机号/身份证等 727+ 规则） |
| **源码分析** | `search_decompiled` / `extract_identifiers` | 反编译产物跨文件搜索、真实字符串字面量提取 |
| | `read_decompiled_file` / `beautify_code` | 源码分页精读、压缩 bundle 格式化 |
| | `get_code_context` / `find_references` | 按锚点定位完整函数体、跨文件调用链追踪 |
| **真实操控** | `navigate_to` / `switch_tab` / `navigate_back` | 页面跳转（含 webview 卡栈时的逻辑层直切） |
| | `ui_snapshot` / `tap_element` / `fill_input` | UI 快照枚举可交互元素、真实点击、表单填写 |
| | `scroll_page` / `evaluate_js` | 模拟触底加载、渲染层 JS 执行 |
| **状态篡改** | `get_page_state` / `set_page_data` | 读取页面内部 data、setData 语义篡改（绕前端鉴权） |
| | `get_app_data` / `get_credentials` | globalData 读取、认证凭据三层聚合 |
| **流量测试** | `capture_proxy` / `get_http_captures` | 进程级透明抓包、完整报文下钻 |
| | `http_request` | 直接发包测试后端（自动带凭证/微信指纹头，可切无凭证模式测未授权） |
| | `concurrent_request` / `burst_request` | 竞态测试（栅栏同步，一秒内 30-100 个并发包） |
| | `wx_request` / `replay_api` | 逻辑层上下文重放（加密报文接口的专用通道） |
| | `capture_cloud` / `call_cloud` | 云函数捕获与参数篡改 |
| **测试闭环** | `registry_add` / `registry_log` / `registry_update_state` | 功能点登记、两段式测试留痕、状态推进 |
| | `self_check_evidence` / `verify_evidence_semantics` | 动作↔报文对账自检、AI 语义级证据检验 |
| **报告** | `report_finding` / `generate_report` | 实时漏洞上报、四段式报告生成（验收门把关） |
| **任务管理** | `plan_set` / `plan_update` / `save_notes` | 计划表维护、永不被压缩的会话笔记 |
| | `load_skill` / `release_skill` | 方法论技能按需装卸 |
| | `reconnect_engine` | Frida 重注入自恢复（断连唯一可靠通道） |

## Web 控制台

| 主页 | 对话页 |
|---|---|
| ![主页](docs/img/home.png) | ![对话](docs/img/chat.png) |

| 画板页 | 报告页 |
|---|---|
| ![画板](docs/img/board.png) | ![报告列表](docs/img/report_list.png) |
| ![测试详情](docs/img/board_detail.png) | ![渗透报告](docs/img/report.png) |

### 系统详细介绍请关注博客：https://www.freebuf.com/articles/web/515137.html
## 快速开始

### 1. 安装依赖

需要 Python 3.10+

```bash
pip install -r requirements.txt
```

### 2. 配置微信路径

编辑根目录 `minihunt_config.json`，`wechat_exe`填入微信 PC 版主程序完整路径,`packages_dir`填入微信小程序包路径 

```json
{
  "wechat_exe": "C:\\Program Files\\Tencent\\WeChat\\WeChat.exe",
  "packages_dir": "C:\\Users\\用户名\\AppData\\Roaming\\Tencent\\xwechat\\radium\\users\\微信账号\\applet\\packages"
}
```

### 3. 启动

双击 `启动Minihunt.bat`（需管理员权限）

### 4. 安装抓包证书

双击 `%USERPROFILE%\.mitmproxy\mitmproxy-ca-cert.cer` 安装到「受信任的根证书颁发机构」，重启系统。

### 5. 配置 AI 模型

进入「模型列表」接入ai模型（支持Openai/Anthropic/Ollama）。


### 6. 微信版本更新适配

微信小程序框架（WMPF）会随微信版本不断更新，导致引擎偏移配置失效。系统内置多版本偏移配置自动匹配；若你的微信版本过新无现成配置，使用 `wmpf-offset-extraction/` 提供的提取脚本与逆向方法论，即可自动分析新版框架生成新配置：

```bash

python extract_offsets.py <flue.dll路径> <版本号>

# 例：python extract_offsets.py C:\WeChat\flue.dll 26513
```
温馨提示：测试过程会有图像识别操作，请使用可识图的多模态模型！
## 致谢

- [WMPFDebugger](https://github.com/evi0s/WMPFDebugger) 
- [WMP-pentest-automation](https://github.com/hello-xiaoniao/WMP-pentest-automation) 
- [First](https://github.com/Spade-sec/First) 

## 联系我

- 微信：`hkl1x666`
- 博客：`https://www.freebuf.com/author/hkl1x?type=article`
