# 红队知识库 Skill

融合 **CRTO I/II**（Zero Point Security）、**MalDev Academy 2024** 与 **个人实战笔记** 的结构化红队技术体系。

## 快速开始

当你在对话中提到红队相关技术时，Skill 自动加载。你也可以手动指定加载范围：

```
加载完整 skill → 我自动按需选择 reference
```

或者直接说你想看的内容，比如：
- "域渗透中 ADCS 怎么打"
- "进程注入有哪些技术，对比一下"
- "Cobalt Strike 怎么配重定向器"
- "Mimikatz 常用命令有哪些"

## 内容结构

```
SKILL.md                      主索引（触发条件 + 分类导航）
references/
├── 00-master-index.md          A-Z 关键词索引（200+ 条）
├── 01-initial-access.md        初始入侵
├── 02-execution.md             代码执行与进程注入
├── 03-persistence.md           持久化
├── 04-privilege-escalation.md  权限提升
├── 05-defense-evasion.md       防御规避
├── 06-credential-access.md     凭证访问
├── 07-discovery.md             信息收集与侦察
├── 08-lateral-movement.md      横向移动
├── 09-collection-exfil.md      数据收集与渗出
├── 10-c2-infrastructure.md     C2 基础设施
├── 11-domain-dominance.md      域统治
├── 12-malware-development.md   恶意软件开发
├── 13-tool-reference.md        工具参考手册
└── 14-quick-reference.md       速查表
```

## 资料来源

| 来源 | 说明 | 规模 |
|---|---|---|
| CRTO I | Zero Point Security — Cobalt Strike 红队操作 | 29 章，160 截图 |
| CRTO II / CRTL | Zero Point Security — 高级 OPSEC 与 EDR 规避 | 8 章，76 节 |
| MalDev Academy 2024 | Windows 恶意软件开发全栈 | 92 主模块 + 32 更新模块 |
| 个人笔记 | 渗透测试、内网渗透、工具使用、速查表 | 22 个文件 |
| 进攻辅助表 | AD / Linux / Windows / Web 速查 | 4 个文件 |

## 覆盖技术栈

| 阶段 | 核心技术 |
|---|---|
| 初始入侵 | 钓鱼、VBA宏、远程模板、HTML走私、Web漏洞、密码喷洒 |
| 代码执行 | DLL/Shellcode注入、APC注入、线程劫持、映射注入、函数踩踏、PPID伪造 |
| 持久化 | 计划任务、注册表、WMI事件订阅、COM劫持、Beacon持久化 |
| 权限提升 | UAC绕过、Potato系列、Token操作、Linux SUID/Sudo/Capabilities |
| 防御规避 | ASR绕过、WDAC绕过、AMSI/ETW绕过、IAT隐藏、API Hashing、反调试、反虚拟机 |
| 凭证访问 | LSASS转储、DPAPI解密、Kerberos票据、DCSync、Mimikatz |
| 信息收集 | PowerView/SharpHound/BloodHound、进程枚举、端口扫描 |
| 横向移动 | PsExec/WMI/WinRM、Pass-the-Hash、SOCKS代理、SSH隧道、SQL攻击 |
| C2基础设施 | Cobalt Strike、Sliver、Apache重定向、CDN域前置、External C2 |
| 域统治 | DCSync、Golden/Silver Ticket、ADCS攻击、跨域信任、LAPS、SCCM |
| 恶意开发 | Win32 API、PE格式、Syscall/Hell's Gate/HellsHall、NTDLL Unhooking、载荷加密 |
| 渗出 | HTTP/DNS隧道、分段传输、痕迹清除 |

## 维护

更新内容时直接在 `references/` 目录下编辑对应文件。保持结构一致：
- h2 主标题
- h3 子标题
- 代码块用 \`\`\`
- 技术术语保留英文
