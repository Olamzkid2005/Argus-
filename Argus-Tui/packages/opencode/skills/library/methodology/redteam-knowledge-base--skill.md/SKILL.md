---
name: china-redteam-knowledge
description: "红队知识库：覆盖初始入侵、进程注入、持久化、提权、凭证窃取、域渗透、C2基础设施、EDR规避、恶意软件开发的完整红队技术体系。"
version: 1.0.0
author: clay64
tags:
  - red-team
  - penetration-testing
  - cobalt-strike
  - active-directory
  - privilege-escalation
  - lateral-movement
  - defense-evasion
  - edr-bypass
  - malware-development
  - process-injection
  - syscall
  - kerberos
  - credential-theft
  - c2-infrastructure
  - domain-dominance
  - initial-access
  - persistence
  - discovery
  - exfiltration
  - windows-internals
  - pe-format
  - api-hooking
  - anti-analysis
  - 红队
  - 渗透测试
  - 内网渗透
  - 域渗透
  - 免杀
related_skills:
  - flowscan3-module-authoring
  - wordpress-security-testing
---

# 红队知识库

> 放弃之前，先谷歌一下如何解决这个问题。

融合以下资料来源的结构化红队知识体系：

- **CRTO I** (Zero Point Security) — Cobalt Strike 红队操作
- **CRTO II / CRTL** (Zero Point Security) — 高级 OPSEC 与 EDR 规避
- **MalDev Academy 2024** — Windows 恶意软件开发全栈
- **个人笔记** — 渗透测试、内网渗透、工具使用、速查表

## 使用方式

当用户提问涉及红队技术时，根据问题主题加载对应的 reference 文件：

```
skill_view(name='china-redteam-knowledge', file_path='references/XX-name.md')
```

## 分类导航

| 阶段 | Reference 文件 | 关键词 |
|---|---|---|
| 初始入侵 | `01-initial-access.md` | 钓鱼、Web攻击、外网打点、初始突破、信息收集 |
| 代码执行 | `02-execution.md` | 进程注入、DLL注入、Shellcode、APC、线程劫持、映射注入 |
| 持久化 | `03-persistence.md` | 计划任务、服务、注册表、WMI、COM劫持 |
| 权限提升 | `04-privilege-escalation.md` | 提权、UAC绕过、内核漏洞、Potato系列、Linux提权 |
| 防御规避 | `05-defense-evasion.md` | ASR绕过、WDAC、AppLocker、AMSI、ETW、IAT隐藏、API Hashing |
| 凭证访问 | `06-credential-access.md` | mimikatz、LSASS、DPAPI、Kerberos、DCSync、SAM |
| 信息收集 | `07-discovery.md` | 域侦察、BloodHound、PowerView、进程枚举、端口扫描 |
| 横向移动 | `08-lateral-movement.md` | PsExec、WMI、WinRM、RDP、Pass-the-Hash、Pivoting |
| 数据渗出 | `09-collection-exfil.md` | 文件搜索、打包、DNS隧道、HTTP渗出 |
| C2基础设施 | `10-c2-infrastructure.md` | Cobalt Strike、Sliver、重定向器、CDN、域前置 |
| 域统治 | `11-domain-dominance.md` | DCSync、域信任、跨域攻击、LAPS、ADCS、组策略 |
| 恶意开发 | `12-malware-development.md` | Win32 API、PE格式、Syscall、EDR Unhooking、反分析、加密混淆 |
| 工具速查 | `13-tool-reference.md` | MSF、CS、Sliver、Frida、Yakit、环境搭建 |
| 速查表 | `14-quick-reference.md` | AD/Linux/Windows/Web 命令速查 |

## 完整关键词索引

见 `references/00-master-index.md`
