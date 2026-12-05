# 07 - 发现/侦察 (Discovery)

> 来源: CRTO I Ch5 (Host Reconnaissance), Ch11 (Domain Reconnaissance), 进攻辅助表/AD.md, MalDev Academy Modules 11-12/33-34, 个人笔记/内网渗透测试*.md

---

## 主机侦察 (Host Reconnaissance)

### 概述

在执行任何后渗透操作前，必须先盘点当前情况。每个操作都带有检测风险，取决于防御者的能力。应枚举:
- 杀毒软件 (AV/EDR)
- Windows 审计策略
- PowerShell 日志记录
- 事件转发配置
- Web 代理设置

### Beacon 进程列表 (ps)

```
beacon> ps

PID   PPID  Name              Arch  Session  User
...   ...   System            ...
...   ...   wininit.exe       ...
...   ...   lsass.exe         ...
...   ...   filebeat.exe      ...
```

- 缩进表示父/子关系
- 中等完整性下无法查看其他用户的进程详情
- 留意: 第三方安全软件、自定义应用程序

### 登录会话 (logonsessions)

```
beacon> logonsessions
```

- 列出当前计算机的登录会话
- 识别可能的高权限域用户目标

### Seatbelt 自动化枚举

```
beacon> execute-assembly C:\Tools\Seatbelt\Seatbelt\bin\Release\Seatbelt.exe -group=system
```

输出类别:
- **AntiVirus**: 已安装的 AV 产品
- **AppLocker**: AppLocker 运行状态
- **AMSI**: AMSI 支持状态
- **DotNet**: .NET 版本
- **InternetSettings**: 代理配置
- **OSInfo**: 主机名、域名、当前用户、管理员状态
- **PowerShell**: PowerShell 日志记录配置
- **TokenPrivilege**: 特权令牌 (SeImpersonate 等)

### 屏幕截图与键盘记录

```
beacon> screenshot          # 用户桌面截图
beacon> printscreen         # PrintWindow 截图
beacon> screencapture       # 截取屏幕
beacon> keylogger           # 启动键盘记录 (作为 job 运行)
beacon> jobkill <JID>       # 停止键盘记录
beacon> clipboard           # 捕获剪贴板文本 (一次性)
```

---

## 域侦察 (Domain Reconnaissance)

### PowerView 命令速查

| 命令 | 用途 |
|------|------|
| `Get-Domain` | 获取域对象 (域名、森林名、DC) |
| `Get-DomainController` | 列出域控制器 |
| `Get-ForestDomain` | 列出森林中所有域 |
| `Get-DomainPolicyData` | 获取域密码策略 |
| `Get-DomainUser` | 枚举域用户 |
| `Get-DomainUser -SPN` | 枚举具有 SPN 的用户 (Kerberoast 候选) |
| `Get-DomainComputer` | 枚举域计算机 |
| `Get-DomainOU` | 枚举组织单位 |
| `Get-DomainGroup` | 枚举域组 |
| `Get-DomainGroupMember` | 获取组成员 |
| `Get-DomainGPO` | 枚举 GPO |
| `Get-DomainGPOLocalGroup` | 查找通过 GPO 修改本地组的配置 |
| `Get-DomainGPOUserLocalGroupMapping` | 自动查找组在哪些计算机有本地管理员权限 |
| `Get-DomainTrust` | 枚举域信任关系 |
| `Find-LocalAdminAccess` | 发现当前用户有本地管理员权限的计算机 |
| `Find-DomainShare` | 搜索域共享 |
| `Find-InterestingDomainShareFile` | 搜索共享中的敏感文件 |

### PowerView 常用示例

```powershell
# 域名和森林信息
Get-Domain

# 域控制器
Get-DomainController | select Name, OSVersion | fl

# 所有域用户 (慎用 - 数据量大)
Get-DomainUser -Properties DisplayName, MemberOf

# 特定用户
Get-DomainUser -Identity jking -Properties DisplayName, MemberOf | fl

# 所有计算机
Get-DomainComputer -Properties DnsHostName | sort -Property DnsHostName

# 管理组成员
Get-DomainGroup | where Name -like "*Admins*" | select SamAccountName

# 域管理员成员
Get-DomainGroupMember -Identity "Domain Admins" | select MemberDistinguishedName

# 本地管理员映射
Get-DomainGPOUserLocalGroupMapping -LocalGroup Administrators | select ObjectName, ComputerName

# 域信任
Get-DomainTrust
```

### SharpHound / BloodHound

```
# 采集数据
beacon> execute-assembly C:\Tools\SharpHound\SharpHound.exe -c All

# BloodHound 常用查询
MATCH (m:Computer) RETURN m                     # 所有计算机
MATCH (m:User) RETURN m                         # 所有用户
MATCH p = (c:Computer)-[:HasSession]->(m:User) RETURN p  # 活跃会话
```

**重点关注**:
- OUTBOUND OBJECT CONTROL 选项卡
- Reachable High Value Targets 选项卡

### ADSearch — 自定义 LDAP 查询

```
# 搜索所有用户
beacon> execute-assembly C:\Tools\ADSearch\ADSearch\bin\Release\ADSearch.exe --search "objectCategory=user"

# 复杂查询: 查找 MS SQL Admins 组成员
beacon> execute-assembly C:\Tools\ADSearch\ADSearch\bin\Release\ADSearch.exe --search "(&(objectCategory=group)(cn=MS SQL Admins))" --attributes cn,member

# JSON 输出
beacon> execute-assembly C:\Tools\ADSearch\ADSearch\bin\Release\ADSearch.exe --search "(&(objectCategory=computer)(msds-allowedtodelegateto=*))" --attributes dnshostname,samaccountname,msds-allowedtodelegateto --json
```

---

## AD 信息收集速查 (from 进攻辅助表)

### 网络枚举
```
# 快速端口扫描 (rustscan)
rustscan -t 4000 --tries 3 --ulimit 5000 -a <target_ip> -- -A -T4 -oA nmap_out

# SMB 枚举
enum4linux-ng -t 10 -A -C -u <user> -p <pass> <target_ip> -oA enum_out

# LDAP 匿名枚举
ldapsearch -v -x -b "DC=domain,DC=com" -H ldap://<target_ip>

# SMB 共享
netexec smb <target_ip> -u <user> -p <pass> --shares
crackmapexec smb <target_ip> -u <user> -p <pass> --shares
```

### 域用户枚举
```powershell
# PowerView 获取所有用户名
Get-NetUser | select cn

# 枚举组
Get-NetGroup | select cn

# 特定组成员
Get-NetGroup "Sales Department" | select member

# 枚举操作系统和主机名
Get-NetComputer | select operatingsystem, dnshostname

# 本地管理员权限检查
Find-LocalAdminAccess

# 域共享
Find-DomainShare

# SPN 用户 (Kerberoast 候选)
Get-NetUser -SPN | select samaccountname, serviceprincipalname

# 用户 ACE (访问控制项)
Get-ObjectAcl -Identity stephanie
```

### 用户/密码/Hash 可用性验证
```
# 密码喷洒
netexec smb <target_ip> -u <user_list> -p 'Password123!' -d <domain> --continue-on-success

# 本地账户
netexec smb <target_ip> -u <user_list> -p 'Password123!' --local-auth --continue-on-success

# Hash 验证
netexec smb <target_ip> -u <user> -H <hash>

# SMB 共享浏览
smbclient //<target_ip>/<share> -U "domain/user"
```

---

## 进程枚举 (MalDev Modules 33-34)

### Module 33 — EnumProcesses

```c
// 使用 PSAPI EnumProcesses
#include <psapi.h>

DWORD pids[1024], cbNeeded;
EnumProcesses(pids, sizeof(pids), &cbNeeded);
DWORD count = cbNeeded / sizeof(DWORD);

for (DWORD i = 0; i < count; i++) {
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pids[i]);
    // 查询进程信息
}
```

### Module 34 — NtQuerySystemInformation

```c
// 使用 NtQuerySystemInformation (SystemProcessInformation)
NTSTATUS status = NtQuerySystemInformation(
    SystemProcessInformation,
    buffer,
    bufferSize,
    &returnLength
);

// 解析 SYSTEM_PROCESS_INFORMATION 结构
// 包含: 进程名, PID, 线程数, 句柄数等
```

- 比 EnumProcesses 提供更丰富的信息
- 需要处理 SYSTEM_PROCESS_INFORMATION 链表
- 可获取: UniqueProcessId, ImageName, NumberOfThreads, HandleCount

---

## Windows 进程与未文档化结构 (MalDev Modules 11-12)

### Module 11 — Windows Processes

关键系统进程:
| 进程 | 说明 |
|------|------|
| System (PID 4) | 内核模式系统线程 |
| smss.exe | Session Manager |
| csrss.exe | Client/Server Runtime Subsystem |
| wininit.exe | Windows 启动初始化 |
| services.exe | 服务控制管理器 |
| lsass.exe | 本地安全认证子系统 |
| svchost.exe | 服务宿主进程 |
| explorer.exe | 用户 Shell |
| winlogon.exe | 登录处理 |

### Module 12 — Undocumented Structures

- **PEB (Process Environment Block)**: 包含进程信息
  - ImageBaseAddress
  - Ldr (包含已加载模块列表)
  - ProcessParameters
  - BeingDebugged 标志
- **TEB (Thread Environment Block)**: 线程信息
  - 通过 GS 段寄存器 (x64)/FS 段寄存器 (x86) 访问
- **_PEB_LDR_DATA**: 模块列表
  - InLoadOrderModuleList
  - InMemoryOrderModuleList
  - InInitializationOrderModuleList

---

## 内网渗透侦察 (from 内网渗透测试*.md)

### 端口扫描技巧

1. 避免高频扫描 - 控制每秒 30 个端口以下
2. 对 445 等敏感端口频率更低
3. .1 和 .254 通常是网关，先扫描判断存活
4. 允许 ICMP 时先用 ICMP 探测存活
5. 使用 Railgun、fscan 或 masscan

### Windows 主机信息收集

```cmd
# 进程信息
tasklist /svc
wmic process get ProcessId,CommandLine

# 网络信息
ipconfig /all
netstat -ano
Netsh winhttp show proxy

# 用户信息
net user
net localgroup administrators
whoami /all
cmdkey /list
klist

# 系统信息
systeminfo
wmic product get name,version,vendor
wmic /namespace:\\root\SecurityCenter2 PATH AntiVirusProduct GET /value

# 登录日志
wevtutil qe security /q:"*[System[(EventID=4624)]]" /f:text

# 可疑文件搜索
dir /s /a /b "C:\Users" | findstr /v /i "\\AppData\\"

# PowerShell 历史
type (Get-PSReadlineOption).HistorySavePath
```

### Linux 信息收集

```bash
# 进程
ps aux
# 网络
netstat -antp
# 登录日志
last
# 用户
cat /etc/passwd
# 历史命令
cat ~/.bash_history
# SSH 已知主机
cat ~/.ssh/known_hosts
# SSH 私钥
ls -alh ~/.ssh/
```

### 数据库信息收集

**MySQL**:
```sql
-- 表结构
SELECT CONCAT(table_schema, '.', table_name), column_name, column_type
FROM information_schema.COLUMNS
WHERE table_schema NOT IN ('mysql','sys','information_schema','performance_schema');

-- 敏感字段搜索
SELECT DISTINCT CONCAT(table_schema, '.', table_name)
FROM information_schema.columns
WHERE (column_name LIKE '%pass%' OR column_name LIKE '%pwd%');
```

**MSSQL**:
```sql
-- 版本
SELECT @@version;
-- 数据库列表
SELECT name FROM sys.databases;
-- 表列表
SELECT * FROM <db>.information_schema.tables;
-- 用户表
SELECT * FROM sys.sysusers;
```

---

## 软件环境枚举

```powershell
# 安装程序
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" | select displayname
Get-ItemProperty "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" | select displayname

# .NET 版本
dir 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'

# IIS 配置 (IIS6)
type c:\windows\system32\inetsrv\MetaBase.xml
# IIS 配置 (IIS7+)
type c:\windows\system32\inetsrv\config\applicationHost.config
c:\windows\system32\inetsrv\appcmd list site
```

### Chrome 浏览器信息

```
# 历史记录 (SQLite 数据库)
%USERPROFILE%\AppData\Local\Google\Chrome\User Data\Default\History

# 书签 (JSON文件)
%USERPROFILE%\AppData\Local\Google\Chrome\User Data\Default\Bookmarks
```

### 微信数据

```cmd
# 列举微信账号及文件
dir /s /b C:\Users\<user>\Documents\"WeChat Files"\ | findstr FileStorage\File

# 图片
dir /s /b C:\Users\<user>\Documents\"WeChat Files"\ | findstr .jpg
```

---

## 检测规避注意事项

1. **域枚举**: 在高完整性/SYSTEM 上下文中执行非必需且可能有害
2. **扫描频率**: 控制端口扫描速率，避免触发 IDS
3. **PowerShell**: 注意 PowerShell 日志记录状态 (ScriptBlock/ScriptBlockLogging)
4. **LDAP 查询**: 大量 LDAP 查询可能被监控
5. **BloodHound/SharpHound**: 采集活动 (特别是 ACL 枚举) 可被检测
6. **网络共享访问**: 枚举共享时注意产生 Net-NTLM 认证流量
