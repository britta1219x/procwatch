# ProcWatch：基于 eBPF 的 Linux 主机行为监控与安全审计平台

本分支整合 Linux 采集器、Python Agent 和 Web 控制台。既可单独运行两个终端工具，也可接入管理端核查原始事件、处理告警、预览规则和查看资源变化。

```text
Linux → execve / openat → eBPF → Ring Buffer → C 用户态程序
                                                ├─ 默认：终端表格
                                                └─ --json → Bridge → SQLite 待发队列 ┐
Linux /proc → 资源 Agent ──────────────────────────────────────────────────────────┤
                                                                                  ↓
                                                  管理端接收 → SQLite → Web 控制台
```

- [控制台、Agent 与部署说明](web/README.md)：首次安装、样例验证、HTTPS、备份与测试。
- [内核和用户态采集](src/)：`make` 构建，`make test` 在不挂载探针时验证路径规则。
- [采集服务](web/agent/)：Bridge 用 `--json` 启动本分支的两个二进制文件。不要混用只输出终端表格的旧版采集器。
- [看板](web/static/)：资源趋势、进程快照、事件和审计检索、告警处置及规则预览。AI 接口默认关闭。
- 范围：只采集两种系统调用的**入口请求**，不证明执行成功或读到文件内容。没有 `connect` 内核探针。示例数据和管理端的外连规则不等于实际网络采集。
- 区分两层规则：内核路径筛选是静态的，管理端只能匹配已接收的事件，无法补采已被过滤的请求。

## 单独运行采集器

![Linux](https://img.shields.io/badge/platform-Linux-FCC624?logo=linux&logoColor=black)
![eBPF](https://img.shields.io/badge/eBPF-CO--RE-5C2D91)
![C](https://img.shields.io/badge/language-C-A8B9CC?logo=c&logoColor=black)
![libbpf](https://img.shields.io/badge/userspace-libbpf-2F74C0)

基于 eBPF、libbpf 与 CO-RE 的轻量级 Linux 进程行为监控工具。项目从内核 tracepoint 采集程序执行与敏感文件打开请求，通过 Ring Buffer 实时传递给用户态程序，适合用于主机安全审计学习和异常行为排查。

## 架构

```mermaid
flowchart LR
    A[Linux 应用进程] -->|execve / openat| B[Kernel tracepoint]
    B --> C[eBPF 程序]
    C -->|过滤与结构化| D[(Ring Buffer)]
    D --> E[libbpf 用户态程序]
    E --> F[终端实时输出]
```

## 功能

| 模块 | 监控点 | 输出字段 | 用途 |
| --- | --- | --- | --- |
| `procwatch_execve` | `sys_enter_execve` | 时间、PID、PPID、UID、进程名、执行路径 | 查看程序执行请求及父进程号 |
| `procwatch_openat` | `sys_enter_openat` | 告警类型、时间、PID、UID、进程名、访问路径 | 审计 `/etc/passwd`、`/etc/shadow`、`/etc/sudoers` 与 `.ssh/` 路径访问 |

## 技术实现

- 使用 tracepoint 挂载 eBPF 程序，避免修改业务进程。
- 使用 BTF 与 CO-RE 读取内核结构，降低对目标主机内核头文件的依赖。
- 使用 256 KiB Ring Buffer 在内核态与用户态之间异步传递事件。
- 记录用户路径读取失败和 Ring Buffer 预留失败次数；退出监控时在标准错误输出打印计数。
- 使用 bpftool 自动生成 BPF Skeleton，由 libbpf 完成程序加载、挂载和资源释放。

## 环境要求

- Linux 内核 5.8 或更高版本，并提供 `/sys/kernel/btf/vmlinux`
- x86_64（默认）或 arm64；其他架构可通过 `BPF_ARCH` 指定
- clang/LLVM、bpftool、gcc、make
- libbpf、libelf、zlib 开发包
- root 权限或等价的 BPF 能力集

以 Ubuntu/Debian 为例：

```bash
sudo apt update
sudo apt install -y clang llvm bpftool gcc make libbpf-dev libelf-dev zlib1g-dev
```

以 Rocky Linux/Fedora 为例：

```bash
sudo dnf install -y clang llvm bpftool gcc make libbpf-devel elfutils-libelf-devel zlib-devel
```

## 编译与运行

```bash
git clone --branch codex/procwatch-platform https://github.com/britta1219x/procwatch.git
cd procwatch

# 检查编译工具与内核 BTF，随后生成 vmlinux.h、BPF Skeleton 和可执行文件
make

# 不依赖内核 BTF 的路径规则单元测试
make test

# 程序执行请求监控
sudo ./procwatch_execve

# 敏感文件访问监控
sudo ./procwatch_openat
```

arm64 主机可使用：

```bash
make BPF_ARCH=arm64
```

## 示例输出

`procwatch_execve`：

```text
TIME     PID     PPID    UID   COMM             FILENAME
16:58:43 35468   35445   1000  bash             /usr/bin/su
16:58:44 35481   35468   0     su               /bin/bash
16:58:47 35514   35481   0     bash             /usr/bin/ls
```

`procwatch_openat`：

```text
ALERT     TIME     PID     UID   COMM             PATH
[PASSWD ] 17:02:01 35578   0     cat              /etc/passwd
[SHADOW ] 17:02:12 35579   0     cat              /etc/shadow
```

## 项目结构

```text
procwatch/
├── src/
│   ├── execve_monitor.bpf.c    # 进程创建事件采集
│   ├── execve_monitor.c        # execve 用户态读取程序
│   ├── openat_monitor.bpf.c    # 敏感路径过滤与事件采集
│   └── openat_monitor.c        # openat 用户态读取程序
├── include/                    # libbpf 相关头文件；构建时生成 vmlinux.h 与 Skeleton
├── Makefile
└── README.md
```

## 如何验证

在一个终端启动监控，在另一个终端执行测试命令：

```bash
# 触发 execve 事件
/usr/bin/id

# 触发敏感文件访问事件
head -n 1 /etc/passwd
```

按 `Ctrl+C` 可安全退出监控程序。

退出时程序会打印 `path read failures` 与 `ring buffer reserve failures`。后者只统计尝试提交事件时因预留失败而丢弃的次数；它不是完整的系统调用丢失率。两个监控程序各有独立计数。

路径规则测试覆盖 `/etc/passwd`、`/etc/shadow`、`/etc/sudoers` 和包含 `/.ssh/` 的命中路径，以及备份文件名、相对路径、普通路径等反例。`/etc/sudoers.bak` 不会再被当作 `/etc/sudoers`。

## 支持范围与已知限制

- 当前监控 `execve` 与 `openat` tracepoint，不覆盖 `execveat`、`openat2` 等其他入口。
- 敏感路径规则在 eBPF 程序中静态定义，暂不支持运行时配置与白名单。
- 默认输出终端表格；加 `--json` 输出逐行 JSON，统计仍写入标准错误。持久化与告警需要单独配置 Bridge 和管理端。
- 路径长度上限为 256 字节；超长路径可能被截断。
- CO-RE 依赖目标内核 BTF；不提供 BTF 的旧内核需要额外适配。
- 当前项目用于学习与审计辅助，不替代完整的 EDR、审计或入侵检测系统。

## 后续计划

- [ ] 增加白名单和可配置路径规则
- [x] JSON Lines 输出、用户态队列和管理端 SQLite 存储
- [ ] 增加事件速率、消费延迟与端到端丢失率统计
- [ ] 补充自动化构建与多内核兼容性测试

