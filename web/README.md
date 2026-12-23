# ProcWatch 控制台与 Agent

## 第一次运行（仅本机）

使用 Python 3.9 以上版本和 SQLite，建议 Python 3.12；TLS 测试还需 OpenSSL。请在新的目录中运行，不要复用已有服务的账号、证书或数据库。下列命令从仓库根目录开始：

```bash
cd web
python3 console_auth.py create-user admin
python3 init_ingest.py
python3 server.py
```

在终端分别输入登录密码和独立的随机上报令牌（至少 32 位 ASCII 字符，不含空格）。服务端只保存令牌摘要，请用密码管理器保管原令牌。浏览器打开 http://127.0.0.1:8000/ 。若端口已占用，先设置 `PROCWATCH_PORT`。服务默认仅监听回环地址。

新数据库会载入四条来源为 demo 的演示事件，其中包含模拟的 connect 记录。验证上报可在另一个终端的 web 目录运行：

```bash
# Bash；仅用于本机测试，令牌不出现在命令历史中
read -rs -p 'Ingest token: ' PROCWATCH_INGEST_TOKEN
export PROCWATCH_INGEST_TOKEN
python3 agent/event_sender.py --host-id rocky-demo agent/sample_event.json
unset PROCWATCH_INGEST_TOKEN
```

该样例不访问实际文件，重复发送同一事件编号会去重。可从审计查询中核对来源和主机。不要将演示记录计入真实采集实验。

## 接入 Rocky Linux

1. 按根目录说明编译两个采集器。将完整工程部署到 Linux 的 `/opt/procwatch`，确保程序、父目录和服务文件由 root 所有，普通用户不可写。服务示例使用专用非特权用户组与用户 `procwatch` 运行资源及演示服务；eBPF Bridge 需要探针权限。
2. 跨主机部署先在服务端使用 `python3 tls_setup.py prepare --ip <管理机内网IPv4>` 准备证书，检查 `python3 tls_setup.py status`。用 `python3 tls_setup.py activate --mode migration` 进入迁移阶段。配置服务端 `PROCWATCH_HOST` 以监听所需接口，重启该实例。迁移期间仍允许 HTTP 上报，防火墙应限制 8000 仅本机，8443 仅允许受信任的采集主机。切勿将控制台直接暴露到公网。
3. 把服务端生成的公有 CA 证书通过可信渠道交给 Rocky，核对指纹，安装到 `/etc/procwatch/procwatch-ca.pem`。不要复制 CA 私钥或服务器私钥。参照 `agent/procwatch.env.example` 在 Rocky 建立 root 专用的 `/etc/procwatch/procwatch.env`（0600），填入实际 HTTPS 地址、主机标识、CA 路径和相同令牌。
4. 审核 `agent/procwatch-agent.service` 与 `agent/procwatch-ebpf.service` 的路径和权限后安装到 systemd，再启动两个服务。资源 Agent 读取 /proc，Bridge 拉起两个采集器并持久化待发队列。可选的 `procwatch-login.service` 只用于回环地址的业务演示，不是管理端登录服务。
5. 运行 `/usr/bin/id` 后核对事件、心跳、资源三种通道的时间和 HTTPS 状态。使用 `sudo python3 /opt/procwatch/web/agent/ebpf_bridge.py --status` 只读检查队列。确认各主机就绪后，在服务端执行 `python3 tls_setup.py activate --mode strict --confirmed-agents-https --host-id <实际主机标识>` 并重启。迁移辅助工具见 `tls_client_bundle.py`、`tls_readdress.py`、`token_rotation.py`。

## 验证与运维

- 在 web 目录运行 `python3 -B -m unittest discover`。测试使用临时文件和本机临时端口，无需真实账号或 Rocky。内核挂载和实际业务负载需在 Linux 另行验证。
- 服务端先运行 `python3 db_backup.py backup`，再运行 `python3 db_backup.py drill --latest` 核验隔离副本。数据库备份不包含账号、证书、令牌或 Rocky 队列。
- Mac 可选首次安装：在未部署的环境执行 `bash install_macos_service.sh`。安装脚本使用当前 Python 生成本机 LaunchAgent，不覆盖已有部署。安装后应在运行目录而非源码目录执行管理命令。
- 管理端可对同类安全告警按 60 秒窗口归并，保留原始事件。进程快照与时间窗内事件的关联只提供排查线索，不能证明因果关系。监控进程在线或队列为零也不代表内核零漏采。
- AI 诊断默认关闭；请勿提交真实配置。部署命令、事件、进程参数、导出报告及备份可能包含敏感数据，应留在受控环境。
