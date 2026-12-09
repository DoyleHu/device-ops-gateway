# 工业嵌入式设备操作网关

已按冻结规格 0.4.8 完成阶段 5 联调验收。先前阶段包含审批入口，以及 0.4.6 的数据目录容量上限、分级回收、重复失败限流，默认轮询间隔 60 秒、默认 `stale_after_seconds` 180 秒；并增加只读操作 `logs-history`（经现有 `read_device` 调用，不增加第六个 MCP 工具），读侧 `exec_failed` 已与第 10.6、15 节对齐。MCP 仍只走 stdio，不为 MCP 监听 TCP/UDP 端口。审批 HTTP 只绑定 `approval_listen`（默认 127.0.0.1）。版本 0.4.8，规格见独立规格仓库中的 0.4.8 文档。阶段 5 真机只读与控制项已于 2026-12-04 验收；「命令发出后停网关，单据应进入 `uncertain`」经用户决定本版暂不验收。仓库内 `config/` 仍只是示例，不得当作生产档案，也不得用于对真机发令。

## 运行要求

- Python 3.11+
- `--config-dir`：必填，当前系统可打开的绝对路径，且在 Agent 工作区与本仓库之外
- `--workspace-root` 或环境变量 `GATEWAY_WORKSPACE_ROOT`：必填，当前系统可打开的绝对路径。未提供则拒绝启动。阶段 3 之前须人工确认传入的根就是该 Agent 的工作区。终端单独拉起以确认 `uncertain` 时使用同一工作区根
- `gateway.yaml` 中的 `data_dir`、以及每个 `identity_file` 与 `control_identity_file`：同样必须是当前系统可打开的绝对路径，且在工作区与仓库之外
- 仓库内 `config/` 只是示例，进程不从工作区读配置，也不向工作区写运行数据。密钥不进仓库，不进 `gateway.yaml`，不进 MCP 的 stdout/stderr，不进 HTTP 响应

## 启动方式

- `--validate-config`：只加载并校验配置，不拿锁、不写 `data_dir`、不发起网络连接
- 默认入口（不加 `--service`、不加 `--validate-config`）：进入 `serve()`，拿锁后打开数据库与审计，启动轮询、审批 HTTP，并在 `data_dir/gateway.sock` 上接受转接。终端单独启动时审批页保持可用；非终端时在 stdio 上提供 MCP 工具，并按管道或空设备的 EOF 收尾。此模式会对已启用设备发起 SSH
- `--service`：服务模式。必须显式指定。不靠标准输入保活，不在自己的 stdin/stdout 上提供 MCP。stdin 为管道、空设备或已关闭时，没有进行中的控制单也不退出；只在 SIGINT/SIGTERM 或停止服务时收尾。适合由用户服务启动的常驻网关
- `python -m gateway.mcp_forward`：短命转接进程。同样必填 `--config-dir` 与工作区根。只连接 `data_dir/gateway.sock`，不获取 `gateway.lock`，不打开审批入口，不开始轮询。常驻或完整网关未运行时向 stderr 打印「常驻网关未运行」并以非零状态退出，不会悄悄启动完整网关。对 AI 仍只提供 MCP stdio
- 命令行 `pending` / `approve` / `reject` / `ack` 自己读令牌文件，令牌不出现在参数里

示例：

```bash
python -m gateway --config-dir /绝对路径/config --workspace-root /绝对路径/agent工作区 --validate-config
python -m gateway --config-dir /绝对路径/config --workspace-root /绝对路径/agent工作区 --service
python -m gateway.mcp_forward --config-dir /绝对路径/config --workspace-root /绝对路径/agent工作区
python -m gateway --config-dir /绝对路径/config --workspace-root /绝对路径/agent工作区
```

也可使用 `GATEWAY_WORKSPACE_ROOT`；启动参数优先。

用户服务单元文件模板见 `deploy/device-ops-gateway.service`。WorkingDirectory 与 ExecStart 必须是工作区之外的绝对路径，不要在单元文件里写密钥或令牌。`--workspace-root` 必须换成这台机器上真实的 Agent 工作区根。

## 主机指纹

规格没有规定主机指纹的登记命令名，本仓库也不发明登记命令。生产档案中的主机指纹由人把手写入 `devices.yaml` 的 `host_key_fingerprint`。

## 测试

使用仓库虚拟环境，只用临时目录和 127.0.0.1 假 SSH，不使用真实设备或真实密钥：

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest --tb=short
```

持续集成见 `.github/workflows/test.yml`。

## 调用方日志存档（非网关工具）

支持侧取 `logs-history` / `status-history` 后落盘、与模型摘录分离的脚本见 `scripts/`（说明含 L1/L2 约定）。不新增 MCP 工具，不改网关返回格式。
