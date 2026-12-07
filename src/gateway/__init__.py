"""工业嵌入式设备操作网关。

已实现到阶段 4：审批入口（HTTP 环回页面与 CLI），并纳入 0.4.8 只读 logs-history 与读侧 exec_failed。模型没有 apply 能力。阶段 5 与设备侧硬门槛未做。
MCP 仍只走 stdio，不为 MCP 监听端口。审批 HTTP 只绑定 approval_listen。
默认入口 serve() 会启动轮询、审批入口，并对已配置设备发起 SSH。
``--validate-config`` 只校验配置，不拿锁、不写运行数据、不发起网络连接。
"""

__version__ = "0.4.8"
