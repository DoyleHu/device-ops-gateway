"""配置、启动与运行时错误。"""


class ConfigError(Exception):
    """配置不合法，进程必须拒绝启动。

    错误信息不得包含密钥内容、审批令牌或设备命令输出。
    """


class InstanceLockHeld(Exception):
    """单实例锁被占用。stderr 只打印对方 pid，不含令牌和设备输出。"""

    def __init__(self, pid: int | None) -> None:
        self.pid = pid
        if pid is None:
            super().__init__("网关已在运行，但无法读取对方 pid")
        else:
            super().__init__(f"网关已在运行，pid={pid}")


class AuditError(Exception):
    """审计链在启动时不可恢复，或校验失败。"""


class VerifyResult:
    """audit verify 的结果。"""

    def __init__(self, ok: bool, message: str = "", *, incomplete_tail: bool = False) -> None:
        self.ok = ok
        self.message = message
        self.incomplete_tail = incomplete_tail
