"""网关进程入口。

默认进入运行循环（拿锁、打开数据目录、审计、轮询，绑定审批 HTTP，创建转发套接字；非终端且非服务模式时提供 MCP 工具）。
``--validate-config`` 只加载并校验配置，不拿锁、不写 data_dir、不发起网络连接。
``audit verify`` 按第 14 节检查审计链，只读，不拿锁。
``pending`` / ``approve`` / ``reject`` / ``ack`` 为审批命令行入口，自己读令牌文件，令牌不出现在参数里。
"""

from __future__ import annotations

import argparse
import sys

from gateway.catalog import load_config
from gateway.errors import ConfigError
from gateway.paths import configure_workspace_root


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="device-ops-gateway",
        description="工业嵌入式设备操作网关。AI 入口仅 MCP stdio，不为 MCP 监听网络端口。",
    )
    parser.add_argument(
        "--config-dir",
        required=True,
        help="配置目录的绝对路径，必须在工作区之外。gateway.yaml 里不得再写 config_dir。",
    )
    parser.add_argument(
        "--workspace-root",
        default=None,
        help=(
            "必填的 Agent 工作区根，必须是当前系统可打开的绝对路径。"
            "--config-dir、data_dir、identity_file 落在该根或仓库之下则拒绝启动。"
            "也可使用环境变量 GATEWAY_WORKSPACE_ROOT；启动参数优先。"
            "未提供启动参数或环境变量则拒绝启动。"
        ),
    )
    parser.add_argument(
        "--validate-config",
        action="store_true",
        help="只校验配置后退出，不拿单实例锁，不写运行数据，不发起网络连接。",
    )
    parser.add_argument(
        "--service",
        action="store_true",
        help=(
            "以服务模式启动完整网关：不靠标准输入保活，不在 stdin/stdout 上提供 MCP。"
            "只在 SIGINT/SIGTERM 或停止服务时收尾。必须显式指定，不能靠空设备 stdin 进入。"
        ),
    )
    sub = parser.add_subparsers(dest="command")
    audit = sub.add_parser("audit", help="审计命令")
    audit_sub = audit.add_subparsers(dest="audit_command")
    audit_sub.add_parser("verify", help="按第 14 节检查审计链")
    pending = sub.add_parser("pending", help="列出未结束控制单")
    pending.add_argument("--watch", action="store_true", help="新待审或进入 uncertain 时打印并响铃")
    approve = sub.add_parser("approve", help="批准一张待审单")
    approve.add_argument("request_id")
    approve.add_argument("--by", required=True, help="操作员名字")
    reject = sub.add_parser("reject", help="拒绝一张待审单")
    reject.add_argument("request_id")
    reject.add_argument("--by", required=True, help="操作员名字")
    ack = sub.add_parser("ack", help="确认一张 uncertain 单据")
    ack.add_argument("request_id")
    ack.add_argument("--by", required=True, help="操作员名字")
    ack.add_argument("--note", default=None, help="回读失败时必填的说明")
    return parser


def _setup_workspace(args: argparse.Namespace) -> None:
    configure_workspace_root(args.workspace_root, use_env=True)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse 在缺少 --config-dir 时以 2 退出；统一视为启动失败。
        code = exc.code
        return int(code) if isinstance(code, int) else 1

    try:
        _setup_workspace(args)
        if args.validate_config or args.command is None:
            # 校验配置。未给 --validate-config 且没有子命令时进入 serve。
            loaded = load_config(args.config_dir)
        else:
            loaded = load_config(args.config_dir)
    except ConfigError as exc:
        # stderr 只写启动失败原因，不含令牌、密钥内容和设备输出。
        print(str(exc), file=sys.stderr)
        return 1

    if args.validate_config:
        return 0

    if args.command == "audit" and getattr(args, "audit_command", None) == "verify":
        from gateway.audit import verify_audit

        try:
            result = verify_audit(loaded)
        except Exception as exc:  # noqa: BLE001 — 校验失败统一非零退出，不把内部细节泄漏到敏感字段
            print(str(exc), file=sys.stderr)
            return 1
        if not result.ok:
            print(result.message, file=sys.stderr)
            return 1
        return 0

    if args.command in {"pending", "approve", "reject", "ack"}:
        from gateway.approve_cli import run as run_approve_cli

        return run_approve_cli(loaded, args)

    if args.command is None:
        from gateway.runtime import serve

        return serve(loaded, service=bool(args.service))

    print("未知命令", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
