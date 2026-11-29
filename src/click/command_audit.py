"""体检与加固命令行工具的整棵命令树。

:func:`audit_command` 把 ``Command`` / ``Group`` 树摊平成节点清单，
并标出「危险但缺少确认开关」的命令与隐藏选项；
:func:`harden` 就地给这些危险命令补上 ``--yes`` 确认旗标。

模块只读取和追加命令自身的参数，不改变 ``Command`` / ``Group`` 的既有行为。
"""

from __future__ import annotations

import typing as t
from collections import Counter

from .core import Command
from .core import Context
from .core import Group
from .core import Option

if t.TYPE_CHECKING:  # pragma: no cover
    from .core import Parameter

__all__ = ["audit_command", "harden"]

#: 名称含这些片段的命令视为危险操作。
DANGEROUS_KEYWORDS: tuple[str, ...] = ("drop", "delete", "purge", "rm")

#: 视为确认开关的选项名。
CONFIRM_NAMES: frozenset[str] = frozenset({"yes", "force"})


def _walk(
    cmd: Command,
    path: str,
    depth: int,
    nodes: list[dict[str, t.Any]],
    findings: list[dict[str, str]],
) -> None:
    """深度优先遍历命令树，填充 ``nodes`` 与 ``findings``。"""
    params: list[Parameter] = list(cmd.params)
    names = sorted(p.name for p in params if p.name)
    nodes.append(
        {
            "path": path,
            "depth": depth,
            "params": names,
            "is_group": isinstance(cmd, Group),
        }
    )

    for param in params:
        if isinstance(param, Option) and param.hidden:
            findings.append(
                {
                    "code": "hidden_option",
                    "path": path,
                    "detail": f"隐藏选项：{'/'.join(param.opts)}",
                }
            )

    command_name = path.rsplit(" ", 1)[-1].lower()
    if any(keyword in command_name for keyword in DANGEROUS_KEYWORDS):
        if not _has_confirm(params):
            findings.append(
                {
                    "code": "dangerous_without_confirm",
                    "path": path,
                    "detail": (
                        f"命令“{command_name}”疑似危险操作，"
                        "但参数中没有 --yes 或 --force 确认开关"
                    ),
                }
            )

    if not isinstance(cmd, Group):
        return

    ctx = Context(cmd)
    for name in cmd.list_commands(ctx):
        sub = cmd.get_command(ctx, name)
        if sub is not None:
            _walk(sub, f"{path} {name}", depth + 1, nodes, findings)


def _has_confirm(params: list[Parameter]) -> bool:
    """参数里是否存在 ``--yes`` / ``--force`` 确认开关。"""
    for param in params:
        if isinstance(param, Option):
            if param.name in CONFIRM_NAMES:
                return True
            if any(opt in ("--yes", "--force") for opt in param.opts):
                return True
    return False


def audit_command(cli: Command) -> dict[str, t.Any]:
    """摊平 ``cli`` 命令树并报告危险命令与隐藏选项。

    :param cli: 待体检的命令；只能是 :class:`~click.Command` 实例。
    :return: ``{"nodes": [...], "findings": [...], "stats": {...}}``。
    :raises TypeError: 传入的不是 :class:`~click.Command`。
    """
    if not isinstance(cli, Command):
        raise TypeError(
            f"需要 click.Command 实例，收到 {type(cli).__name__}"
        )

    nodes: list[dict[str, t.Any]] = []
    findings: list[dict[str, str]] = []
    _walk(cli, cli.name or "", 0, nodes, findings)

    nodes.sort(key=lambda node: node["path"])
    findings.sort(key=lambda item: (item["path"], item["code"]))

    by_code = Counter(item["code"] for item in findings)
    stats = {
        "nodes": len(nodes),
        "max_depth": max((node["depth"] for node in nodes), default=0),
        "findings": len(findings),
        "by_code": dict(by_code),
    }
    return {"nodes": nodes, "findings": findings, "stats": stats}


def harden(cli: Command) -> Command:
    """给所有 ``dangerous_without_confirm`` 命令原地补上 ``--yes`` 旗标。

    旗标为必填，未带 ``--yes`` 调用会以非零退出码失败；它不暴露给回调，
    因此不会改变既有回调签名。``hidden_option`` 等其它发现保持不变。

    :param cli: 待加固的命令树。
    :return: 同一个 ``cli`` 对象。
    :raises TypeError: 传入的不是 :class:`~click.Command`。
    """
    if not isinstance(cli, Command):
        raise TypeError(
            f"需要 click.Command 实例，收到 {type(cli).__name__}"
        )

    _harden_walk(cli)
    return cli


def _harden_walk(cmd: Command) -> None:
    command_name = (cmd.name or "").lower()
    if any(keyword in command_name for keyword in DANGEROUS_KEYWORDS) and (
        not _has_confirm(cmd.params)
    ):
        cmd.params.append(
            Option(
                ["--yes"],
                is_flag=True,
                required=True,
                expose_value=False,
                help="确认执行该危险操作",
            )
        )

    if not isinstance(cmd, Group):
        return

    ctx = Context(cmd)
    for name in cmd.list_commands(ctx):
        sub = cmd.get_command(ctx, name)
        if sub is not None:
            _harden_walk(sub)
