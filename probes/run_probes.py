#!/usr/bin/env python3
"""验收探针：click.command_audit.audit_command"""
import sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
RESULTS = []
def check(name):
    def deco(fn):
        RESULTS.append((name, fn)); return fn
    return deco

def build_cli():
    import click
    @click.group()
    def cli():
        """root"""
    @cli.command("delete")
    def delete_cmd():
        """删除全部数据"""
    @cli.command("drop")
    @click.option("--force", is_flag=True)
    def drop_cmd(force):
        """drop table"""
    @cli.command("purge")
    @click.option("--yes", is_flag=True)
    def purge_cmd(yes):
        """purge cache"""
    @cli.command("list")
    @click.option("--all", "all_", is_flag=True, hidden=True)
    def list_cmd(all_):
        """list items"""
    @cli.group("admin")
    def admin():
        """admin"""
    @admin.command("rm")
    def rm_cmd():
        """rm user"""
    return cli

@check("返回三段结构")
def c1():
    from click.command_audit import audit_command
    out = audit_command(build_cli())
    assert set(out) == {"nodes", "findings", "stats"}, out.keys()

@check("nodes 摊平与排序")
def c2():
    from click.command_audit import audit_command
    out = audit_command(build_cli())
    rows = out["nodes"]
    assert all(set(r) == {"path", "depth", "params", "is_group"} for r in rows)
    assert [r["path"] for r in rows] == sorted(r["path"] for r in rows), [r["path"] for r in rows]
    assert any(r["path"] == "cli admin rm" and r["depth"] == 2 for r in rows)
    root = [r for r in rows if r["depth"] == 0][0]
    assert root["is_group"] is True

@check("危险命令与隐藏选项")
def c3():
    from click.command_audit import audit_command
    out = audit_command(build_cli())
    codes = {f["code"] for f in out["findings"]}
    assert "dangerous_without_confirm" in codes and "hidden_option" in codes, codes
    paths = {f["path"] for f in out["findings"] if f["code"] == "dangerous_without_confirm"}
    assert "cli delete" in paths and "cli admin rm" in paths, paths
    assert "cli drop" not in paths and "cli purge" not in paths
    assert all({"code", "path", "detail"} <= set(f) for f in out["findings"])

@check("stats 自洽")
def c4():
    from click.command_audit import audit_command
    out = audit_command(build_cli()); st = out["stats"]
    assert set(st) >= {"nodes", "max_depth", "findings", "by_code"}
    assert st["nodes"] == len(out["nodes"])
    assert st["max_depth"] == max(r["depth"] for r in out["nodes"])
    assert sum(st["by_code"].values()) == len(out["findings"])

@check("单命令与类型校验")
def c5():
    import click
    from click.command_audit import audit_command
    @click.command()
    def solo():
        """solo"""
    out = audit_command(solo)
    assert out["stats"]["max_depth"] == 0 and out["stats"]["nodes"] == 1
    try:
        audit_command(object())
    except TypeError:
        pass
    else:
        raise AssertionError("非 Command 未抛 TypeError")

@check("幂等且 100 命令 0.3 秒内")
def c6():
    import click
    from click.command_audit import audit_command
    assert audit_command(build_cli()) == audit_command(build_cli())
    @click.group()
    def big():
        """big"""
    for i in range(100):
        big.command(f"c{i}")(lambda: None)
    t = time.time(); audit_command(big); dt = time.time() - t
    assert dt < 0.3, dt

@check("自动加固补 --yes 并消除危险缺口")
def c7():
    from click.command_audit import audit_command, harden
    cli = build_cli()
    before = audit_command(cli)["findings"]
    assert any(f["code"] == "dangerous_without_confirm" for f in before)
    out = harden(cli)
    assert out is cli
    after = audit_command(cli)["findings"]
    assert not any(f["code"] == "dangerous_without_confirm" for f in after), after
    assert any(f["code"] == "hidden_option" for f in after)
    delete = cli.commands["delete"]
    assert "yes" in {p.name for p in delete.params}

@check("加固后真能拦住无确认调用")
def c8():
    from click.testing import CliRunner
    from click.command_audit import harden
    cli = harden(build_cli())
    r1 = CliRunner().invoke(cli, ["delete"])
    assert r1.exit_code != 0, r1.output
    assert "--yes" in r1.output, r1.output
    r2 = CliRunner().invoke(cli, ["delete", "--yes"])
    assert r2.exit_code == 0, r2.output

def main():
    ok = 0
    for name, fn in RESULTS:
        try:
            fn(); print(f"  PASS  {name}"); ok += 1
        except Exception as e:
            print(f"  FAIL  {name}: {type(e).__name__}: {e}")
    print(f"\n探针结果：{ok}/{len(RESULTS)}")
    return 0 if ok == len(RESULTS) else 1
if __name__ == "__main__":
    sys.exit(main())
