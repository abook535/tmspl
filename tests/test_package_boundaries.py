"""TMSPL must stand alone: it never imports Stratigate's gateway, and it
needs nothing beyond pydantic and pyyaml."""

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "tmspl"

GATEWAY_MODULES = {
    "admin", "adminlog", "app", "authn", "build", "cpclient", "ctl",
    "dispatcher", "enrollment", "gate", "gateway", "health", "inject",
    "linkage", "profiles", "router", "sandbox", "sandbox_host", "server",
    "surface", "upstreams", "watch", "sgctl",
}
ALLOWED = {"pydantic", "yaml", "tmspl"}


def _imports(path: Path) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            found |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module.split(".")[0])
    return found


def test_nothing_in_the_package_imports_the_gateway():
    offenders = {p.name: sorted(_imports(p) & GATEWAY_MODULES)
                 for p in SRC.glob("*.py") if _imports(p) & GATEWAY_MODULES}
    assert not offenders, offenders


def test_the_package_needs_only_pydantic_and_pyyaml():
    """Every module imports with pydantic and pyyaml alone. (A clean install
    once failed on every gated call because the engine imported a module that
    needed another library.)"""
    import sys
    stdlib = set(sys.stdlib_module_names)
    for path in SRC.glob("*.py"):
        extra = _imports(path) - stdlib - ALLOWED
        assert not extra, f"{path.name} imports {sorted(extra)}"


def test_a_gated_call_runs_in_a_fresh_interpreter():
    """The real thing, not a reading of the source: a fresh interpreter with
    only the declared dependencies runs a session and a gated call."""
    import subprocess
    import sys
    import textwrap
    program = textwrap.dedent("""
        import asyncio

        from tmspl.gate import CallContext, Gate, succeeded
        from tmspl.load import parse_policy_text

        policy, _ = parse_policy_text(
            "classification: {default: gated}\\n"
            "patterns:\\n  - {name: p, steps: [{name: s, tools: [t__a]}]}\\n")
        gate = Gate(policy, tools=["t__a"])
        sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
        eid = gate.start_pattern(sid, "p", "r")["execution_id"]

        async def main():
            begun = gate.begin_call("t__a", {}, CallContext(eid, "r"))
            done = await gate.finish_call(begun, succeeded({"ok": True}))
            assert done.refusal is None and done.result == {"ok": True}
        asyncio.run(main())
        print("ran")
    """)
    done = subprocess.run([sys.executable, "-c", program], capture_output=True,
                          text=True, cwd=SRC.parent)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "ran"
