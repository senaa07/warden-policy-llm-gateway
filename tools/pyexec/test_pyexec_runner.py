import base64
import importlib.util
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest

spec = importlib.util.spec_from_file_location("pyexec_runner", Path(__file__).parent / "runner.py")
assert spec is not None and spec.loader is not None
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def _run(tmp_path: Path, code: str, inputs: dict[str, str] | None = None) -> dict[str, Any]:
    base = Path(tempfile.mkdtemp(dir=tmp_path))  # several runs per test
    work, in_dir = base / "work", base / "in"
    work.mkdir()
    in_dir.mkdir()
    for name, content in (inputs or {}).items():
        (in_dir / name).write_text(content)
    f = in_dir / ".code.py"
    f.write_text(code)
    res: dict[str, Any] = runner.run(str(f), str(work), str(in_dir))
    return res


def _files(res: dict[str, Any]) -> dict[str, bytes]:
    return {f["name"]: base64.b64decode(f["b64"]) for f in res["files"]}


def test_runner_outputs_caps_and_symlinks(tmp_path: Path) -> None:
    # was test_runner_writes_outputs
    code = "import os\nd=open(os.path.join(os.environ['WARDEN_IN'],'v_a')).read()\nopen('/dev/null','w')\n"
    code += (
        "open(os.path.join(os.environ['WARDEN_OUT'],'a.txt'),'w').write(d.upper())\nprint('done')\n"
    )
    res = _run(tmp_path, code, {"v_a": "hello"})
    assert res["exit_code"] == 0
    assert _files(res) == {"a.txt": b"HELLO"}
    assert base64.b64decode(res["stdout_b64"]) == b"done\n"
    assert not res["truncated"]

    # was test_runner_caps_stdout_and_files
    code = "import os,sys\nsys.stdout.write('x'*(3<<20))\nfor i in range(12):\n"
    code += "  open(os.path.join(os.environ['WARDEN_OUT'],f'f{i:02}.txt'),'w').write('y')\n"
    code += "open(os.path.join(os.environ['WARDEN_OUT'],'big.bin'),'wb').write(b'z'*(6<<20))\n"
    res = _run(tmp_path, code)
    assert len(base64.b64decode(res["stdout_b64"])) == runner.STREAM_CAP
    assert len(res["files"]) == runner.MAX_FILES
    assert res["truncated"]

    # was test_runner_skips_symlinks
    code = "import os\nos.symlink('/etc/passwd', os.path.join(os.environ['WARDEN_OUT'],'p'))\n"
    assert _files(_run(tmp_path, code)) == {}


def test_runner_failure_reporting(tmp_path: Path) -> None:
    # was test_runner_reports_pids_marker
    code = "raise BlockingIOError(11, 'Resource temporarily unavailable')\n"
    res = _run(tmp_path, code)
    assert res["exit_code"] != 0 and res["pids_limit"]
    assert runner.PIDS_MARKER.encode() in base64.b64decode(res["stderr_b64"])

    # was test_runner_nonzero_exit_is_reported_not_raised
    res = _run(tmp_path, "raise SystemExit(3)\n")
    assert res["exit_code"] == 3 and not res["pids_limit"]

    # was test_runner_ends_stragglers_that_hold_the_pipes
    code = "import subprocess, sys\nsubprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\nprint('parent done')\n"
    start = time.monotonic()
    res = _run(tmp_path, code)
    assert time.monotonic() - start < 20
    assert base64.b64decode(res["stdout_b64"]) == b"parent done\n"


def test_main_prints_one_result_line(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    limits = []
    monkeypatch.setattr(runner.resource, "setrlimit", lambda *a: limits.append(a))
    monkeypatch.setattr(runner, "_forbid_proc_access", lambda: limits.append("dumpable"))
    work, in_dir = tmp_path / "w", tmp_path / "i"
    work.mkdir()
    in_dir.mkdir()
    (in_dir / ".code.py").write_text("print(1)\n")
    assert runner.main(["runner.py", str(in_dir / ".code.py"), str(work), str(in_dir)]) == 0
    line = [ln for ln in capfd.readouterr().out.splitlines() if ln.startswith(runner.MARKER)]
    assert limits == [
        (runner.resource.RLIMIT_NPROC, (runner.NPROC_LIMIT, runner.NPROC_LIMIT)),
        "dumpable",
    ]
    assert len(line) == 1 and json.loads(line[0][len(runner.MARKER) :])["exit_code"] == 0


@pytest.mark.skipif(sys.platform != "linux", reason="prctl is Linux only")
def test_forbid_proc_access_clears_dumpable_flag() -> None:
    """Run in a child so the test process stays dumpable."""
    code = (
        "import ctypes, importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('r', {str(Path(str(runner.__file__)))!r})\n"
        "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
        "libc = ctypes.CDLL(None)\n"
        "assert libc.prctl(3, 0, 0, 0, 0) == 1  # PR_GET_DUMPABLE\n"
        "m._forbid_proc_access()\n"
        "assert libc.prctl(3, 0, 0, 0, 0) == 0\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True)


def test_runner_reports_a_crash_when_the_code_cannot_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*a: Any, **k: Any) -> None:
        raise OSError(11, "Resource temporarily unavailable")

    monkeypatch.setattr(runner.subprocess, "Popen", boom)
    code = tmp_path / "c.py"
    code.write_text("print(1)")
    start = time.monotonic()
    res = runner.run(str(code), str(tmp_path / "work"), str(tmp_path))
    assert time.monotonic() - start < 5  # no hang until the wall clock
    assert res["exit_code"] == 1
    assert b"could not start" in base64.b64decode(res["stderr_b64"])


def test_label_hook_turns_overlapping_x_labels_only(tmp_path: Path) -> None:
    # needs matplotlib, which only the sandbox image has: uv run --with matplotlib==3.11.2 pytest
    matplotlib = pytest.importorskip("matplotlib")
    matplotlib.use("Agg")
    plt = pytest.importorskip("matplotlib.pyplot")
    hook = importlib.util.spec_from_file_location(
        "hook", Path(__file__).parent / "sitecustomize.py"
    )
    assert hook is not None and hook.loader is not None
    module = importlib.util.module_from_spec(hook)
    before = list(sys.meta_path)
    hook.loader.exec_module(module)
    sys.meta_path[:] = before
    for names, angle in [
        (["a", "b"], 0),
        ([f"Company {i} GmbH" for i in range(8)], 45),
        ([f"A rather long company name {i}" for i in range(60)], 90),
    ]:
        fig, ax = plt.subplots(figsize=(8, 5))
        ax.bar(names, range(len(names)))
        module.turn_labels(fig)
        assert ax.get_xticklabels()[0].get_rotation() == angle, names[0]
        plt.close(fig)
