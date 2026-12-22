"""Run the installed CLI against harmless fixtures in a temporary directory."""

import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml


def demo(root: Path) -> None:
    uploads = root / "uploads"
    uploads.mkdir()
    target = uploads / "example.txt"
    target.write_bytes(b"sample")
    config = root / "config.yaml"

    def run(*args: str, status: int = 0) -> str:
        result = subprocess.run(
            [sys.executable, "-m", "disinfect.cli", *args, "--config", str(config)],
            text=True,
            check=False,
            stdout=subprocess.PIPE,
        )
        if result.returncode != status:
            raise SystemExit(f"{args[0]} returned {result.returncode}\n{result.stdout}")
        return result.stdout

    run(
        "init", "--state-dir", str(root / "state"), "--mode", "enforce", "--allow-dir", str(uploads)
    )
    template = Path(__file__).parent / "response/known-file.yaml"
    policy = yaml.safe_load(template.read_text())
    policy["rules"][0]["detect"]["all"][0]["where"]["path"] = str(uploads / "*")
    (root / "policies.d/demo.yaml").write_text(yaml.safe_dump(policy))

    preview = json.loads(run("scan", "--audit", "--format", "json", status=1))
    assert target.exists()
    print("Detect ", preview["findings"][0]["finding_id"], target.name)
    scan = json.loads(run("scan", "--format", "json", status=1))
    [qid] = scan["quarantined"]
    assert not target.exists()
    print("Contain", qid)
    clean = root / "clean.txt"
    clean.write_bytes(b"verified contents\n")
    run(
        "repair",
        qid,
        "--source",
        str(clean),
        "--sha256",
        "b768f34e66128c126c9b90dcde2173d9b6e552f683669d4324efbe78727cd20a",
    )
    assert target.read_bytes() == clean.read_bytes()
    print("Repair ", target.read_text().strip())
    print(run("scan"), end="")
    print(run("doctor"), end="")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="disinfect-") as folder:
        demo(Path(folder))
