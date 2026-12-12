"""Promotions: the steps that judge a pull request by a copy taken from the base, run as the
workflows run them, check that a promotion or the back-merge is judged by the copy it carries.

A promotion has no branch of its own to take a fix: its head is a long-lived branch, which changes
only through pull requests, and its base changes only through the promotion itself. So a fault in
the base's copy could never be fixed, and the copy the promotion carries, judged when each topic
pull request merged, decides instead. A topic pull request, and any pull request from a fork, keeps
the base's copy, so it cannot loosen its own check."""

import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from fake_api import needs_yq

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
REPOSITORY = "owner/repo"


def step(workflow, job, name):
    """The run script of a workflow's step, read as the runner reads it."""
    out = subprocess.run(
        ["yq", "--output-format=json", ".", str(WORKFLOWS / workflow)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    steps = json.loads(out)["jobs"][job]["steps"]
    return next(s for s in steps if s.get("name") == name)["run"]


class Repo:
    """A SHA-256 repository with a base commit and a head commit on top of it."""

    def __init__(self, path):
        self.path = path
        path.mkdir()
        self.git("init", "-q", "--object-format=sha256", "-b", "Development")

    def git(self, *args):
        env = {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "PATH": os.environ["PATH"],
            "HOME": str(self.path),
        }
        return subprocess.run(
            ["git", *args], cwd=self.path, env=env, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(self, files):
        for name, text in files.items():
            target = self.path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "chore: 🔧 change")
        return self.git("rev-parse", "HEAD")


def head(ref, repository=REPOSITORY):
    return {
        "HEAD_REF": ref,
        "HEAD_REPOSITORY": repository,
        "REPOSITORY": REPOSITORY,
        "LONG_LIVED": "Experimental, Development, Preview, Release",
    }


CASES = {
    "a topic pull request": head("fix/something"),
    "a promotion": head("Development"),
    "the back-merge": head("Release"),
    "a fork's branch named like a long-lived one": head("Development", "someone/repo"),
}
CARRIED = {"a promotion", "the back-merge"}


@needs_yq
class InterfaceScript(unittest.TestCase):
    """The lint job's step that runs workflow-interface.py."""

    SCRIPT = ".github/scripts/workflow-interface.py"
    STEP = "Compare each reusable workflow's interface with the base"

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.repo = Repo(Path(self.dir.name, "repo"))
        stub = "import os\nprint('{} copy, promotion', os.environ.get('PROMOTION'))\n"
        self.base = self.repo.commit({self.SCRIPT: stub.format("base")})
        self.repo.commit({self.SCRIPT: stub.format("carried")})
        self.run_script = step(".github-pull-request.yml", "lint", self.STEP)

    def run_step(self, env):
        temp = Path(self.dir.name, "runner")
        temp.mkdir(exist_ok=True)
        env = {**env, "PATH": os.environ["PATH"], "BASE": self.base, "RUNNER_TEMP": str(temp)}
        done = subprocess.run(
            ["bash", "-e", "-c", self.run_script],
            cwd=self.repo.path,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.strip()

    def test_only_a_promotion_or_the_back_merge_runs_the_copy_it_carries(self):
        for case, env in CASES.items():
            with self.subTest(case):
                if case in CARRIED:
                    self.assertEqual(self.run_step(env), "carried copy, promotion true")
                else:
                    self.assertEqual(self.run_step(env), "base copy, promotion false")

    def test_a_base_without_the_script_runs_the_head_s_copy(self):
        self.repo.git("checkout", "-q", "--orphan", "empty")
        self.repo.git("rm", "-rq", "--cached", ".")
        self.repo.git("commit", "-q", "--allow-empty", "-m", "chore: 🌱 start")
        empty = self.repo.git("rev-parse", "HEAD")
        self.repo.git("checkout", "-q", "-f", "Development")
        self.base = empty
        self.assertEqual(self.run_step(head("fix/something")), "carried copy, promotion false")


FAKE_GITLEAKS = textwrap.dedent(
    """\
    import os, shutil, sys

    args = sys.argv[1:]
    shutil.copy(args[args.index("--config") + 1], os.environ["FAKE_CONFIG_COPY"])
    """
)


@needs_yq
class SecretScan(unittest.TestCase):
    """Baseline Checks' secret scan step, with a fake gitleaks that keeps the configuration."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.repo = Repo(Path(self.dir.name, "repo"))
        self.base = self.repo.commit({".gitleaks.toml": "# base\n"})
        self.head = self.repo.commit({".gitleaks.toml": "# carried\n"})
        bin_dir = Path(self.dir.name, "bin")
        bin_dir.mkdir()
        fake = bin_dir / "gitleaks"
        fake.write_text(f"#!{sys.executable}\n{FAKE_GITLEAKS}")
        fake.chmod(0o755)
        self.path = f"{bin_dir}{os.pathsep}{os.environ['PATH']}"
        self.run_script = step("baseline-checks.yml", "secret-scan", "Scan the commits")

    def config_used(self, env, config_path=""):
        temp = Path(self.dir.name, "runner")
        temp.mkdir(exist_ok=True)
        copy = Path(self.dir.name, "config-used.toml")
        copy.unlink(missing_ok=True)
        env = {
            **env,
            "PATH": self.path,
            "RUNNER_TEMP": str(temp),
            "GITHUB_WORKSPACE": str(self.repo.path),
            "GITHUB_OUTPUT": str(Path(self.dir.name, "output")),
            "GITHUB_STEP_SUMMARY": str(Path(self.dir.name, "summary")),
            "FAKE_CONFIG_COPY": str(copy),
            "CONFIG_PATH": config_path,
            "FULL_HISTORY": "false",
            "EVENT": "pull_request",
            "BASE_SHA": self.base,
            "HEAD_SHA": self.head,
        }
        done = subprocess.run(
            ["bash", "-e", "-c", self.run_script],
            cwd=self.repo.path,
            env=env,
            capture_output=True,
            text=True,
        )
        return done.returncode, done.stdout + done.stderr, copy.read_text() if copy.exists() else ""

    def test_only_a_promotion_or_the_back_merge_reads_the_configuration_it_carries(self):
        for case, env in CASES.items():
            with self.subTest(case):
                code, out, config = self.config_used(env)
                self.assertEqual(code, 0, out)
                self.assertEqual(config, "# carried\n" if case in CARRIED else "# base\n")

    def test_a_named_configuration_a_promotion_carries_is_read_even_when_the_base_has_none(self):
        # Before a first promotion, a long-lived base holds no configuration at all.
        self.base = self.repo.git("rev-parse", "HEAD~1")
        self.repo.commit({"ci/gitleaks.toml": "# named\n"})
        self.head = self.repo.git("rev-parse", "HEAD")
        code, out, config = self.config_used(head("Development"), config_path="ci/gitleaks.toml")
        self.assertEqual(code, 0, out)
        self.assertEqual(config, "# named\n")
        code, out, _ = self.config_used(head("fix/something"), config_path="ci/gitleaks.toml")
        self.assertEqual(code, 1, out)
        self.assertIn("ci/gitleaks.toml is not in the base commit.", out)


if __name__ == "__main__":
    unittest.main()
