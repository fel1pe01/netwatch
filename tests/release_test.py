"""The release pipeline, without GitHub: the version of a tag, and that the workflows, the
Dockerfile and the scripts agree with each other."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
ONLY_ON_A_TAG = "if: github.event_name == 'push'"


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def jobs(workflow):
    """The text of each job of a workflow."""
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([\w-]+):\n", text, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2]))


def steps(job):
    return re.split(r"^      - ", job.split("    steps:\n", 1)[1], flags=re.MULTILINE)[1:]


class ReleaseVersion(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        (self.repo / "scripts").mkdir()
        shutil.copy(ROOT / "scripts" / "release_version.sh", self.repo / "scripts")
        self.version("0.2.0")
        self.git("init", "--quiet")
        self.git("commit", "--quiet", "--allow-empty", "--message", "first")

    def version(self, version):
        text = f'[package]\nname = "netwatch"\nversion = "{version}"\n\n[dependencies]\nx = "9.9.9"\n'
        (self.repo / "Cargo.toml").write_text(text, encoding="utf-8")

    def git(self, *args):
        who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", *who, *args], cwd=self.repo, check=True)

    def ask(self, tag=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GITHUB_")}
        if tag:
            env.update(GITHUB_REF_TYPE="tag", GITHUB_REF_NAME=tag)
        script = ["bash", str(self.repo / "scripts" / "release_version.sh")]
        done = subprocess.run(script, env=env, capture_output=True, text=True, check=False)
        return done.returncode, done.stdout.split() or done.stderr

    def test_a_tag_is_the_version_of_cargo_toml(self):
        self.git("tag", "v0.2.0")
        self.assertEqual(self.ask("v0.2.0"), (0, ["version=0.2.0", "latest=true"]))
        code, why = self.ask("v0.3.0")
        self.assertEqual(code, 1)
        self.assertIn("the tag is v0.3.0, and the version of Cargo.toml is 0.2.0", why)
        # From a branch there is no tag to compare with
        self.assertEqual(self.ask()[0], 0)
        self.version("0.2.0-beta")
        self.assertEqual(self.ask()[0], 1)

    def test_a_fix_of_an_old_version_is_not_the_latest(self):
        for tag in ("v0.2.0", "v0.9.0", "v0.10.0", "v0.10.0-rc1", "v0.11.0-rc1", "nightly"):
            self.git("tag", tag)
        self.assertEqual(self.ask("v0.2.0"), (0, ["version=0.2.0", "latest=false"]))
        self.version("0.10.0")
        self.assertEqual(self.ask("v0.10.0"), (0, ["version=0.10.0", "latest=true"]))


class Workflows(unittest.TestCase):
    def test_the_image_is_built_with_the_toolchain_of_the_ci(self):
        toolchain = re.search(r'RUST_TOOLCHAIN: "([\d.]+)"', read(".github/workflows/ci.yml"))
        builder = re.search(r"^FROM .*rust:([\d.]+)-bookworm@sha256:[0-9a-f]{64} AS builder$", read("Dockerfile"), re.M)
        self.assertEqual(toolchain[1], builder[1])

    def test_nothing_is_published_without_the_checks_nor_without_a_tag(self):
        self.assertIn("\n  workflow_call:\n", read(".github/workflows/ci.yml"))
        release = jobs("release.yml")
        self.assertEqual(list(release), ["checks", "version", "binaries", "image", "release"])
        self.assertIn("uses: ./.github/workflows/ci.yml", release["checks"])
        self.assertIn("needs: [checks, version]", release["binaries"])
        self.assertIn("needs: [checks, version, binaries]", release["image"])
        self.assertIn("needs: [image]", release["release"])
        self.assertIn(f"    {ONLY_ON_A_TAG}\n", release["release"])
        publishers = ("login-action", "cosign sign")
        found = [step for step in steps(release["image"]) if any(p in step for p in publishers)]
        self.assertEqual(len(found), 2)
        for step in found:
            self.assertIn(ONLY_ON_A_TAG, step)
        self.assertEqual(re.findall(r"push: (.*)", release["image"]), ["${{ github.event_name == 'push' }}"])

    def test_what_is_published_only_runs_what_was_reviewed(self):
        """Tags can be moved, and the caches are written by other workflows."""
        for name, job in jobs("release.yml").items():
            # The job of the image signs what `binaries` leaves
            if ": write" not in job and name != "binaries":
                continue
            uses = re.findall(r"uses: (.*)", job)
            self.assertTrue(uses, name)
            for action in uses:
                self.assertRegex(action, r"^[\w-]+/[\w-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$", name)
            self.assertNotIn("type=gha", job)
            self.assertNotIn("cache", job.replace("cache-image: false", "").replace("cache-binary: false", ""))
        # The images that these actions run, which have the same power
        job = jobs("release.yml")["image"]
        images = re.findall(r"^ +(?:image: |driver-opts: image=|SBOM_SCANNER: )(.*)", job, re.M)
        self.assertEqual(len(images), 3)
        for image in images:
            self.assertRegex(image, r"^[\w/-]+:[\w.-]+@sha256:[0-9a-f]{64}$")
        builds = [step for step in steps(job) if "build-push-action@" in step]
        self.assertEqual([step.count("sbom: generator=${{ env.SBOM_SCANNER }}") for step in builds], [1, 1])

    def test_the_image_is_published_when_only_its_signature_is_left(self):
        names = [re.match(r"(?:name|id|uses): (.*)", step)[1] for step in steps(jobs("release.yml")["image"])]
        last = names.index("Build the image")
        self.assertEqual(names[last + 1], "Sign the image and the checksums (keyless)")
        self.assertLess(names.index("Name the binaries"), last)

    def test_each_job_that_publishes_asks_which_version_is_the_latest(self):
        """Its run can be repeated when there is a newer one, and the outputs of others are kept."""
        for name in ("image", "release"):
            job = jobs("release.yml")[name]
            self.assertIn('run: ./scripts/release_version.sh >> "$GITHUB_OUTPUT"', job)
            self.assertIn("fetch-depth: 0", job)
            self.assertIn("${{ steps.version.outputs.latest }}", job)
            self.assertNotIn("needs.version.outputs", job)

    def test_the_binaries_of_every_system_are_built_alike_and_signed(self):
        release = jobs("release.yml")
        built = re.findall(r"^          - system: (.*)$", release["binaries"], re.M)
        self.assertEqual(built, ["windows-x86_64.exe", "macos-aarch64", "macos-x86_64"])
        # The job that signs takes these by their name, and no other that a job may have left
        taken = re.findall(r"uses: actions/download-artifact@.*\n        with:\n          (.*)", release["image"])
        self.assertEqual(taken, [f"name: binary-{system}" for system in built])
        self.assertIn(f"for system in linux-x86_64 linux-aarch64 {' '.join(built)}; do", release["image"])
        auditable = r"cargo install --locked --version ([\d.]+) cargo-auditable"
        versions = [re.search(auditable, text)[1] for text in (release["binaries"], read("Dockerfile"))]
        self.assertEqual(versions[0], versions[1])
        # The command that finds the version of the compiler in the CI
        expression = re.search(r"sed -n '(.*)' \.github/workflows/ci\.yml", release["binaries"])[1]
        toolchain = subprocess.run(
            ["sed", "-n", expression, ".github/workflows/ci.yml"], cwd=ROOT, capture_output=True, text=True, check=True
        )
        self.assertRegex(toolchain.stdout, r"^\d+\.\d+\.\d+\n$")

    def test_the_binaries_come_from_a_stage_that_is_not_the_image(self):
        self.assertIn("target: binary\n", jobs("release.yml")["image"])
        stages = re.findall(r"^FROM .* AS (\w+)$", read("Dockerfile"), re.M)
        self.assertEqual(stages, ["builder", "binary", "runtime"])

    def test_the_scripts_that_they_run_exist_and_can_be_executed(self):
        listed = subprocess.run(
            ["git", "ls-files", "--stage", "scripts"], cwd=ROOT, capture_output=True, text=True, check=True
        )
        modes = {line.split("\t")[1]: line.split()[0] for line in listed.stdout.splitlines()}
        for workflow in sorted(WORKFLOWS.glob("*.yml")):
            scripts = re.findall(r"\./(scripts/[\w./-]+)", workflow.read_text(encoding="utf-8"))
            self.assertTrue(scripts, workflow.name)
            for script in scripts:
                self.assertEqual(modes.get(script), "100755", f"{workflow.name}: {script}")


if __name__ == "__main__":
    unittest.main()
