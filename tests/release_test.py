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
A_TAG = "github.event_name == 'push' && github.ref_type == 'tag'"
ONLY_ON_A_TAG = f"if: {A_TAG}\n"


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def jobs(workflow):
    """The text of each job of a workflow."""
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([\w-]+):\n", text, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2]))


def triggers(workflow):
    return read(f".github/workflows/{workflow}").split("\non:\n", 1)[1].split("\njobs:\n", 1)[0]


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
        release = jobs("release.yml")
        self.assertEqual(list(release), ["checks", "stack", "version", "binaries", "apple", "image", "release"])
        for job, workflow in (("checks", "ci.yml"), ("stack", "stack.yml")):
            self.assertIn("\n  workflow_call:\n", triggers(workflow))
            self.assertIn(f"uses: ./.github/workflows/{workflow}\n", release[job])
        # Not at the same time as the checks, whose jobs could replace the binaries that are signed
        self.assertIn("needs: [checks, stack, version]\n", release["binaries"])
        self.assertIn("needs: [checks, stack, version, binaries]\n", release["image"])
        self.assertIn("needs: [image]\n", release["release"])
        publishers = ("login-action", "cosign sign")
        found = [step for step in steps(release["image"]) if any(p in step for p in publishers)]
        self.assertEqual(len(found), 2)
        for step in found:
            self.assertIn(ONLY_ON_A_TAG, step)
        self.assertEqual(re.findall(r"push: (.*)", release["image"]), ["${{ " + A_TAG + " }}"])
        # What a rehearsal needs: a branch that is not a tag, and that no condition forgets it
        self.assertIn('\n    branches: ["rehearsal/**"]\n', triggers("release.yml"))
        self.assertEqual(read(".github/workflows/release.yml").count("github.event_name"), 7)

    def test_the_github_release_of_a_rehearsal_is_a_draft_that_does_not_stay(self):
        job = jobs("release.yml")["release"]
        # Not that of a version, whose release it would change and then delete
        name = f"{A_TAG} && github.ref_name || format('rehearsal-{{0}}', github.run_id)"
        self.assertIn("    env:\n", job)
        self.assertIn("      TAG: ${{ " + name + " }}\n", job)
        made, deleted = steps(job)[-2:]
        self.assertIn("          tag_name: ${{ env.TAG }}\n", made)
        self.assertIn("          draft: ${{ !(" + A_TAG + ") }}\n", made)
        # Whoever upgrades is sent to what the version changes, which is there
        self.assertIn("/blob/${{ env.TAG }}/docs/OPERATIONS.md#upgrading)", made)
        self.assertIn("\n## Upgrading\n", read("docs/OPERATIONS.md"))
        # Also when an upload fails halfway
        self.assertIn(f"        if: always() && !({A_TAG})\n", deleted)
        self.assertIn('        run: gh release delete "$TAG" --yes\n', deleted)
        self.assertEqual(job.count("gh release"), 1)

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
        # Each one has been started before it is signed, except that for Apple silicon
        self.assertIn('\n          if [ "$SYSTEM" = macos-aarch64 ]; then\n', release["binaries"])
        self.assertIn('\n          else\n            "$binary" --version', release["binaries"])
        self.assertIn("./scripts/e2e_smoke.sh", release["binaries"].split("actions/upload-artifact@")[0])
        auditable = r"cargo install --locked --version ([\d.]+) cargo-auditable"
        versions = [re.search(auditable, text)[1] for text in (release["binaries"], read("Dockerfile"))]
        self.assertEqual(versions[0], versions[1])
        # The command that finds the version of the compiler in the CI
        expression = re.search(r"sed -n '(.*)' \.github/workflows/ci\.yml", release["binaries"])[1]
        toolchain = subprocess.run(
            ["sed", "-n", expression, ".github/workflows/ci.yml"], cwd=ROOT, capture_output=True, text=True, check=True
        )
        self.assertRegex(toolchain.stdout, r"^\d+\.\d+\.\d+\n$")

    def test_only_a_rehearsal_asks_for_a_mac_with_apple_silicon(self):
        """GitHub is often short of them, and a release that needed one could not be published."""
        machine = re.compile(r"^ +(?:- )?(?:runs-on|runner|os): (.*)$", re.M)
        asked = {
            f"{workflow}: {name}": [m for m in machine.findall(job) if "mac" in m and not m.endswith("-intel")]
            for workflow in ("ci.yml", "stack.yml", "release.yml")
            for name, job in jobs(workflow).items()
        }
        self.assertEqual({job: macs for job, macs in asked.items() if macs}, {"release.yml: apple": ["macos-15"]})
        release = jobs("release.yml")
        self.assertIn("\n    if: ${{ !(" + A_TAG + ") }}\n", release["apple"])
        # A job that needs one that was skipped is skipped too
        self.assertEqual([name for name, job in release.items() if re.search(r"needs: \[.*\bapple\b", job)], [])
        # What it tests is what a release would publish
        self.assertIn("\n    needs: [binaries]\n", release["apple"])
        self.assertIn("\n          name: binary-macos-aarch64\n", release["apple"])
        self.assertIn("./scripts/e2e_smoke.sh", release["apple"])

    def test_the_stack_is_tested_when_something_of_it_changes(self):
        everything = ["git", "ls-files", "-co", "--exclude-standard"]
        files = subprocess.run(everything, cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()
        paths = re.findall(r"^      - \"?([^\"\n]+)\"?$", triggers("stack.yml"), re.M)
        tested = set()
        for path in paths:
            found = [f for f in files if f == path or (path.endswith("/**") and f.startswith(path[:-2]))]
            self.assertTrue(found, f"{path} is not in the repository")
            tested.update(found)
        # What the script uses: the services, what they mount, and the scripts of the drill
        used = set(re.findall(r"\./([\w./-]+)", read("compose.yaml")))
        for script in ("compose_smoke", "backup_stack", "restore_stack"):
            used |= set(re.findall(r"\bscripts/[\w/]+\.sh", read(f"scripts/{script}.sh")))
        used = {f for f in files for u in used if f == u or f.startswith(f"{u}/")}
        self.assertIn("grafana/provisioning/datasources/datasources.yml", used)
        self.assertEqual(used - tested, set())

    def test_the_binaries_come_from_a_stage_that_is_not_the_image(self):
        self.assertIn("target: binary\n", jobs("release.yml")["image"])
        stages = re.findall(r"^FROM .* AS (\w+)$", read("Dockerfile"), re.M)
        self.assertEqual(stages, ["builder", "binary", "runtime"])

    def test_the_licence_is_the_same_everywhere(self):
        licence = re.search(r'^license = "(.*)"$', read("Cargo.toml"), re.M)[1]
        self.assertIn(f"labels: org.opencontainers.image.licenses={licence}\n", jobs("release.yml")["image"])
        files = ["LICENSE-APACHE", "LICENSE-MIT"]
        self.assertEqual(sorted(path.name for path in ROOT.glob("LICENSE*")), files)
        self.assertEqual(sorted(f"LICENSE-{name.split('-')[0].upper()}" for name in licence.split(" OR ")), files)
        self.assertIn(f"\nCOPY {' '.join(files)} THIRD-PARTY-NOTICES.txt /usr/share/doc/netwatch/\n", read("Dockerfile"))
        for text in ("README.md", "CONTRIBUTING.md"):
            for name in files:
                self.assertIn(f"]({name})", read(text))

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
