"""Selection regression tests, including real Git push/PR/rename comparisons."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from select_workflows import FLAGS, changed_paths, select


class SelectionTests(unittest.TestCase):
    def enabled(self, paths, *, event=""):
        return {name for name, enabled in select(paths, event=event).items() if enabled}

    def test_docs_do_not_build_or_test_applications(self):
        self.assertEqual(self.enabled(["README.md", "CHANGELOG.md", "docs/api.md"]), set())

    def test_policy_and_phase_four_settings_changes(self):
        policy = [".github/dependabot.yml", ".gitleaks.toml", ".gitleaksignore", "DCO.txt", ".gitignore"]
        self.assertFalse(self.enabled(policy))
        settings = ["frontend/app/components/SettingsSection.tsx",
                    "frontend/app/components/__tests__/SettingsSection.test.tsx"]
        self.assertEqual(self.enabled(policy + settings), {"frontend", "browser", "frontend_image"})
        enrollment = settings + ["backend/local_accounts.py", "backend/migrations/versions/0043_installation_contact.py"]
        self.assertEqual(self.enabled(enrollment + policy), set(FLAGS) - {"burp"})
        self.assertEqual(self.enabled([]), set(FLAGS))

    def test_backend_change_runs_database_and_browser_coverage(self):
        self.assertEqual(
            self.enabled(["backend/local_auth.py"]),
            {"backend", "postgres", "browser", "backend_image"},
        )

    def test_frontend_change_does_not_build_backend(self):
        self.assertEqual(
            self.enabled(["frontend/app/page.tsx"]),
            {"frontend", "browser", "frontend_image"},
        )

    def test_stylesheet_only_pr_skips_images_but_keeps_frontend_and_browser(self):
        styles = ["frontend/app/globals.css", "frontend/app/components/panel.module.css"]
        self.assertEqual(self.enabled(styles, event="pull_request"), {"frontend", "browser"})
        self.assertEqual(self.enabled(styles, event="push"), {"frontend", "browser", "frontend_image"})

    def test_stylesheet_pr_with_runtime_or_build_inputs_keeps_image(self):
        for path in ("frontend/app/page.tsx", "frontend/package-lock.json", "frontend/Dockerfile"):
            with self.subTest(path=path):
                self.assertEqual(
                    self.enabled(["frontend/app/globals.css", path], event="pull_request"),
                    {"frontend", "browser", "frontend_image"},
                )
        self.assertEqual(
            self.enabled(["frontend/app/globals.css", "backend/main.py"], event="pull_request"),
            set(FLAGS) - {"burp"},
        )

    def test_backend_tests_are_not_docker_inputs(self):
        self.assertEqual(
            self.enabled(["backend/tests/test_auth.py"]), {"backend", "postgres"},
        )

    def test_browser_fixture_is_not_an_image_input(self):
        self.assertEqual(
            self.enabled(["frontend/e2e/login.spec.ts"]), {"frontend", "browser"},
        )

    def test_dev_requirements_keep_browser_coverage_without_image_build(self):
        self.assertEqual(
            self.enabled(["backend/requirements-dev.txt"]),
            {"backend", "postgres", "browser"},
        )

    def test_burp_is_independent(self):
        self.assertEqual(
            self.enabled(["integrations/vardr-burp/src/main/java/Extension.java"]),
            {"burp"},
        )

    def test_integration_harness_keeps_postgres_integration(self):
        self.assertEqual(self.enabled(["scripts/integration/run.py"]), {"postgres"})

    def test_ci_workflow_edits_do_not_rebuild_unrelated_images(self):
        self.assertEqual(
            self.enabled([".github/workflows/ci.yml"]),
            {"backend", "postgres", "frontend", "browser", "burp"},
        )

    def test_image_workflow_edits_build_both_images(self):
        self.assertEqual(
            self.enabled([".github/workflows/containers.yml"]),
            {"backend_image", "frontend_image"},
        )

    def test_dockerignore_changes_rebuild_affected_image(self):
        self.assertIn("backend_image", self.enabled(["backend/.dockerignore"]))

    def test_unknown_paths_and_failed_diff_select_everything(self):
        self.assertEqual(self.enabled(["new-shared-input.json"]), set(FLAGS))
        self.assertEqual(self.enabled(None), set(FLAGS))
        self.assertEqual(self.enabled(None, event="pull_request"), set(FLAGS))
        self.assertEqual(self.enabled([".github/scripts/select_workflows.py"]), set(FLAGS))

    def test_manual_and_new_branch_runs_select_everything(self):
        self.assertIsNone(changed_paths("workflow_dispatch", "", ""))
        self.assertIsNone(changed_paths("push", "0" * 40, "1" * 40))

    def test_invalid_or_missing_revisions_fail_closed(self):
        self.assertIsNone(changed_paths("push", "--output=bad", "1" * 40))
        self.assertIsNone(changed_paths("push", "1" * 40, "2" * 40))


class GitRangeTests(unittest.TestCase):
    def setUp(self):
        self.original_cwd = os.getcwd()
        self.directory = tempfile.TemporaryDirectory()
        os.chdir(self.directory.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "ci-test@example.invalid")
        self.git("config", "user.name", "CI selection test")
        self.write("README.md")
        self.base = self.commit("base")

    def tearDown(self):
        os.chdir(self.original_cwd)
        self.directory.cleanup()

    def git(self, *args):
        return subprocess.check_output(["git", *args], text=True).strip()

    def write(self, name):
        path = Path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name + "\n", encoding="utf-8")

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def test_push_includes_every_commit_in_the_pushed_range(self):
        self.write("backend/main.py")
        self.commit("backend")
        self.write("frontend/app/page.tsx")
        head = self.commit("frontend")
        self.assertEqual(
            set(changed_paths("push", self.base, head)),
            {"backend/main.py", "frontend/app/page.tsx"},
        )

    def test_pr_merge_base_works_from_checked_out_merge_commit(self):
        self.git("checkout", "-qb", "feature")
        self.write("backend/main.py")
        head = self.commit("feature")
        self.git("checkout", "-q", "main")
        self.write("frontend/app/page.tsx")
        base = self.commit("unrelated base edit")
        self.git("merge", "--no-ff", "-qm", "synthetic merge", "feature")
        self.assertEqual(changed_paths("pull_request", base, head), ["backend/main.py"])

    def test_rename_selects_both_old_and_new_components(self):
        self.write("backend/main.py")
        base = self.commit("backend")
        Path("frontend").mkdir()
        self.git("mv", "backend/main.py", "frontend/moved.ts")
        head = self.commit("move")
        paths = changed_paths("push", base, head)
        self.assertEqual(set(paths), {"backend/main.py", "frontend/moved.ts"})
        self.assertTrue(select(paths)["backend_image"])
        self.assertTrue(select(paths)["frontend_image"])

    def test_deletion_still_selects_its_component(self):
        self.write("backend/main.py")
        base = self.commit("backend")
        Path("backend/main.py").unlink()
        head = self.commit("delete")
        self.assertEqual(changed_paths("push", base, head), ["backend/main.py"])


if __name__ == "__main__":
    unittest.main()

