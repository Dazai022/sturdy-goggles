import json
import tempfile
import unittest
from pathlib import Path

import httpx

from reposentinel.config import Settings
from reposentinel.db import Database
from reposentinel.github import GitHubFile, GitHubRepository, GitHubWriter
from reposentinel.llm import OllamaClient, PatchProposal
from reposentinel.proposal import ProposalEligibilityError, apply_proposal, apply_unified_diff, propose_finding, validate_unified_diff


SOURCE = "value = sanitize(input_value)\nreturn value\n"
VALID_DIFF = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1 +1 @@
-value = sanitize(input_value)
+value = sanitize(input_value.strip())
"""


class FakeGitHub:
    def __init__(self, source: str = SOURCE) -> None:
        self.source = source
        self.reads: list[tuple[str, str, str]] = []

    def read_file(self, full_name: str, path: str, commit_sha: str) -> str:
        self.reads.append((full_name, path, commit_sha))
        return self.source


class FakeWriter:
    def __init__(self, source: str = SOURCE, head: str = "commit123") -> None:
        self.source = source
        self.head = head
        self.commits: list[tuple[str, str, str, str, str]] = []

    def get_repository(self, full_name: str) -> GitHubRepository:
        return GitHubRepository(full_name, "main", None, False)

    def get_default_branch_sha(self, repository: GitHubRepository) -> str:
        return self.head

    def read_file_info(self, full_name: str, path: str, ref: str) -> GitHubFile:
        return GitHubFile(path, "file123", self.source)

    def commit_file(
        self, full_name: str, path: str, content: str, *, branch: str, base_commit_sha: str, sha: str, message: str
    ) -> str:
        self.commits.append((full_name, path, content, branch, sha))
        self.source = content
        self.head = "newcommit456"
        return self.head


class FakeOllama:
    def __init__(self, proposal: PatchProposal | None = None) -> None:
        self.proposal = proposal or PatchProposal(
            proposed_diff=VALID_DIFF,
            rationale="Normalize input before use.",
            expected_behavior_change="Whitespace is removed before sanitization.",
            risks=["Behavior changes for callers that rely on whitespace."],
            validation_recommendations=["Run the existing input validation tests."],
        )
        self.calls = 0

    def propose_patch(self, **_: object) -> PatchProposal:
        self.calls += 1
        return self.proposal


def make_database(status: str = "supported") -> tuple[Database, str, tempfile.TemporaryDirectory[str]]:
    directory = tempfile.TemporaryDirectory()
    database = Database(Path(directory.name) / "state.db")
    database.initialize()
    repository_id = database.upsert_repository("acme/widget")
    scan_id = database.start_scan(repository_id, "commit123")
    file_id = database.add_scan_file(scan_id, path="app.py", sha="file123", size=len(SOURCE), status="selected")
    database.finish_scan_file(file_id, "analyzed", source_bytes=len(SOURCE.encode("utf-8")))
    finding_id = database.add_finding(
        scan_id, scanner="ollama", severity="medium", title="Input handling", evidence="sanitize(input_value)",
        remediation="Normalize input.", confidence="possible", affected_file="app.py", line_start=1, line_end=1,
        reasoning="Input is passed to a sensitive operation.", verification_steps_json='["Run tests"]',
        verification_status=status, verification_reason="citation matches", verification_method="test",
    )
    database.finish_scan(scan_id, "complete", "one finding", files_eligible=1, files_selected=1, files_scanned=1)
    return database, finding_id, directory


class ProposalTests(unittest.TestCase):
    def test_github_writer_updates_default_branch_without_force_from_pinned_base(self) -> None:
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if request.url.path.endswith("/git/commits/base123"):
                return httpx.Response(200, json={"tree": {"sha": "root-tree"}})
            if request.url.path.endswith("/git/trees/root-tree"):
                return httpx.Response(200, json={"tree": [
                    {"path": "app.py", "type": "blob", "mode": "100755", "sha": "file123"}
                ]})
            if request.url.path.endswith("/git/blobs"):
                return httpx.Response(201, json={"sha": "blob456"})
            if request.url.path.endswith("/git/trees"):
                return httpx.Response(201, json={"sha": "updated-tree"})
            if request.url.path.endswith("/git/commits"):
                self.assertEqual(request.read(), b'{"message":"proposal","tree":"updated-tree","parents":["base123"]}')
                return httpx.Response(201, json={"sha": "newcommit456"})
            if request.method == "PATCH" and request.url.path.endswith("/git/refs/heads/main"):
                self.assertEqual(request.read(), b'{"sha":"newcommit456","force":false}')
                return httpx.Response(200, json={"object": {"sha": "newcommit456"}})
            return httpx.Response(404)

        writer = GitHubWriter(
            Settings(github_write_token="write-token"), transport=httpx.MockTransport(handler)
        )
        commit_sha = writer.commit_file(
            "acme/widget", "app.py", "updated\n", branch="main", base_commit_sha="base123",
            sha="file123", message="proposal",
        )
        self.assertEqual(commit_sha, "newcommit456")
        self.assertTrue(all(request.headers["authorization"] == "Bearer write-token" for request in requests))
        self.assertEqual([request.method for request in requests], ["GET", "GET", "POST", "POST", "POST", "PATCH"])

    def test_valid_supported_finding_is_proposed_and_only_reads_snapshot(self) -> None:
        database, finding_id, directory = make_database()
        self.addCleanup(directory.cleanup)
        github = FakeGitHub()
        ollama = FakeOllama()
        result = propose_finding(
            finding_id, settings=Settings(ollama_model="test-model"), database=database,
            github=github, ollama=ollama,  # type: ignore[arg-type]
        )
        self.assertEqual(result.status, "proposed")
        self.assertEqual(ollama.calls, 1)
        self.assertEqual(github.reads, [("acme/widget", "app.py", "commit123")])
        row = database.proposal(result.proposal_id)
        self.assertIsNotNone(row)
        self.assertEqual(row["validation_status"], "proposed")
        self.assertEqual(row["base_commit_sha"], "commit123")
        self.assertNotIn("write", " ".join(method for method in dir(github) if method.startswith("write")))

    def test_unverified_and_rejected_findings_are_refused(self) -> None:
        for status in ("unverified", "rejected"):
            database, finding_id, directory = make_database(status)
            self.addCleanup(directory.cleanup)
            ollama = FakeOllama()
            with self.assertRaises(ProposalEligibilityError):
                propose_finding(
                    finding_id, settings=Settings(), database=database,
                    github=FakeGitHub(), ollama=ollama,  # type: ignore[arg-type]
                )
            self.assertEqual(ollama.calls, 0)
            self.assertEqual(database.proposals(), [])

    def test_malformed_model_response_is_persisted_as_invalid(self) -> None:
        database, finding_id, directory = make_database()
        self.addCleanup(directory.cleanup)
        settings = Settings(ollama_endpoint="http://127.0.0.1:11434", ollama_max_retries=0)

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/chat":
                return httpx.Response(200, json={"message": {"content": "{}"}})
            return httpx.Response(200, json={"models": []})

        result = propose_finding(
            finding_id, settings=settings, database=database, github=FakeGitHub(),
            ollama=OllamaClient(settings, transport=httpx.MockTransport(handler)),
        )
        self.assertEqual(result.status, "invalid")
        self.assertIn("invalid patch proposal", database.proposal(result.proposal_id)["validation_errors"])

    def test_diff_rejects_absolute_traversal_and_unexpected_paths(self) -> None:
        for diff in (
            VALID_DIFF.replace("app.py", "C:/secret.py"),
            VALID_DIFF.replace("app.py", "../secret.py"),
            VALID_DIFF.replace("app.py", "other.py"),
        ):
            result = validate_unified_diff(diff, target_file="app.py", source=SOURCE, max_bytes=100_000)
            self.assertFalse(result.valid)
            self.assertTrue(result.errors)

    def test_base_commit_mismatch_is_refused_and_diff_persistence_is_retrievable(self) -> None:
        database, finding_id, directory = make_database()
        self.addCleanup(directory.cleanup)
        with self.assertRaises(ProposalEligibilityError):
            propose_finding(
                finding_id, settings=Settings(), database=database, github=FakeGitHub(), ollama=FakeOllama(),  # type: ignore[arg-type]
                expected_base_commit="different",
            )
        result = propose_finding(
            finding_id, settings=Settings(), database=database, github=FakeGitHub(), ollama=FakeOllama(),  # type: ignore[arg-type]
        )
        stored = database.proposal(result.proposal_id)
        self.assertEqual(stored["proposed_diff"], VALID_DIFF)
        self.assertEqual(json.loads(stored["risks_json"])[0], "Behavior changes for callers that rely on whitespace.")

    def test_apply_unified_diff_preserves_context_and_trailing_newline(self) -> None:
        updated = apply_unified_diff(VALID_DIFF, target_file="app.py", source=SOURCE, max_bytes=100_000)
        self.assertEqual(updated, "value = sanitize(input_value.strip())\nreturn value\n")

    def test_explicit_apply_commits_only_a_valid_selected_supported_proposal(self) -> None:
        database, finding_id, directory = make_database()
        self.addCleanup(directory.cleanup)
        database.set_repository_selection("acme/widget", True)
        proposal = propose_finding(
            finding_id, settings=Settings(ollama_model="test-model"), database=database,
            github=FakeGitHub(), ollama=FakeOllama(),  # type: ignore[arg-type]
        )
        writer = FakeWriter()
        result = apply_proposal(
            proposal.proposal_id, settings=Settings(proposal_max_diff_bytes=100_000),
            database=database, github=writer,  # type: ignore[arg-type]
        )
        self.assertEqual(result.repository, "acme/widget")
        self.assertEqual(result.branch, "main")
        self.assertEqual(result.commit_sha, "newcommit456")
        self.assertEqual(
            writer.commits,
            [("acme/widget", "app.py", "value = sanitize(input_value.strip())\nreturn value\n", "main", "file123")],
        )
        self.assertEqual(database.proposal(proposal.proposal_id)["applied_commit_sha"], "newcommit456")
        with self.assertRaises(ProposalEligibilityError):
            apply_proposal(proposal.proposal_id, settings=Settings(), database=database, github=writer)  # type: ignore[arg-type]

    def test_apply_refuses_stale_branch_without_writing(self) -> None:
        database, finding_id, directory = make_database()
        self.addCleanup(directory.cleanup)
        database.set_repository_selection("acme/widget", True)
        proposal = propose_finding(
            finding_id, settings=Settings(ollama_model="test-model"), database=database,
            github=FakeGitHub(), ollama=FakeOllama(),  # type: ignore[arg-type]
        )
        writer = FakeWriter(head="movedcommit999")
        with self.assertRaisesRegex(ProposalEligibilityError, "default branch moved"):
            apply_proposal(proposal.proposal_id, settings=Settings(), database=database, github=writer)  # type: ignore[arg-type]
        self.assertEqual(writer.commits, [])

    def test_apply_refuses_an_unselected_repository_before_remote_write(self) -> None:
        database, finding_id, directory = make_database()
        self.addCleanup(directory.cleanup)
        proposal = propose_finding(
            finding_id, settings=Settings(ollama_model="test-model"), database=database,
            github=FakeGitHub(), ollama=FakeOllama(),  # type: ignore[arg-type]
        )
        writer = FakeWriter()
        with self.assertRaisesRegex(ProposalEligibilityError, "not currently selected"):
            apply_proposal(proposal.proposal_id, settings=Settings(), database=database, github=writer)  # type: ignore[arg-type]
        self.assertEqual(writer.commits, [])


if __name__ == "__main__":
    unittest.main()
