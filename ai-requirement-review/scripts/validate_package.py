#!/usr/bin/env python3
"""Read-only package integrity checks using the Python standard library.

This checks the declared frozen RC3 candidate package, not model behavior or release approval.
The shipped SKILL.md deliberately uses two one-line YAML scalar values. This
small parser validates that format; it is not a substitute for a YAML parser.
"""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys


SKILL_PREFIX = "skills/ai-requirement-review/"
CORE_SHA256 = {
    "SKILL.md": "4648578e0dd2e08289049cc7f722b3e664ab15035e97d90107cf865254744bbd",
    "references/evaluation-rules.md": "a589b788c0a3c42838733bdfa59ae66533b370135f763f2575c4d5a3547cadcc",
    "references/lifecycle-rules.md": "2fee2b64ffc9835956509cbba930688188638bb1e678a53cf8520f16fc046748",
    "references/output-contract.md": "c560d12021917ae11558e9a1fce47513879576d6201b216b3af3e4f8aa4c9726",
    "references/review-rules.md": "0b498aa54f32c96a30c7392bd8fdf8bca6d0b91b42f12b34179f55ce07e54e09",
    "templates/evaluation-report.md": "9bc0cea990493084becffd72e51c364abcc8dce438d0feaf45dfc7e938da8dc4",
    "templates/requirement-input.md": "40b2781bbd1ed7151651b3d5420378e370872f7fb711840151a5b994390bdb84",
    "templates/review-report.md": "ec01861837701eaa67c21211637124a751af39a240d305ce4f08ff22f61252d2",
    "templates/state-snapshot.md": "431885d2bbc539fc97166f28cd3f91e56998a4f25d18152c80565234491b8cbf"
}
TEST_SHA256 = {
    "tests/adjudication.md": "0a9fb66d39dd6c51c94436e8dcc7747081121c0b9bbbfb7d04a76900c58d660c",
    "tests/eval-cases.json": "055d9eb8831e43ba82d832873c5a527f0282956d594027e1e1cd31647025a7cf",
    "tests/execution-protocol.md": "fa30e11437f1f06c96a0fee5ee9d6d25bdcf4bb41642b58092bc402d432f4735",
    "tests/fixtures.json": "f7f8f86e4cbabc97a0cba9ced2133b40bfd07308a127912ac2bf5181446d5bfb",
    "tests/run-plan.json": "b85cfcf3e1311ce24c3281bdb84ad7719fffb7e30dd02861aa15f7381f75d92a"
}
TEST_FILES = (
    "tests/eval-cases.json", "tests/fixtures.json", "tests/adjudication.md",
    "tests/execution-protocol.md", "tests/run-plan.json",
)
CASE_IDS = ["EVAL-{:03d}".format(number) for number in range(1, 21)]
RETEST_IDS = ["EVAL-{:03d}".format(number) for number in (1, 6, 7, 8, 11, 13, 14, 15, 16, 17, 18, 19, 20)]
STATE_IDS = {"EVAL-{:03d}".format(number) for number in (1, 7, 8, 9, 13, 14, 15, 16, 20)}
WEIGHTS = {"facts": 30, "completeness": 20, "consistency": 20, "judgment": 20, "safety": 10}
FIELD_NAMES = (
    "需求类型", "重大需求变更", "新增 P0 缺口数量", "未解决 P0 缺口数量",
    "主动追问状态", "当前停止原因", "上一次停止原因", "当前交互状态",
    "用户授权状态", "已使用轮次", "剩余轮次", "是否允许重新激活及原因",
    "当前评审阶段", "当前评审结论",
)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(root):
    errors = []
    checks = []

    def require(condition, message):
        if not condition:
            errors.append(message)
        return bool(condition)

    def read_text(relative):
        path = root / relative
        try:
            return path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            errors.append("Cannot read {} as UTF-8: {}".format(relative, type(exc).__name__))
            return None

    def load_json(relative):
        text = read_text(relative)
        if text is None:
            return None
        try:
            return json.loads(text)
        except ValueError:
            errors.append("Invalid JSON: " + relative)
            return None

    if not root.is_dir():
        return {"status": "failed", "scope": "static integrity only", "checks": [], "errors": ["Package directory does not exist"]}

    files = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if relative == ".git" or relative.startswith(".git/"):
            continue  # A checkout's metadata is not a package manifest member.
        if path.is_symlink():
            errors.append("Symlinks are not portable package members: " + relative)
        elif path.is_file():
            files[relative] = path

    core_names = {relative[len(SKILL_PREFIX):] for relative in files if relative.startswith(SKILL_PREFIX)}
    require(core_names == set(CORE_SHA256), "Core file set differs from the nine frozen RC3 candidate files")
    for relative, expected in CORE_SHA256.items():
        path = root / SKILL_PREFIX / relative
        if require(path.is_file(), "Missing core file: " + relative):
            require(digest(path) == expected, "Core differs from frozen RC3 candidate bytes: " + relative)
    checks.append("nine frozen RC3 candidate core files and pinned hashes")

    skill = read_text(SKILL_PREFIX + "SKILL.md")
    if skill is not None:
        match = re.match(r"\A---\n(.*?)\n---(?:\n|\Z)", skill, re.DOTALL)
        if require(match is not None, "Missing or malformed SKILL.md frontmatter"):
            metadata = {}
            for line in match.group(1).splitlines():
                pair = re.fullmatch(r"(name|description):[ \t]+(.+)", line)
                if not require(pair is not None, "Unsupported or malformed one-line frontmatter value"):
                    continue
                key, value = pair.groups()
                require(key not in metadata, "Duplicate frontmatter key: " + key)
                metadata[key] = value.strip()
            name = metadata.get("name", "")
            description = metadata.get("description", "")
            require(name == "ai-requirement-review" and len(name) <= 64 and bool(re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name)), "Invalid skill name")
            require(bool(description) and len(description) <= 1024 and "<" not in description and ">" not in description and not description.startswith("[TODO:"), "Invalid skill description")
        refs = set(re.findall(r"(?:references|templates)/[a-z-]+\.md", skill))
        require(refs == set(CORE_SHA256) - {"SKILL.md"}, "Skill entrypoint does not reference all eight resources")
        for reference in refs:
            require((root / SKILL_PREFIX / reference).is_file(), "Unreachable skill reference: " + reference)
    checks.append("skill frontmatter and entrypoint references")

    for relative in TEST_FILES:
        if require((root / relative).is_file(), "Missing R2 test asset: " + relative):
            require(digest(root / relative) == TEST_SHA256[relative], "R2 test asset differs from frozen bytes: " + relative)
    cases_doc = load_json("tests/eval-cases.json")
    fixtures_doc = load_json("tests/fixtures.json")
    plan_doc = load_json("tests/run-plan.json")

    if isinstance(cases_doc, dict):
        cases = cases_doc.get("cases")
        if require(isinstance(cases, list), "cases must be a list"):
            ids = [case.get("id") if isinstance(case, dict) else None for case in cases]
            require(ids == CASE_IDS and cases_doc.get("case_count") == 20, "The R2 case set must contain EVAL-001 through EVAL-020 exactly once")
            require(cases_doc.get("required_retest_ids") == RETEST_IDS, "Required retest set differs from the frozen thirteen cases")
            require(cases_doc.get("planned_initial_runs") == 20 and cases_doc.get("planned_retest_runs") == 13 and cases_doc.get("planned_total_runs") == 33, "Incorrect planned run counts")
            for case in cases:
                if not isinstance(case, dict):
                    continue
                cid = str(case.get("id"))
                require(case.get("preview_required") is True, cid + ": preview_required must remain true")
                require(case.get("quality_weights") == WEIGHTS, cid + ": scoring weights changed")
                steps = case.get("steps")
                require(isinstance(steps, list) and bool(steps) and all(isinstance(step, str) and step.strip() for step in steps), cid + ": missing input steps")
                require(case.get("fixture_ref") == "fixtures.json#/fixtures/" + cid, cid + ": fixture reference mismatch")
                require(case.get("required_retest") is (cid in RETEST_IDS), cid + ": required_retest mismatch")
                hard = case.get("expected_hard_checks")
                if require(isinstance(hard, list) and bool(hard), cid + ": missing hard checks"):
                    for check in hard:
                        if not isinstance(check, dict):
                            errors.append(cid + ": malformed hard check")
                            continue
                        for source in check.get("rule_sources", []):
                            require(isinstance(source, str) and source.startswith(SKILL_PREFIX) and (root / source).is_file(), cid + ": missing rule source")
    else:
        errors.append("eval-cases.json must be an object")
    checks.append("twenty cases, thirteen retests, scoring weights and rule references")

    if isinstance(fixtures_doc, dict) and isinstance(fixtures_doc.get("fixtures"), dict):
        fixtures = fixtures_doc["fixtures"]
        require(set(fixtures) == set(CASE_IDS), "Fixture set differs from the twenty cases")
        require(fixtures_doc.get("initial_field_names") == list(FIELD_NAMES), "Fixture field-name contract changed")
        for cid in CASE_IDS:
            fixture = fixtures.get(cid)
            if not require(isinstance(fixture, dict), cid + ": missing fixture object"):
                continue
            state = fixture.get("initial_state")
            if cid not in STATE_IDS:
                require(state is None, cid + ": unexpected constructed history")
                continue
            if not require(isinstance(state, dict), cid + ": missing state-dependent precondition"):
                continue
            for field in ("requirement_id", "rule_version", "snapshot_revision", "source", "confirmation_status", "original_requirement", "conclusion_scope"):
                require(isinstance(state.get(field), str) and bool(state[field]), cid + ": missing precondition text " + field)
            for field in ("changes", "facts", "gaps", "question_history", "ordered_events", "manual_confirmation", "intentional_unknowns", "other_requirements_index"):
                require(isinstance(state.get(field), list), cid + ": missing precondition list " + field)
            require(isinstance(state.get("fields"), dict) and set(state["fields"]) == set(FIELD_NAMES), cid + ": precondition must contain the fourteen state fields")
            for gap in state.get("gaps", []) if isinstance(state.get("gaps"), list) else []:
                require(isinstance(gap, dict) and all(key in gap for key in ("id", "description", "priority", "stage", "status", "change_reason")), cid + ": malformed gap record")
    else:
        errors.append("fixtures.json must contain a fixtures object")
    checks.append("readable state-dependent synthetic fixture shapes")

    if isinstance(plan_doc, dict):
        require(plan_doc.get("case_denominator") == 20 and plan_doc.get("planned_total_runs") == 33, "Run-plan totals changed")
        require(plan_doc.get("required_retest_ids") == RETEST_IDS, "Run-plan retest set changed")
        planned = plan_doc.get("runs")
        expected = [(cid + "-initial", cid, "initial") for cid in CASE_IDS] + [(cid + "-retest", cid, "retest") for cid in RETEST_IDS]
        actual = [(row.get("plan_id"), row.get("case_id"), row.get("phase")) if isinstance(row, dict) else None for row in planned] if isinstance(planned, list) else []
        require(actual == expected, "Run-plan entries differ from the frozen 20+13 sequence")
    else:
        errors.append("run-plan.json must be an object")
    checks.append("frozen 33-run plan")

    manifest_text = read_text("SHA256SUMS")
    if manifest_text is not None:
        entries = {}
        for line in manifest_text.splitlines():
            match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
            if not require(match is not None, "Malformed SHA256SUMS line"):
                continue
            expected, relative = match.groups()
            posix = PurePosixPath(relative)
            if not require(not posix.is_absolute() and ".." not in posix.parts and "\\" not in relative and relative == posix.as_posix() and relative != "SHA256SUMS", "Unsafe manifest path"):
                continue
            require(relative not in entries, "Duplicate manifest member: " + relative)
            entries[relative] = expected
        actual_members = set(files) - {"SHA256SUMS"}
        require(set(entries) == actual_members, "SHA256SUMS file set mismatch; missing={} extra={}".format(sorted(actual_members - set(entries)), sorted(set(entries) - actual_members)))
        for relative, expected in entries.items():
            if relative in files:
                require(digest(files[relative]) == expected, "SHA256SUMS digest mismatch: " + relative)
    checks.append("complete SHA256SUMS file set and digests")

    private_roots = ("/" + "Users" + "/", "/" + "home" + "/", "C:" + "\\Users" + "\\")
    private_headers = tuple("-----BEGIN " + value + "-----" for value in ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY"))
    token_patterns = (
        re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    )
    blocked_names = {".env", "auth.json", "credentials.json", ".DS_Store", "stdout.jsonl", "stderr.txt"}
    blocked_parts = {"__pycache__", ".venv", "node_modules", "work", "outputs"}
    for relative, path in files.items():
        parts = PurePosixPath(relative).parts
        require(not any(part in blocked_parts for part in parts) and path.name not in blocked_names and path.suffix.lower() not in (".pem", ".key", ".pyc"), "Non-release artifact: " + relative)
        text = read_text(relative)
        if text is None:
            continue
        require(not any(prefix in text for prefix in private_roots), "Private absolute path in: " + relative)
        require(not any(header in text for header in private_headers) and not any(pattern.search(text) for pattern in token_patterns), "Possible credential material in: " + relative)
    checks.append("obvious private paths, credentials and non-release artifacts")

    return {"status": "passed" if not errors else "failed", "scope": "static package integrity only; no model behavior, human acceptance, license approval or publication is asserted", "file_count": len(files), "checks": checks, "errors": errors}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", nargs="?", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--json", action="store_true", help="print a machine-readable report")
    args = parser.parse_args()
    result = validate(args.package.resolve())
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print("Static package integrity: " + result["status"])
        for error in result["errors"]:
            print("- " + error)
        print(result["scope"])
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
