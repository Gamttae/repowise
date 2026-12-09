"""An unreachable file's own symbol findings fold into the file finding.

From #7208: a Java class in a package nothing reaches came back as two
findings, an ``unreachable_file`` for the file and an ``unused_export`` for
the class it declares (a JS file and its functions likewise, as
``unused_internal``), so totals counted one dead file twice. After the passes
settle and the confidence filter runs, a symbol finding whose file already
has an ``unreachable_file`` finding is dropped and its symbol names join the
file finding's evidence. A symbol finding whose file finding did not survive
is left alone, and an unused export in a reachable file is untouched.
"""

from __future__ import annotations

from pathlib import Path

from repowise.core.analysis.dead_code import DeadCodeAnalyzer, DeadCodeKind
from repowise.core.analysis.dead_code.analyzer import (
    _fold_symbol_findings_into_unreachable_files,
)
from repowise.core.analysis.dead_code.models import DeadCodeFindingData
from repowise.core.pipeline.incremental import build_repo_graph
from tests.unit.dead_code._helpers import _old_date

_PLUGIN = (
    "package com.example.shop;\n"
    "public final class ShopPlugin {\n"
    "    public static void main(String[] args) {\n"
    "        new Keeper().greet();\n"
    "    }\n"
    "}\n"
)

_KEEPER = (
    "package com.example.shop;\n"
    "public final class Keeper {\n"
    "    public void greet() {\n"
    "        System.out.println(\"hello\");\n"
    "    }\n"
    "}\n"
)

_EVENT = (
    "package com.example.shop.events;\n"
    "public final class ShopKeeperDespawnEvent {\n"
    "    public String name() {\n"
    "        return \"despawn\";\n"
    "    }\n"
    "}\n"
)

_EVENT_FILE = "src/main/java/com/example/shop/events/ShopKeeperDespawnEvent.java"


def _analyze(root: Path, files: dict[str, str], min_confidence: float):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    _parsed, source_map, builder, _s, _c = build_repo_graph(
        root, [], collect_sources=True, read_only=True
    )
    graph = builder.graph()
    stale = {"commit_count_90d": 0, "last_commit_at": _old_date(900), "age_days": 1200}
    analyzer = DeadCodeAnalyzer(
        graph,
        {node: dict(stale) for node, data in graph.nodes(data=True) if data.get("node_type") != "symbol"},
        parsed_files=builder._parsed_files,
        source_map=source_map,
        repo_root=root,
    )
    return analyzer.analyze(
        {"min_confidence": min_confidence, "detect_zombie_packages": False}
    )


def _fixture() -> dict[str, str]:
    return {
        "src/main/java/com/example/shop/ShopPlugin.java": _PLUGIN,
        "src/main/java/com/example/shop/Keeper.java": _KEEPER,
        _EVENT_FILE: _EVENT,
    }


def test_symbol_findings_fold_into_their_unreachable_file(tmp_path):
    report = _analyze(tmp_path, _fixture(), 0.0)

    file_findings = [
        f
        for f in report.findings
        if f.kind is DeadCodeKind.UNREACHABLE_FILE and f.file_path == _EVENT_FILE
    ]
    assert len(file_findings) == 1, report.findings
    assert not [
        f
        for f in report.findings
        if f.kind in (DeadCodeKind.UNUSED_EXPORT, DeadCodeKind.UNUSED_INTERNAL)
        and f.file_path == _EVENT_FILE
    ], report.findings
    assert any(
        "ShopKeeperDespawnEvent" in line for line in file_findings[0].evidence
    ), file_findings[0].evidence


def test_unused_export_in_a_reachable_file_is_untouched(tmp_path):
    report = _analyze(
        tmp_path,
        {
            "src/main.js": 'import { used } from "./util.js";\nused();\n',
            "src/util.js": (
                "export function used() {\n  return 1;\n}\n"
                "export function neverUsed() {\n  return 2;\n}\n"
            ),
        },
        0.0,
    )
    util_file = "src/util.js"
    assert not [
        f
        for f in report.findings
        if f.kind is DeadCodeKind.UNREACHABLE_FILE and f.file_path == util_file
    ], report.findings
    assert any(
        f.kind in (DeadCodeKind.UNUSED_EXPORT, DeadCodeKind.UNUSED_INTERNAL)
        and f.file_path == util_file
        and f.symbol_name == "neverUsed"
        for f in report.findings
    ), report.findings


def _finding(kind: DeadCodeKind, file_path: str, symbol: str | None) -> DeadCodeFindingData:
    return DeadCodeFindingData(
        kind=kind,
        file_path=file_path,
        symbol_name=symbol,
        symbol_kind="class" if symbol else None,
        confidence=0.9,
        reason="test",
        last_commit_at=None,
        commit_count_90d=0,
        lines=5,
        evidence=[],
        safe_to_delete=False,
        primary_owner=None,
        age_days=None,
    )


def test_a_symbol_finding_whose_file_finding_did_not_survive_stays():
    file_row = _finding(DeadCodeKind.UNREACHABLE_FILE, "a/Dead.java", None)
    folded = _finding(DeadCodeKind.UNUSED_EXPORT, "a/Dead.java", "Dead")
    orphaned = _finding(DeadCodeKind.UNUSED_EXPORT, "b/Loose.java", "Loose")

    out = _fold_symbol_findings_into_unreachable_files([file_row, folded, orphaned])

    assert out == [file_row, orphaned]
    assert any("Dead" in line for line in file_row.evidence), file_row.evidence
