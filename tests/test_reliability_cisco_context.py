"""Resolved caveats describe selected fix contents, never release dates or rates."""

import json
from pathlib import Path

from infrastructure_impact.application import release_reliability as rr

ROOT = Path(__file__).resolve().parents[1]


def test_cisco_context_retains_unknown_dates_and_selected_listing_counts():
    packet = json.loads((ROOT / "docs/research/2026-11-29-cisco-release-context.json").read_text())
    report = rr.build_report(publication=None, generated_at=packet["recorded_at"])
    releases = [r for r in report["catalogue"]["releases"] if r["vendor"] == "cisco"]
    assert all(r["release_date"] is None and r["date_status"] == "unknown" for r in releases)
    assert {r["version"] for r in packet["release_date_findings"]} == {
        r["version"] for r in releases
    }
    assert all(r["status"] == "not_established" for r in packet["release_date_findings"])
    assert all(r["sources_tried"] for r in packet["release_date_findings"])
    assert packet["unlisted_versions"][0]["version"] == "17.12.7"
    assert packet["unlisted_versions"][0]["count"] is None
    counts = {r["version"]: r for r in packet["resolved_caveat_context"]}
    assert {v: r["count"] for v, r in counts.items()} == {
        "17.12.1": 1,
        "17.12.2": 5,
        "17.12.3": 7,
        "17.12.4": 1,
        "17.12.5": 9,
        "17.12.6": 3,
        "17.12.7a": 3,
        "17.12.8": 0,
    }
    for row in counts.values():
        assert row["count"] == len(set(row["caveat_ids"]))
        assert row["context_only"] and not row["cross_vendor_comparable"]
        assert row["listing_basis"] == "Cisco-selected listings"
        assert row["evidence"]
    fact = next(r for r in releases if r["version"] == "17.12.7a")
    assert fact["build_reason"] == "defect_fix"
    (proof,) = fact["build_reason_evidence"]
    assert proof["basis"] == "resolved_caveats" and proof["predecessor"] is None
    assert proof["platforms_stated"] == ["Catalyst 9300"]
    assert {e["locator"].split(" / ")[-1] for e in proof["evidence"]} == {
        "CSCwq38052",
        "CSCwr19236",
        "CSCws65396",
    }
    assert any(r.get("build_reason") == "defect_fix" for r in report["review_packet"])
    assert all(m["rate"] is None for r in report["annual"] for m in r["metrics"].values())
