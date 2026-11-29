# Cisco release dates and selected caveat context

The [source-backed findings](2026-11-29-cisco-release-context.json) record Cisco
17.12 software release dates as `not_established` from the public release-note
page and Catalyst 9300 complete-book PDF. The page's 2026-08-05 update, PDF's
2023-07-28 first-publication date and 2026-03-27 modification date describe
documents. None becomes a software release date. The catalogue keeps
`release_date: null` and its compatible `date_status: unknown` representation.
This is a bounded source finding, not a claim that no public source can exist.

17.12.7a has `build_reason: defect_fix` from the 9300 resolved-caveat section,
with identifiers CSCwq38052, CSCwr19236 and CSCws65396 and short quoted headline
excerpts. Its new `basis: resolved_caveats` records fix contents without claiming
which earlier release introduced the defects. The evidence applies to the 9300
chapter; it is not transferred to Catalyst 9200. This does not establish a
corrective respin, exclude security fixes or supply a release date.

| Release | Listed resolved caveats in 9300 chapter |
| --- | ---: |
| 17.12.1 | 1 |
| 17.12.2 | 5 |
| 17.12.3 | 7 |
| 17.12.4 | 1 |
| 17.12.5 | 9 |
| 17.12.6 | 3 |
| 17.12.7 | Unknown; no dedicated table observed |
| 17.12.7a | 3 |
| 17.12.8 | 0 explicitly listed |

These are **Cisco-selected listings, context only, not cross-vendor comparable**.
They include security caveats where listed and are not total fixed-bug counts.
An explicitly empty table means zero listed entries; absent tables remain
unknown. Counts do not feed annual reliability metrics or vendor rankings.

Source URLs, table locators, retrieval time and SHA-256 are retained in the JSON
packet. Fingerprints cover serialized public tool excerpts, not original Cisco
bytes; cached tool returns stay outside Git. Existing access restrictions were
respected. Independent human evidence review remains pending. Counts describe
disclosure and collection, not vendor quality. No denominator or new rate is
established. Earlier dated round-six packets remain unchanged as historical
records; this finding supersedes their 17.12.7a reason assessment.
