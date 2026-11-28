# Changelog

All notable changes to crosslabel-graph-check are documented here.

## 0.1.1

- Depend on Crosslabel 0.1.1 (git commit `5f926442`). Side records include `offset_unit` (`codepoint`). Each Crosslabel span also includes `start_utf16`, `end_utf16`, `start_utf8`, and `end_utf8`.
- Those four indexes are copied when the detector sends them. An older Crosslabel result omits them; they are computed from the answer so the record shape stays the same. `start` and `end` remain Unicode code points.
- SharePoint list items gain an `OffsetUnit` column. `FlaggedSpans` stays a multiline text column (63,999 characters) and `OffsetUnit` a single line (255). The list write is still opt-in. The side record is not stored on a Graph open extension or extended property, and the default write-back stays local.

## 0.1.0

- Initial public release.
