# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/) and this project adheres to
[Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-19

### Added
- `zones` helper mode: emit the ranked zone list (busiest first, one per line)
  for a corpus, so it can be saved, trimmed, and reused. Honors the input/root
  and filter flags; `--top-zones N` caps it (default: all zones).
- `freq --zones FILE`: fill exactly the zones listed in FILE instead of ranking
  zones from the input, while the wordlist still comes from `-i`. This decouples
  *where* to look (an explicit zone list) from *what* to try (labels learned
  from any corpus) — e.g. target zones from a handful of interesting hosts, but
  draw the vocabulary from the full corpus.

### Changed
- `--top-zones` now accepts a rank range as well as a count: `A-B` fills the
  zones ranked A through B inclusive (e.g. `20-30`), `A-` fills A through the
  last, `-B`/`N` the busiest N, and `0` all. Plain `N` is unchanged.
- `--top-zones` now defaults per mode: 10 for `freq`, all zones for `zones`
  (`0` still means all). `freq --zones` ignores it.

## [0.1.0] - 2026-11-22

### Added
- `ngram` generator: positional n-gram model over DNS labels that predicts the
  label to the left of a context window and emits ranked candidates with
  probabilities (`--context`, `--min-prob`, `-p/--prob`).
- `freq` generator: ranks zones by how many known hosts sit beneath them and
  fills the busiest ones
  with a frequency-ordered wordlist. The wordlist is drawn from subdomain-part
  labels only (apex/TLD labels never leak in) and garbage-filtered (numeric /
  dashed-IPv4 noise, non-LDH labels, `--min-label-len`). Bounded with
  `--top-zones` (default 10) and `--top-tokens`; `--keep-numeric` / `--no-filter`
  relax the filtering.
- Default behavior with no generator named: run both and write to one output.
- Public-Suffix-aware root parsing with a baked-in `tld_suffixes` module;
  `-sl/--suffix-list` to supply an alternative list.
- `-r/--roots`: scope parsing to a plain list of apex domains (one per line,
  optional leading `*.`), each treated as a root and parsed off like a TLD.
- `-i/--input` (stdin default), `-o/--output`, repeatable `-d/--delimiter`,
  results-only output. Legacy flag spellings (`-dl`, `-tn`, `-g`, `-pt`) kept
  as aliases.
- `scripts/build_suffixes.py` to regenerate the baked-in suffix module.
