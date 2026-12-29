# dngrams

[![tests](https://github.com/benmld/dngrams/actions/workflows/tests.yml/badge.svg)](https://github.com/benmld/dngrams/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Find more DNS records using ngrams and zone frequencies.**

`dngrams` takes a list of *known* subdomains and learns their naming patterns to
produce a focused brute-force candidate list instead of blasting a generic
wordlist at every zone. It has two complementary models and performs **no DNS
lookups**; it only generates candidate names for you to resolve with your own
tooling.

- **`freq`** (zone-fill) finds the busiest zones (those with the most known
  hosts beneath them) and, under each,
  tries a **frequency-ranked** wordlist of the labels seen in the input. The
  wordlist is drawn from the *subdomain part* only (apex/TLD labels never leak
  in) and is garbage-filtered (numeric/IP noise, non-DNS labels). This is the
  classic `<wordlist>.apex.tld` sweep; best for new hosts at or near the apex.
- **`ngram`** (pattern model) — learns which labels tend to sit to the *left* of
  other labels (`dev` often precedes `iiot`), then emits ranked
  `predecessor.context.root` candidates with probabilities; best for finding
  siblings of deep, multi-label hosts.

Run one generator by naming it, or **omit the name to run both** with their
default settings into a single output.

There is also a **`zones`** helper mode that just emits the ranked zone list.
Save/trim it and feed it back with `freq --zones` to **decouple the zones you
fill from the labels you try** — e.g. take target zones from a handful of
interesting hosts, but draw the wordlist from your full corpus.

Root parsing is Public-Suffix-aware by default (a baked-in suffix list), and can
be scoped to your own **roots** which is a a plain list of apex domains that allows 
each apex to be parsed off like a TLD and only the part to its left is guessed.

---

## Install

Requires Python ≥ 3.10. No third-party dependencies.

```bash
# from a clone
git clone https://github.com/benmld/dngrams
cd dngrams
pip install .

# or, without installing, run the module directly
python -m dngrams freq -i subs.txt
```

Installing exposes a `dngrams` console command.

---

## Quick start

```bash
# both generators, default settings (no mode name)
dngrams -i subs.txt -r roots.txt -o candidates.txt

# zone-fill only: 20 busiest zones x the 2000 most common labels
dngrams freq -i subs.txt -r roots.txt --top-zones 20 --top-tokens 2000

# pattern model only: ranked, high-confidence guesses with probabilities
dngrams ngram -i subs.txt -r roots.txt --context 1 --min-prob 0.5 -p

# read from stdin
cat subs.txt | dngrams freq

# targeted workflow: zones from one list, wordlist from another
dngrams zones -i interesting.txt -r roots.txt > zones.txt
dngrams freq  -i all_subs.txt    -r roots.txt --zones zones.txt
```

> Short/legacy spellings still work as aliases: `-i`=`-dl`/`--domain-list`,
> `--top-zones`=`-tn`/`--top-number`, `--context`=`-g`/`--grams`,
> `--min-prob`=`-pt`/`--prob-threshold`.

Output is **results only** on stdout (nothing on stderr unless there's an
error), so it pipes cleanly:

```bash
dngrams freq -i subs.txt | sort -u | dnsx   # resolve with your own tool
```

---

## How it works

Every FQDN is split into a **root** (parsed off like a TLD apex) and a
**subdomain part** (everything to its left). The subdomain part is tokenized on
`.` by default.

```
app.stratus.example.com
└───────────┘ └─────┘
  subdomain     root
```

With `--roots stratus.example.com`, `stratus.example.com` is the root and `app` is the
subdomain part dngrams learns from and guesses. Without `--roots`, the root is
the registrable domain found via the public-suffix list (here `example.com`).

### ngram mode

For each observed name, the tokens are read left→right (leftmost label is the
deepest). The model counts, for every window of `N` tokens, which token appears
immediately to its **left**:

```
P(left_neighbor | window)
```

Candidates are then materialized from every learned production whose
probability clears the threshold:

```
context "dev-staging"  ->  predicts "portal"  (p = 0.90)
candidate:  portal.dev-staging.example.com
```

> You can only learn to predict `dev` for `stage.example.com` if
> `dev.stage.example.com` was actually observed — the model never invents
> relationships it hasn't seen.

### freq mode

Each zone is scored by how many input hosts live beneath it (its *host count*).
The top `--top-zones` zones (default 10) are then expanded with the label
wordlist, ordered most-frequent first. `--top-zones` also accepts a rank range,
so `--top-zones 20-30` fills only the zones ranked 20th–30th busiest (skipping
the top 19):

```
busiest zone: stage.example.com
  ->  api.stage.example.com
      app.stage.example.com
      dev.stage.example.com
      ...
```

The wordlist is built from the **subdomain-part** labels of the input (so apex
and TLD labels like `com` never enter it) and filtered for garbage — labels
shorter than `--min-label-len`, non-DNS labels, and all-numeric / dashed-IPv4
noise (keep those with `--keep-numeric`, or disable filtering with
`--no-filter`). Use `--top-tokens K` to cap the wordlist to the K most frequent
labels (total candidates ≈ `K × --top-zones`); the default uses every label, at
the cost of also sweeping rare long-tail labels.

### Targeted zones (`zones` + `freq --zones`)

By default `freq` takes both the zones to fill **and** the wordlist from the
same `-i` input. The `zones` helper mode and the `freq --zones` flag let you
split those apart:

```bash
# 1. derive target zones from a focused set of hosts (ranked, busiest first)
dngrams zones -i interesting.txt -r roots.txt > zones.txt

# 2. fill exactly those zones, but with the wordlist from the FULL corpus
dngrams freq -i all_subs.txt -r roots.txt --zones zones.txt
```

This is useful when a small set of hosts tells you *where* to look (say, the
subdomains that CNAME to a takeover-prone provider) but you want the *richer*
vocabulary learned from every host you know. Zones listed in the file need not
appear in `-i` at all — they are filled regardless. `zones` output is a plain
list (one per line; `#` comments and blank lines are ignored on read-back), and
a `zone<TAB>count` line is also accepted, so you can trim it by hand first.

---

## Roots / scope (`-r`)

Pass `--roots FILE` with a plain list of apex domains to treat like TLDs — one
per line; blank lines and `#` comments ignored; an optional leading `*.` is
stripped:

```
stratus.example.com
example.com
```

Matching is longest-suffix, so `app.stratus.example.com` resolves to the more
specific `stratus.example.com` (subdomain part `app`), while `sgportal.example.com`
falls back to `example.com`. Hosts matching no listed root fall back to normal
registered-root parsing via the public-suffix list.

- In **ngram** mode, guessing happens strictly to the left of each apex.
- In **freq** mode, the apex itself becomes an enumeration target (you *want*
  `<label>.stratus.example.com`).

---

## Root parsing precedence

1. `--roots` match (apex parsed off like a TLD)
2. `-sl/--suffix-list FILE` (external public-suffix list)
3. baked-in `tld_suffixes` module (default)

The public-suffix list is always used, so multi-label suffixes resolve
correctly (`www.bbc.co.uk` → `bbc.co.uk`, `shop.foo.com.br` → `foo.com.br`).

---

## Options

Run `dngrams -h` for the grouped, self-documenting help. Legacy flag spellings
remain valid as aliases (shown in parentheses).

### Common (both generators)

| Flag | Default | Description |
|------|---------|-------------|
| `-i, --input` (`-dl`, `--domain-list`) | stdin | known subdomains, one per line |
| `-r, --roots` | — | in-scope apex domains to treat as roots, one per line |
| `-o, --output` | stdout | output file |
| `-d, --delimiter` | `.` | extra label-splitting character (repeatable) |
| `-sl, --suffix-list` | baked-in | external public-suffix list |

### `freq` (zone-fill)

| Flag | Default | Description |
|------|---------|-------------|
| `--zones FILE` | — | fill exactly the zones in FILE (one per line); wordlist still from `-i` |
| `--top-zones N\|A-B` (`-tn`) | `10` | fill the busiest N zones, or ranks A–B (e.g. `20-30`); `0` = all |
| `--top-tokens` | all | cap wordlist to the K most frequent labels |
| `--min-label-len` | `2` | drop labels shorter than N characters |
| `--keep-numeric` | off | keep all-numeric / dashed-IPv4 labels |
| `--no-filter` | off | keep every label, no garbage filtering |

### `zones` (emit the ranked zone list)

Takes the common input/root/filter flags. Prints one zone per line, busiest
first; `--top-zones` caps or windows it (`N` or `A-B`; default: all zones).
`--no-filter` /
`--keep-numeric` control whether zones with numeric / dashed-IPv4 labels are
dropped as noise.

### `ngram` (pattern model)

| Flag | Default | Description |
|------|---------|-------------|
| `-n, --context` (`-g`, `--grams`) | `1` | number of trailing context labels |
| `--min-prob` (`-pt`, `--prob-threshold`) | `0.5` | keep predictions with probability ≥ P |
| `-p, --prob` | off | append probability as `candidate,probability` |

---

## Regenerating the suffix list

`dngrams/tld_suffixes.py` is generated from a public suffix enumeration. To
refresh it from a newer list:

```bash
python scripts/build_suffixes.py path/to/suffixes.txt -o dngrams/tld_suffixes.py
```

---

## Development

```bash
python -m unittest discover -s tests -v
```

---

## Responsible use

`dngrams` only *generates* candidate names; it never queries DNS or touches any
host. Only enumerate and test assets you are authorized to assess (e.g. targets
within a bug-bounty program's defined scope). See [DISCLAIMER.md](DISCLAIMER.md)
for the full disclaimer and limitation of liability.

---

## License

MIT — see [LICENSE](LICENSE).
