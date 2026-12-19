"""
dngrams — intelligent DNS wordlist generation for subdomain enumeration.

Two generators:
  ngram  Learn positional token patterns from observed subdomains and prepend
         statistically likely labels to generate new candidates.
  freq   Build a wordlist from the tokens seen in the subdomain parts of the
         input (apex/TLD labels excluded; IP/numeric and other garbage
         filtered), then fill the top-N busiest zones with it. 'freq --zones
         FILE' instead fills exactly the zones in FILE.

Plus a helper mode:
  zones  Emit the ranked zone list for reuse with 'freq --zones', so the zones
         to fill and the labels to try can come from different inputs.

Name one generator to run only it; with no name, both run on default settings
and their candidates are written to a single output.

This tool only generates candidate names. It performs NO DNS lookups.
"""

import argparse
import os
import re
import sys
from collections import Counter, defaultdict

# Valid LDH DNS label (letters/digits/hyphen, no leading/trailing hyphen).
_LDH = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
# IPv4 written with hyphens, e.g. 10-1-2-3 (reverse-DNS / host-naming noise).
_IP4DASH = re.compile(r"^\d{1,3}(?:-\d{1,3}){3}$")


def freq_token_ok(tok, min_len=2, keep_numeric=False):
    """Reject garbage wordlist tokens: too short, non-LDH, or (by default)
    purely numeric / dashed-IPv4 noise."""
    if len(tok) < min_len:
        return False
    if not _LDH.match(tok):
        return False
    if not keep_numeric and (tok.isdigit() or _IP4DASH.match(tok)):
        return False
    return True


# Baked-in public-suffix data. Prefer a normal package import; fall back to a
# file-path load for when cli.py is run as a loose script.
def _load_baked_suffixes():
    mod = None
    try:
        from . import tld_suffixes as mod            # installed / package run
    except Exception:
        try:
            import importlib.util
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "tld_suffixes.py")
            spec = importlib.util.spec_from_file_location("tld_suffixes", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        except Exception:
            return None, 1
    try:
        return mod.SUFFIXES, mod.MAX_DEPTH
    except Exception:
        return None, 1


DEFAULT_SUFFIXES, DEFAULT_MAX_DEPTH = _load_baked_suffixes()


# Shared helpers
def read_lines(path):
    """Yield cleaned, lowercased FQDNs from a file or stdin."""
    if path:
        fh = open(path, "r", encoding="utf-8", errors="replace")
    else:
        fh = sys.stdin
    try:
        for raw in fh:
            name = raw.strip().lower().rstrip(".")
            if name:
                yield name
    finally:
        if path:
            fh.close()


def load_suffixes(path):
    """
    Load a public-suffix list (one suffix per line, leading dot optional,
    e.g. '.co.uk', '.com.br', '.com', IDN allowed).  Footnote markers such
    as '[71]' are stripped.  Returns (set_of_label_tuples, max_label_depth).
    """
    suffixes = set()
    max_depth = 1
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            s = raw.strip()
            if not s:
                continue
            if "[" in s:                      # drop wiki footnotes like [41]
                s = s[: s.index("[")]
            s = s.strip().lstrip(".").rstrip(".").lower()
            if not s:
                continue
            labels = tuple(s.split("."))
            if all(labels):                   # reject empty label components
                suffixes.add(labels)
                max_depth = max(max_depth, len(labels))
    return suffixes, max_depth


def load_roots(path):
    """
    Load in-scope roots (apexes) to parse off like a TLD, from a plain list:
    one host per line; blank lines and '#' comments are ignored; an optional
    leading '*.' is stripped, so '*.stratus.abb.com' becomes the apex
    'stratus.abb.com'. Returns (set_of_label_tuples, max_label_depth).
    """
    roots = set()
    max_depth = 1
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            host = s[2:] if s.startswith("*.") else s
            host = host.lower().rstrip(".")
            if not host or "*" in host or "/" in host or " " in host or "." not in host:
                continue
            labels = tuple(host.split("."))
            if all(labels):
                roots.add(labels)
                max_depth = max(max_depth, len(labels))
    return roots, max_depth


def load_zones(path):
    """
    Load target zones for `freq --zones`, from a plain list: one zone per line;
    blank lines and '#' comments ignored. Only the first whitespace-separated
    field is read, so a 'zone<TAB>count' line (as some tools emit) also works.
    Order is preserved and duplicates are dropped. Returns a list of zones.
    """
    zones = []
    seen = set()
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            zone = s.split()[0].lower().rstrip(".")
            if zone and zone not in seen:
                seen.add(zone)
                zones.append(zone)
    return zones


def parse_top_zones(value):
    """
    Parse a --top-zones value into a 1-indexed, inclusive (start, end) rank
    window over the host-count-ranked zone list. Accepts:
      N      the busiest N zones (ranks 1..N); N=0 means all
      A-B    ranks A through B inclusive
      A-     ranks A through the last zone
      -B     ranks 1 through B (same as B)
    'end' is None meaning 'through the last zone'. Raises an argparse error on
    malformed input so the CLI reports it cleanly.
    """
    s = str(value).strip()
    try:
        if s in ("", "0"):
            return (1, None)
        if "-" in s:
            a, _, b = s.partition("-")
            start = int(a) if a.strip() else 1
            end = int(b) if b.strip() else None
        else:
            start, end = 1, int(s)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"invalid --top-zones value {value!r}: use N, A-B, A-, or -B")
    if start < 1 or (end is not None and end < 1):
        raise argparse.ArgumentTypeError(
            "--top-zones ranks must be >= 1 (use 0 for all zones)")
    if end is not None and end < start:
        raise argparse.ArgumentTypeError(
            f"--top-zones end ({end}) must be >= start ({start})")
    return (start, end)


def apex_root(fqdn, roots, max_depth):
    """Longest in-scope root that is a suffix of fqdn, returned as-is, else None."""
    labels = fqdn.split(".")
    for k in range(min(len(labels), max_depth), 0, -1):
        if tuple(labels[-k:]) in roots:
            return ".".join(labels[-k:])
    return None


def left_of_root(fqdn, root):
    """Everything to the left of root ('' if fqdn is the root itself)."""
    if fqdn == root or not fqdn.endswith("." + root):
        return ""
    return fqdn[: -(len(root) + 1)]


def registered_root(fqdn, suffixes=None, max_depth=1):
    """
    Registered (registrable) root = longest matching public suffix + 1 label.

    A suffix set is normally always supplied (the baked-in list). The
    suffixes=None path is only a defensive fallback for a broken install with
    no suffix data: it assumes a single-label TLD (last two labels). If the
    whole name is itself a public suffix (or is too short), it is returned
    unchanged.
    """
    labels = fqdn.split(".")
    if suffixes:
        best = 0
        for k in range(min(len(labels), max_depth), 0, -1):
            if tuple(labels[-k:]) in suffixes:
                best = k
                break
        if best == 0:                         # unknown TLD -> assume 1 label
            best = 1
    else:
        best = 1                              # no suffix data -> assume 1-label TLD
    root_len = best + 1
    if root_len > len(labels):
        return fqdn
    return ".".join(labels[-root_len:])


def tokenize(text, delimiters):
    """Split text into tokens on any of the delimiter characters."""
    if not text:
        return []
    tokens = [text]
    for d in delimiters:
        nxt = []
        for t in tokens:
            nxt.extend(t.split(d))
        tokens = nxt
    return [t for t in tokens if t]


def open_output(path):
    return open(path, "w", encoding="utf-8") if path else sys.stdout


def make_root_resolver(args):
    """
    Return root_of(fqdn) -> (root, is_apex).

    If --roots is given and a root matches, it is parsed off like a TLD apex
    (is_apex=True). Otherwise the registered root is found with the public-suffix
    list: an external one via -sl/--suffix-list, else the baked-in tld_suffixes.
    """
    roots, roots_depth = (load_roots(args.roots)
                          if getattr(args, "roots", None) else (None, 1))
    if args.suffix_list:
        sfx, md = load_suffixes(args.suffix_list)
    else:
        sfx, md = DEFAULT_SUFFIXES, DEFAULT_MAX_DEPTH

    def root_of(fqdn):
        if roots:
            r = apex_root(fqdn, roots, roots_depth)
            if r is not None:
                return r, True
        return registered_root(fqdn, sfx, md), False

    return root_of


# Mode: ngram
def run_ngram(args, out=None, fqdns=None):
    delimiters = args.delimiter or ["."]
    N = args.grams
    threshold = args.prob_threshold
    root_of = make_root_resolver(args)

    if fqdns is None:
        fqdns = list(read_lines(args.domain_list))

    # Each training example is the token sequence of the subdomain part,
    # read left->right exactly as written (leftmost label = deepest).
    sequences = []
    for fqdn in fqdns:
        root, _ = root_of(fqdn)
        seq = tokenize(left_of_root(fqdn, root), delimiters)
        if seq:
            sequences.append((seq, root))

    # Model: given a window of N consecutive tokens, what token precedes it
    # (sits immediately to its left)?  P(left_neighbor | window)
    # Also remember which roots each context was observed under.
    model = defaultdict(Counter)
    ctx_roots = defaultdict(set)
    for seq, root in sequences:
        for j in range(1, len(seq) - N + 1):
            context = tuple(seq[j:j + N])
            model[context][seq[j - 1]] += 1
            ctx_roots[context].add(root)

    # Generate: for every learned context, prepend each predecessor whose
    # conditional probability >= threshold, under each root it was seen with.
    # candidate = predecessor . context . root   (carries no labels to the
    # right of the context window).
    seen = set()
    rows = []  # (candidate, prob)
    for context, counter in model.items():
        total = sum(counter.values())
        for predecessor, count in counter.items():
            prob = count / total
            if prob < threshold:
                continue
            stem = predecessor + "." + ".".join(context)
            for root in ctx_roots[context]:
                candidate = stem + "." + root
                if candidate in seen:
                    continue
                seen.add(candidate)
                rows.append((candidate, prob))

    rows.sort(key=lambda r: (-r[1], r[0]))

    own = out is None
    if own:
        out = open_output(args.output)
    try:
        for candidate, prob in rows:
            if args.prob:
                out.write(f"{candidate},{round(prob, 4)}\n")
            else:
                out.write(f"{candidate}\n")
    finally:
        if own and args.output:
            out.close()


# Shared: walk the input once, counting hosts-per-zone and label frequencies.
def count_zones_and_tokens(fqdns, root_of, delimiters, do_filter, min_len,
                           keep_numeric):
    """
    For each FQDN, split it into a root (parsed off like a TLD) and a subdomain
    part. Return (host_counts, token_freq):
      host_counts  Counter of zone -> number of input hosts beneath it. Every
                   ancestor zone deeper than the root gets +1. For a wildcard
                   scope root the apex itself counts (it is an enumeration
                   target); for a registered root it is only a parsing boundary.
      token_freq   Counter of wordlist label -> frequency. Tokens come from the
                   SUBDOMAIN PART only (apex/TLD labels can never enter), and
                   garbage (numeric/IP noise, non-LDH, too short) is dropped
                   unless do_filter is False.
    """
    host_counts = Counter()
    token_freq = Counter()
    for fqdn in fqdns:
        labels = fqdn.split(".")
        root, is_apex = root_of(fqdn)
        root_len = len(root.split("."))

        for tok in tokenize(left_of_root(fqdn, root), delimiters):
            if do_filter and not freq_token_ok(tok, min_len, keep_numeric):
                continue
            token_freq[tok] += 1

        lowest = len(labels) - root_len + (1 if is_apex else 0)
        for start in range(1, lowest):
            zone = ".".join(labels[start:])
            host_counts[zone] += 1
    return host_counts, token_freq


# Mode: zones — emit the ranked zone list (busiest first), one per line, for
# reuse with `freq --zones`. Garbage zone labels (numeric / dashed-IPv4) are
# dropped unless --no-filter / --keep-numeric is given.
def run_zones(args, out=None, fqdns=None):
    delimiters = args.delimiter or ["."]
    root_of = make_root_resolver(args)
    if fqdns is None:
        fqdns = list(read_lines(args.domain_list))

    do_filter = not args.no_filter
    host_counts, _ = count_zones_and_tokens(
        fqdns, root_of, delimiters, do_filter, args.min_label_len,
        args.keep_numeric)
    if not host_counts:
        return

    ranked = host_counts.most_common()
    # zones mode lists ALL zones by default; --top-zones caps/windows it.
    start, end = (1, None) if args.top_number is None else args.top_number
    ranked = ranked[start - 1:end]

    own = out is None
    if own:
        out = open_output(args.output)
    try:
        for zone, _count in ranked:
            # Drop zones whose deepest label is garbage (IP/numeric noise).
            if do_filter and not freq_token_ok(zone.split(".", 1)[0], 1,
                                               args.keep_numeric):
                continue
            out.write(f"{zone}\n")
    finally:
        if own and args.output:
            out.close()


# Mode: freq
def run_freq(args, out=None, fqdns=None):
    delimiters = args.delimiter or ["."]
    root_of = make_root_resolver(args)

    if fqdns is None:
        fqdns = list(read_lines(args.domain_list))

    host_counts, token_freq = count_zones_and_tokens(
        fqdns, root_of, delimiters, not args.no_filter, args.min_label_len,
        args.keep_numeric)

    if args.zones_file:
        # Target zones come from the file; the wordlist still comes from -i.
        # This decouples WHERE to look (explicit zones) from WHAT to try (the
        # labels learned from the input).
        ranked = [(z, 0) for z in load_zones(args.zones_file)]
    else:
        if not host_counts:
            return
        # Rank zones by host count, then take the requested rank window
        # (default: the busiest 10).
        ranked = host_counts.most_common()
        start, end = (1, 10) if args.top_number is None else args.top_number
        ranked = ranked[start - 1:end]

    if not ranked or not token_freq:
        return

    # Wordlist ordered by frequency (most common first); ties broken
    # alphabetically. --top-tokens keeps only the K most frequent (default: all).
    tokens_ranked = [t for t, _ in sorted(token_freq.items(),
                                           key=lambda kv: (-kv[1], kv[0]))]
    if args.top_tokens and args.top_tokens > 0:
        tokens_ranked = tokens_ranked[:args.top_tokens]

    own = out is None
    if own:
        out = open_output(args.output)
    seen = set()
    try:
        for zone, _count in ranked:
            for tok in tokens_ranked:
                candidate = f"{tok}.{zone}"
                if candidate in seen:
                    continue
                seen.add(candidate)
                out.write(f"{candidate}\n")
    finally:
        if own and args.output:
            out.close()


# CLI
def build_parser():
    p = argparse.ArgumentParser(
        prog="dngrams",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Generate DNS brute-force wordlists from a list of known subdomains.\n"
            "No DNS lookups are performed - it only prints candidate names.\n"
            "\n"
            "generators:\n"
            "  freq   Zone-fill. Under each of the busiest zones, try a\n"
            "         frequency-ranked wordlist of every label seen in the input.\n"
            "         This is the classic '<wordlist>.apex' sweep; best for finding\n"
            "         new hosts at or near the apex.\n"
            "  ngram  Pattern model. Learn how existing labels are composed and\n"
            "         prepend statistically likely new labels; best for finding\n"
            "         siblings of deep, multi-label hosts.\n"
            "\n"
            "helper mode:\n"
            "  zones  Emit the ranked zone list (busiest first), one per line, so\n"
            "         you can save/trim it and feed it back via 'freq --zones'.\n"
            "         This decouples WHERE to look (an explicit zone list) from\n"
            "         WHAT to try (the labels learned from -i).\n"
            "\n"
            "Name one generator to run only it, or omit the name to run BOTH freq\n"
            "and ngram with their default settings into one output."
        ),
        epilog=(
            "examples:\n"
            "  # run BOTH generators on defaults over a scope's known subdomains\n"
            "  dngrams -i subs.txt -r roots.txt -o candidates.txt\n"
            "\n"
            "  # zone-fill only: 20 busiest zones x the 2000 most common labels\n"
            "  dngrams freq -i subs.txt -r roots.txt --top-zones 20 --top-tokens 2000\n"
            "\n"
            "  # pattern model only: condition on 2 context labels, keep p >= 0.3\n"
            "  dngrams ngram -i subs.txt -r roots.txt --context 2 --min-prob 0.3\n"
            "\n"
            "  # targeted workflow: derive zones from one list, fill them from another\n"
            "  dngrams zones -i interesting.txt -r roots.txt > zones.txt\n"
            "  dngrams freq  -i all_subs.txt   -r roots.txt --zones zones.txt\n"
        ),
    )
    p.add_argument("mode", nargs="?", choices=["freq", "ngram", "zones"],
                   default=None, metavar="[freq|ngram|zones]",
                   help="which generator to run; omit to run both freq and "
                        "ngram on defaults. 'zones' just emits the ranked zone "
                        "list for reuse with 'freq --zones'")

    common = p.add_argument_group("input / output")
    common.add_argument("-i", "--input", "-dl", "--domain-list",
                        dest="domain_list", default=None, metavar="FILE",
                        help="known subdomains, one per line (default: stdin)")
    common.add_argument("-r", "--roots", default=None, metavar="FILE",
                        help="in-scope apex domains to treat as roots, one per "
                             "line (optional leading '*.'); each is parsed off "
                             "like a TLD so labels are counted/placed beneath it")
    common.add_argument("-o", "--output", default=None, metavar="FILE",
                        help="write candidates here (default: stdout)")
    common.add_argument("-d", "--delimiter", action="append", default=None,
                        metavar="CHAR",
                        help="extra label-splitting character, repeatable "
                             "(default: '.' only; e.g. -d - also splits on hyphen)")

    common.add_argument("-sl", "--suffix-list", default=None, metavar="FILE",
                        help="public-suffix list to use for finding the apex/TLD "
                             "instead of the built-in one")

    g = p.add_argument_group("freq generator (zone-fill)")
    g.add_argument("--zones", dest="zones_file", default=None, metavar="FILE",
                   help="fill exactly the zones listed in FILE (one per line, "
                        "e.g. from 'dngrams zones') instead of ranking zones "
                        "from the input; the wordlist still comes from -i")
    g.add_argument("--top-zones", "-tn", "--top-number", dest="top_number",
                   type=parse_top_zones, default=None, metavar="N|A-B",
                   help="which zones to fill, by host-count rank: N = busiest N; "
                        "A-B = ranks A..B inclusive (e.g. 20-30); 0 = all "
                        "(freq default: 10; zones default: all)")
    g.add_argument("--top-tokens", type=int, default=None, metavar="K",
                   help="use only the K most frequent labels as the wordlist "
                        "(default: all labels; total candidates ~= K x --top-zones)")
    g.add_argument("--min-label-len", type=int, default=2, metavar="N",
                   help="drop wordlist labels shorter than N characters (default: 2)")
    g.add_argument("--keep-numeric", action="store_true",
                   help="keep all-numeric / dashed-IPv4 labels "
                        "(default: dropped as IP noise)")
    g.add_argument("--no-filter", action="store_true",
                   help="keep every label, skipping all garbage filtering")

    n = p.add_argument_group("ngram generator (pattern model)")
    n.add_argument("-n", "--context", "-g", "--grams", dest="grams",
                   type=int, default=1, metavar="N",
                   help="number of trailing context labels to condition on "
                        "(default: 1)")
    n.add_argument("--min-prob", "-pt", "--prob-threshold", dest="prob_threshold",
                   type=float, default=0.5, metavar="P",
                   help="keep predictions with probability >= P, in 0..1 "
                        "(default: 0.5; lower = more, riskier candidates)")
    n.add_argument("-p", "--prob", action="store_true",
                   help="also print each candidate's probability as CSV: "
                        "candidate,probability")

    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.mode == "ngram":
            run_ngram(args)
        elif args.mode == "freq":
            run_freq(args)
        elif args.mode == "zones":
            run_zones(args)
        else:
            # No mode: run BOTH on default settings into one output. Read the
            # input once so a stdin source feeds both generators.
            fqdns = list(read_lines(args.domain_list))
            out = open_output(args.output)
            try:
                run_ngram(args, out, fqdns)
                run_freq(args, out, fqdns)
            finally:
                if args.output:
                    out.close()
    except BrokenPipeError:
        # Downstream closed the pipe (e.g. `... | head`). Silence the trailing
        # flush error and exit cleanly instead of dumping a traceback.
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        sys.exit(0)


if __name__ == "__main__":
    main()
