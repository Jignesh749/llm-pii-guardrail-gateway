"""Evaluate detector precision/recall on the labelled corpus, run the adversarial
evasion benchmark, or redact text from stdin."""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict

from functools import partial

from . import adversarial
from .detectors import detect
from .evalset import make_corpus
from .vault import BlockedError, redact


def evaluate(n: int = 400) -> dict:
    tp, fp, fn = defaultdict(int), defaultdict(int), defaultdict(int)
    for text, gold in make_corpus(n):
        pred = {(s.kind, s.text) for s in detect(text)}
        gold = set(gold)
        for k, _ in pred & gold:
            tp[k] += 1
        for k, _ in pred - gold:
            fp[k] += 1
        for k, _ in gold - pred:
            fn[k] += 1
    kinds = sorted(set(tp) | set(fp) | set(fn))
    rep = {k: {"precision": round(tp[k] / max(tp[k] + fp[k], 1), 3), "recall": round(tp[k] / max(tp[k] + fn[k], 1), 3),
               "support": tp[k] + fn[k]} for k in kinds}
    T, P, N = sum(tp.values()), sum(fp.values()), sum(fn.values())
    rep["overall"] = {"precision": round(T / max(T + P, 1), 3), "recall": round(T / max(T + N, 1), 3), "support": T + N}
    return rep


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=["eval", "adversarial", "redact"])
    p.add_argument("--n", type=int, default=400)
    a = p.parse_args(argv)
    if a.command == "eval":
        print(json.dumps(evaluate(a.n), indent=2))
    elif a.command == "adversarial":
        raw = adversarial.run(partial(detect, normalize=False), a.n)
        norm = adversarial.run(detect, a.n)
        print(f"{'perturbation':24s} {'values':>6s} {'leak (raw)':>11s} {'leak (normalized)':>18s}")
        for k in norm:
            print(f"{k:24s} {norm[k]['values']:6d} {raw[k]['leak_rate']:11.1%} {norm[k]['leak_rate']:18.1%}")
        fp = adversarial.benign_false_positives(detect)
        print(f"\nbenign look-alikes flagged: {fp['flagged']} / {fp['messages']}")
    else:
        try:
            r = redact(sys.stdin.read())
            print(r.text)
        except BlockedError as e:
            print(f"BLOCKED: {e}", file=sys.stderr)
            sys.exit(2)


if __name__ == "__main__":
    main()
