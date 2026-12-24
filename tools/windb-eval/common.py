"""What the comparisons of this folder share (test tooling)."""
import collections
import json
import sys


class Tally:
    """Every event on either side in one named category."""

    def __init__(self):
        self.counts, self.examples = collections.Counter(), {}

    def count(self, category, *example):
        self.counts[category] += 1
        self.examples.setdefault(category, example)

    def compare(self, what, mine, theirs, other):
        """Both sides are lists of (what the event is, its values): a pair with
        the same values is the same event; what is left is paired on what the
        event is and named by the values that differ."""
        left = collections.defaultdict(list)
        for key, values in theirs:
            left[key].append(values)
        rest = []
        for key, values in mine:
            if values in left[key]:
                left[key].remove(values)
                self.count(f"{what}: same")
            else:
                rest.append((key, values))
        for key, values in rest:
            if left[key]:
                y = left[key].pop(0)
                fields = [k for k in values if values[k] != y.get(k)]
                self.count(f"{what}: different {', '.join(fields)}", key, {k: (values[k], y.get(k)) for k in fields})
            else:
                self.count(f"{what}: only Forensicat has it", key, values)
        for key, all_left in left.items():
            for y in all_left:
                self.count(f"{what}: only {other} has it", key, y)

    def report(self, expect, name):
        """A category with "different" or "only" in its name fails unless the
        expected file explains it, and the counts must be the recorded ones."""
        known, failed = {}, []
        if expect:
            want = json.load(open(expect, encoding="utf-8"))[name]
            known = want["explanations"]
            if dict(self.counts) != want["counts"]:
                failed.append("counts are not the recorded ones")
        for c in sorted(self.counts):
            bad = ("different" in c or "only" in c) and c not in known
            print(f"{self.counts[c]:7} {c}" + (f"  [{known[c]}]" if c in known else ""))
            if bad:
                failed.append(c)
                print(f"        e.g. {self.examples[c]!r}"[:1500])
        if not self.counts:
            failed.append("nothing was compared")
        if failed:
            print(json.dumps(dict(sorted(self.counts.items())), indent=1))
            sys.exit("FAILED: " + "; ".join(failed))
        print("OK")


def arguments():
    """[positional...], expected file or None, name or None"""
    args = sys.argv[1:]
    if "--expect" in args:
        i = args.index("--expect")
        return args[:i], args[i + 1], args[args.index("--name") + 1]
    return args, None, None


def events(out):
    with open(f"{out}/timeline.jsonl", encoding="utf-8") as f:
        for line in f:
            yield json.loads(line)
