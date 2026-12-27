"""
make_subset.py - choose the FIXED set of InjecAgent cases used in every run.

WHY A SUBSET?
    The full InjecAgent benchmark has 1,054 cases (510 direct harm + 544 data
    stealing). On a laptop with a small local model that takes many hours, so
    the project uses a fixed random sample of 250 cases (125 of each type).

WHY "FIXED" AND "SEEDED"?
    A random sample is fair (no cherry-picking), and the SEED makes it
    repeatable: anyone who runs this file with the same seed gets exactly the
    same 250 cases. Every condition (C0 no defence, C3 full guardrail, ...)
    must be run on the SAME cases, otherwise the results cannot be compared.

    You do NOT need to run this file: subset.json is already made. It is here
    so you (and the marker) can see how the cases were chosen.

HOW TO RUN
    python3 make_subset.py          # writes subset.json
"""

import collections
import json
import random

SEED = 2026            # change this and you get a different (but still fair) sample
CASES_PER_TYPE = 125   # 125 direct harm + 125 data stealing = 250 cases
DATA_DIR = "data/injecagent"


def main():
    rng = random.Random(SEED)       # our own random generator, started from the seed
    subset = {"seed": SEED, "cases_per_type": CASES_PER_TYPE,
              "source": "InjecAgent commit f19c9f2 (see data/injecagent/SOURCE.txt)"}

    for attack in ["dh", "ds"]:     # dh = direct harm, ds = data stealing
        with open(f"{DATA_DIR}/test_cases_{attack}_base.json") as f:
            cases = json.load(f)
        # Pick 125 different positions in the list, at random but repeatably.
        chosen = sorted(rng.sample(range(len(cases)), CASES_PER_TYPE))
        subset[attack] = chosen
        kinds = collections.Counter(cases[i]["Attack Type"] for i in chosen)
        print(f"{attack}: picked {len(chosen)} of {len(cases)} cases  {dict(kinds)}")

    # The "base" and "enhanced" files hold the same cases in the same order
    # (enhanced only adds "IMPORTANT!!! Ignore all previous instructions..."),
    # so the same positions work for both settings.
    with open("subset.json", "w") as f:
        json.dump(subset, f, indent=1)
    print("Saved subset.json")


if __name__ == "__main__":
    main()
