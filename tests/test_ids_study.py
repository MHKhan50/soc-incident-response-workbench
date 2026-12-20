import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ids_study"))
import ids_study as ids


def _fake(n=1500, seed=0):
    rng = np.random.default_rng(seed)
    fam = rng.choice(["normal", "A", "B"], size=n, p=[0.6, 0.25, 0.15])
    x1 = rng.normal(0, 1, n) + np.where(fam == "A", 4, 0)
    x2 = rng.normal(0, 1, n) + np.where(fam == "B", 4, 0)
    return pd.DataFrame(
        {
            "x1": np.abs(x1) * 10,
            "x2": np.abs(x2) * 10,
            "proto": rng.choice(["tcp", "udp"], n),
            "family": fam,
        }
    )


def test_nsl_mapping():
    assert ids.NSL_MAP["neptune"] == "DoS" and ids.NSL_MAP["guess_passwd"] == "R2L"
    assert ids.NSL_MAP["httptunnel"] == "U2R" and len(ids.NSL_COLS) == 43


def test_run_unseen_family(tmp_path):
    tr, te = _fake(seed=0), _fake(seed=1)
    res = ids.run(tr, te, ["proto"], str(tmp_path), "fake", trees=30)
    r = res["results"]
    assert set(r) == {"A", "B"}
    assert r["A"]["rf_seen_recall"] > 0.5
    assert r["A"]["rf_unseen_recall"] <= r["A"]["rf_seen_recall"]
    assert res["normal_false_alarm_rate"]["rf_all_seen"] < 0.1
    ids.figure(res, str(tmp_path / "f.png"))
    assert os.path.exists(tmp_path / "f.png")
