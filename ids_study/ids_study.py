"""Do intrusion detectors catch attack families they were not trained on?

Data: NSL-KDD (Tavallaee et al., 2009) and UNSW-NB15 (Moustafa and Slay, 2015), public network-intrusion
benchmarks with labelled attack families.

For each attack family F, a supervised random forest is trained on normal traffic and every family except F,
and an isolation forest is trained on normal traffic only. Each detector's alarm threshold is set so that 1% of
held-out normal training traffic raises an alarm. On the test split we report the share of family-F attacks that
raise an alarm (recall on an unseen family), next to the recall of a random forest that did see F in training,
and the false-alarm rate on normal test traffic.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import urllib.request

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier

FPR = 0.01
SEED = 0

NSL_COLS = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
    "label",
    "difficulty",
]
NSL_FAMILY = {
    "DoS": "back land neptune pod smurf teardrop apache2 mailbomb processtable udpstorm",
    "Probe": "ipsweep nmap portsweep satan mscan saint",
    "R2L": "ftp_write guess_passwd imap multihop phf spy warezclient warezmaster sendmail named snmpgetattack "
    "snmpguess xlock xsnoop worm",
    "U2R": "buffer_overflow loadmodule perl rootkit ps sqlattack xterm httptunnel",
}
NSL_MAP = {a: f for f, names in NSL_FAMILY.items() for a in names.split()}
NSL_URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/{}"


# ---------------------------------------------------------------- data
def _find(name: str) -> str | None:
    for base in ("/kaggle/input", "."):
        hits = glob.glob(os.path.join(base, "**", name), recursive=True)
        if hits:
            return hits[0]
    return None


def load_nslkdd(work: str):
    out = []
    for name in ("KDDTrain+.txt", "KDDTest+.txt"):
        p = _find(name)
        if p is None:
            os.makedirs(work, exist_ok=True)
            p = os.path.join(work, name)
            urllib.request.urlretrieve(NSL_URL.format(name.replace("+", "%2B")), p)
        df = pd.read_csv(p, header=None, names=NSL_COLS)
        df["label"] = df["label"].str.strip().str.rstrip(".")
        df["family"] = df["label"].map(
            lambda a: "normal" if a == "normal" else NSL_MAP.get(a, "other")
        )
        out.append(df.drop(columns=["label", "difficulty"]))
    return out[0], out[1], ["protocol_type", "service", "flag"]


def load_unsw(work: str):
    tr, te = _find("UNSW_NB15_training-set.csv"), _find("UNSW_NB15_testing-set.csv")
    if tr is None or te is None:
        raise SystemExit(
            "UNSW-NB15 files not found: add the Kaggle dataset 'unsw-nb15' (mrwellsdavid) as input"
        )
    out = []
    for p in (tr, te):
        df = pd.read_csv(p)
        df["family"] = df["attack_cat"].fillna("Normal").astype(str).str.strip()
        df.loc[df["label"] == 0, "family"] = "normal"
        df["family"] = df["family"].replace({"Backdoors": "Backdoor"})
        out.append(df.drop(columns=[c for c in ("id", "attack_cat", "label") if c in df.columns]))
    return out[0], out[1], ["proto", "service", "state"]


def encode(train: pd.DataFrame, test: pd.DataFrame, cats: list):
    feats = [c for c in train.columns if c != "family"]
    both = pd.concat([train[feats], test[feats]], keys=["tr", "te"])
    for c in cats:
        top = train[c].value_counts().index[:40]
        both[c] = both[c].where(both[c].isin(top), "rare")
    X = pd.get_dummies(both, columns=cats, dtype=float)
    num = [c for c in feats if c not in cats]
    X[num] = np.log1p(X[num].clip(lower=0).astype(float))
    return X.loc["tr"].to_numpy(np.float32), X.loc["te"].to_numpy(np.float32)


# ---------------------------------------------------------------- study
def threshold(scores_normal: np.ndarray) -> float:
    return float(np.quantile(scores_normal, 1 - FPR))


def run(
    train: pd.DataFrame, test: pd.DataFrame, cats: list, out: str, name: str, trees: int = 200
) -> dict:
    os.makedirs(out, exist_ok=True)
    Xtr, Xte = encode(train, test, cats)
    ftr, fte = train["family"].to_numpy(), test["family"].to_numpy()
    rng = np.random.default_rng(SEED)
    normal_idx = np.where(ftr == "normal")[0]
    val = rng.choice(normal_idx, size=max(50, len(normal_idx) // 5), replace=False)
    fit_mask = np.ones(len(ftr), bool)
    fit_mask[val] = False
    test_normal = fte == "normal"
    families = sorted(f for f in set(ftr) | set(fte) if f not in ("normal",))
    res = {
        "dataset": name,
        "train_rows": len(ftr),
        "test_rows": len(fte),
        "families": {
            f: {"train": int((ftr == f).sum()), "test": int((fte == f).sum())} for f in families
        },
        "target_fpr": FPR,
        "results": {},
    }

    def rf_scores(mask):
        m = RandomForestClassifier(
            n_estimators=trees, n_jobs=-1, random_state=SEED, min_samples_leaf=2
        )
        m.fit(Xtr[mask], (ftr[mask] != "normal").astype(int))
        return m.predict_proba(Xtr[val])[:, 1], m.predict_proba(Xte)[:, 1]

    # all families seen
    v_all, s_all = rf_scores(fit_mask)
    t_all = threshold(v_all)
    # isolation forest on normal traffic only
    iso = IsolationForest(n_estimators=trees, random_state=SEED, n_jobs=-1)
    iso.fit(Xtr[fit_mask & (ftr == "normal")])
    v_iso, s_iso = -iso.score_samples(Xtr[val]), -iso.score_samples(Xte)
    t_iso = threshold(v_iso)
    res["normal_false_alarm_rate"] = {
        "rf_all_seen": float((s_all[test_normal] > t_all).mean()),
        "isolation_forest": float((s_iso[test_normal] > t_iso).mean()),
    }
    for f in families:
        nte = int((fte == f).sum())
        if nte == 0:
            continue
        sel = fte == f
        row = {
            "test_attacks": nte,
            "train_attacks": int((ftr == f).sum()),
            "rf_seen_recall": float((s_all[sel] > t_all).mean()),
            "isolation_forest_recall": float((s_iso[sel] > t_iso).mean()),
        }
        if (ftr == f).sum() > 0:
            v_u, s_u = rf_scores(fit_mask & (ftr != f))
            t_u = threshold(v_u)
            row["rf_unseen_recall"] = float((s_u[sel] > t_u).mean())
            row["rf_unseen_false_alarm_rate"] = float((s_u[test_normal] > t_u).mean())
        else:
            row["rf_unseen_recall"] = row[
                "rf_seen_recall"
            ]  # never in training: the all-families model has not seen it
            row["note"] = "family absent from training split"
        res["results"][f] = row
        print(
            f"{name} {f:15s} n={nte:6d} seen {row['rf_seen_recall']:.3f} unseen {row['rf_unseen_recall']:.3f} "
            f"iso {row['isolation_forest_recall']:.3f}",
            flush=True,
        )
    with open(os.path.join(out, f"summary_{name}.json"), "w") as fh:
        json.dump(res, fh, indent=1)
    return res


def figure(res: dict, path: str):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fam = list(res["results"])
    x = np.arange(len(fam))
    w = 0.26
    fig, ax = plt.subplots(figsize=(max(7, 1.1 * len(fam) + 3), 4.2))
    for i, (k, c, lab) in enumerate(
        [
            ("rf_seen_recall", "#1f5fbf", "Random forest, family seen in training"),
            ("rf_unseen_recall", "#f2c12e", "Random forest, family held out"),
            ("isolation_forest_recall", "#d62728", "Isolation forest, normal traffic only"),
        ]
    ):
        ax.bar(
            x + (i - 1) * w,
            [res["results"][f][k] for f in fam],
            w,
            color=c,
            label=lab,
            edgecolor="white",
        )
    ax.set_xticks(x)
    ax.set_xticklabels([f"{f}\n(n={res['results'][f]['test_attacks']})" for f in fam], fontsize=8)
    ax.set_ylim(0, 1)
    ax.set_ylabel("Share of test attacks raising an alarm")
    ax.set_title(
        f"{res['dataset']}: alarms set for {int(res['target_fpr'] * 100)}% false alarms on normal traffic"
    )
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", alpha=0.3)
    ax.legend(frameon=False, fontsize=8)
    fig.tight_layout()
    fig.savefig(path, dpi=160)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", choices=["nslkdd", "unsw"], required=True)
    ap.add_argument("--work", default="ids_data")
    ap.add_argument("--out", default="ids_study/results")
    ap.add_argument("--trees", type=int, default=200)
    a = ap.parse_args()
    tr, te, cats = load_nslkdd(a.work) if a.dataset == "nslkdd" else load_unsw(a.work)
    print("train", tr.shape, "test", te.shape, flush=True)
    res = run(tr, te, cats, a.out, a.dataset, a.trees)
    figure(res, os.path.join(a.out, f"ids_{a.dataset}.png"))


if __name__ == "__main__":
    main()
