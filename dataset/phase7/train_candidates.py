"""Fit Phase 7 candidates and score explicitly designated, held-out captures."""

import argparse
import json
from collections import Counter
from math import ceil
from pathlib import Path

import numpy as np
import sklearn
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.tree import DecisionTreeClassifier

from nexguard.baseline import MEASUREMENTS, load_split
from nexguard.model_features import FEATURE_NAMES, model_feature_vector
from nexguard.rules import RulePolicy, evaluate_rules

def predictors(window):
    return np.log1p(model_feature_vector(window))


def metrics(labels, flagged):
    counts = Counter(zip(labels.tolist(), flagged.tolist(), strict=True))
    tp, fn, fp, tn = (counts[key] for key in ((True, True), (True, False), (False, True), (False, False)))

    def ratio(numerator, denominator):
        return numerator / denominator if denominator else None

    return dict(tp=tp, fn=fn, fp=fp, tn=tn, recall=ratio(tp, tp + fn),
                precision=ratio(tp, tp + fp), false_positive_rate=ratio(fp, fp + tn))


def dataset(paths):
    rows = [row for path in paths for row in load_split(path)]
    keys = set()
    for row in rows:
        w = row.window
        if (w.window_end - w.window_start).total_seconds() != 300:
            raise ValueError("training and evaluation use five-minute windows")
        key = (w.organization_id, w.site_id, w.source_id, w.window_start, w.observed_source_ip)
        if key in keys:
            raise ValueError("duplicate observation")
        keys.add(key)
    features = np.asarray([predictors(row.window) for row in rows])
    labels = np.asarray([row.anomalous for row in rows], dtype=bool)
    if not np.isfinite(features).all() or np.any(features < 0) or len(set(labels)) != 2:
        raise ValueError("each split requires finite, nonnegative features and both labels")
    return rows, features, labels


def scope(rows):
    return {(r.window.organization_id, r.window.site_id, r.window.source_id) for r in rows}


def check_order(earlier, later):
    if max(r.window.window_end for r in earlier) > min(r.window.window_start for r in later):
        raise ValueError("same-lab splits must follow chronological order")


def export_parameters(name, model, threshold):
    if name == "logistic":
        parameters = dict(coefficients=model.coef_[0].tolist(), intercept=float(model.intercept_[0]))
    elif name == "lightgbm":
        import lightgbm
        parameters = dict(booster=model.booster_.model_to_string(), lightgbm=lightgbm.__version__)
    else:
        tree = model.tree_
        parameters = dict(left=tree.children_left.tolist(), right=tree.children_right.tolist(),
                          features=tree.feature.tolist(), thresholds=tree.threshold.tolist(),
                          positive_probability=tree.value[:, 0, 1].tolist())
    return dict(version=1, candidate=name, feature_names=FEATURE_NAMES, transform="log1p",
                threshold=threshold, parameters=parameters, scikit_learn=sklearn.__version__)


def score_export(export, x):
    p = export["parameters"]
    if export["candidate"] == "logistic":
        logits = np.clip(x @ np.asarray(p["coefficients"]) + p["intercept"], -700, 700)
        return 1 / (1 + np.exp(-logits))
    if export["candidate"] == "lightgbm":
        from lightgbm import Booster
        return Booster(model_str=p["booster"]).predict(x, num_threads=1)
    scores = []
    for features in x.astype(np.float32):
        node = 0
        while p["left"][node] != -1:
            feature = features[p["features"][node]]
            node = p["left"][node] if float(feature) <= p["thresholds"][node] else p["right"][node]
        scores.append(p["positive_probability"][node])
    return np.asarray(scores)


def select_model(x_train, y_train, x_valid, y_valid, lightgbm_out=None):
    results = []
    candidates = [
        ("logistic", LogisticRegression(class_weight="balanced", max_iter=1000, random_state=0)),
        ("tree_depth_4", DecisionTreeClassifier(max_depth=4, min_samples_leaf=30,
                                                class_weight="balanced", random_state=0)),
    ]
    if lightgbm_out:
        from lightgbm import LGBMClassifier
        candidates.append(("lightgbm", LGBMClassifier(
            n_estimators=50, learning_rate=0.05, max_depth=3, num_leaves=8,
            min_child_samples=30, class_weight="balanced", random_state=0,
            deterministic=True, force_col_wise=True, n_jobs=1, verbosity=-1,
        )))
    boosted = None
    for name, model in candidates:
        model.fit(x_train, y_train)
        scores = model.predict_proba(x_valid)[:, 1]
        benign_scores = np.sort(scores[~y_valid])
        threshold = float(benign_scores[ceil(0.95 * len(benign_scores)) - 1])
        if name == "lightgbm":
            boosted = export_parameters(name, model, threshold)
            check_export(boosted, model, x_valid)
            lightgbm_out.write_text(json.dumps(boosted, indent=2) + "\n")
        results.append((name, model, threshold, {
            **metrics(y_valid, scores > threshold),
            "average_precision": float(average_precision_score(y_valid, scores)),
        }))
    results.sort(key=lambda item: (-item[3]["recall"], -item[3]["average_precision"], item[0]))
    name, model, threshold, _ = results[0]
    exported = export_parameters(name, model, threshold)
    check_export(exported, model, x_valid)
    return exported, model, {key: data for key, _, _, data in results}, boosted


def check_export(exported, model, x):
    predictions = model.predict_proba(x)[:, 1]
    exported_predictions = score_export(exported, x)
    threshold = exported["threshold"]
    np.testing.assert_allclose(exported_predictions, predictions, atol=1e-10)
    np.testing.assert_array_equal(exported_predictions > threshold, predictions > threshold)



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("train", "validation", "temporal-test", "external-test"):
        parser.add_argument("--" + name, required=True, nargs="+", type=Path)
    parser.add_argument("--frozen-baseline", required=True, type=Path)
    parser.add_argument("--model-out", required=True, type=Path)
    parser.add_argument("--lightgbm-out", type=Path,
                        help="include LightGBM and save its offline model even if it ranks below first")
    args = parser.parse_args()
    if args.lightgbm_out and args.lightgbm_out.resolve() == args.model_out.resolve():
        parser.error("use distinct winner and LightGBM output paths")
    train, x_train, y_train = dataset(args.train)
    validation, x_valid, y_valid = dataset(args.validation)
    check_order(train, validation)
    if scope(train) & scope(validation):
        raise ValueError("train and validation captures overlap")

    exported, model, ranking, boosted = select_model(x_train, y_train, x_valid, y_valid, args.lightgbm_out)
    name, threshold = exported["candidate"], exported["threshold"]
    args.model_out.write_text(json.dumps(exported, indent=2) + "\n")
    frozen = json.loads(args.frozen_baseline.read_text())
    scales, old_threshold = frozen["scales"], frozen["threshold"]
    report = dict(train_size=len(train), validation_size=len(validation), chosen=name,
                  validation_ranking=ranking,
                  validation_positive=int(y_valid.sum()), train_positive=int(y_train.sum()),
                  chosen_threshold=threshold, test={})
    known = scope(train) | scope(validation)
    for label, paths in (("temporal", args.temporal_test), ("external", args.external_test)):
        rows, x, y = dataset(paths)
        test_scope = scope(rows)
        if known & test_scope:
            raise ValueError("a holdout shares a source scope with another split")
        if label == "temporal":
            check_order(validation, rows)
        elif {pair[:2] for pair in known} & {pair[:2] for pair in test_scope}:
            raise ValueError("external holdout shares a site with development data")
        known |= test_scope
        exported_scores = score_export(exported, x)
        np.testing.assert_allclose(exported_scores, model.predict_proba(x)[:, 1], atol=1e-10)
        previous_scores = np.array([
            max(getattr(row.window.features, f) / scales[f] for f in MEASUREMENTS) for row in rows
        ])
        rule_flags = np.array([any(evaluate_rules(row.window, RulePolicy())) for row in rows])
        report["test"][label] = {
            name: metrics(y, exported_scores > threshold),
            "frozen_baseline": metrics(y, previous_scores > old_threshold),
            "phase_6_rules": metrics(y, rule_flags),
        }
        if boosted and name != "lightgbm":
            report["test"][label]["lightgbm"] = metrics(y, score_export(boosted, x) > boosted["threshold"])
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
