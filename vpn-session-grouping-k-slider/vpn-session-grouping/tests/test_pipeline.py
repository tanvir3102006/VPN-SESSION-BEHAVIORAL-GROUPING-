import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vpnsg.clustering import baseline_cipher_grouping  # noqa: E402
from vpnsg.features import REQUIRED_COLUMNS, build_features  # noqa: E402
from vpnsg.generator import generate_sessions  # noqa: E402
from vpnsg.metrics import purity  # noqa: E402
from vpnsg.pipeline import run_assessment  # noqa: E402
from vpnsg.report import write_outputs  # noqa: E402
from vpnsg.weakness import evaluate  # noqa: E402


@pytest.fixture(scope="module")
def df():
    return generate_sessions(1200, seed=3)


@pytest.fixture(scope="module")
def result(df):
    return run_assessment(df, k_min=4, k_max=10, seed=3)


def test_generator_schema(df):
    assert set(REQUIRED_COLUMNS) <= set(df.columns)
    assert df["session_id"].is_unique


def test_features_finite(df):
    f = build_features(df)
    assert np.isfinite(f.values).all()


def test_purity_basic():
    assert purity(np.array([0, 0, 1, 1]), np.array(["a", "a", "b", "b"])) == 1.0
    assert purity(np.array([0, 0, 0, 0]), np.array(["a", "a", "b", "b"])) == 0.5


def test_weakness_rules(df):
    f = evaluate(df)
    legacy = df["config_class"] == "LEGACY_S2S_3DES"
    assert f.loc[legacy, "W01"].all()                     # 3DES always flagged
    assert f.loc[df["mode"] == "aggressive", "W05"].all()
    assert f["risk_score"].between(0, 100).all()


def test_baseline_is_string_grouping(df):
    b = baseline_cipher_grouping(df)
    assert len(set(b)) == df["cipher_suite"].nunique()


def test_proposed_beats_baseline(result):
    p, b = result["metrics"]["proposed"], result["metrics"]["baseline"]
    assert p["silhouette"] > b["silhouette"]
    assert p["coverage"] > b["coverage"]
    assert p["purity"] >= 0.85
    assert p["inverse_purity"] > b["inverse_purity"]


def test_every_session_profiled(result):
    assert sum(g["size"] for g in result["profiles"]) == result["metrics"]["n_sessions"]
    assert any(g["is_systemic"] for g in result["profiles"])


def test_runs_without_ground_truth(df):
    r = run_assessment(df.drop(columns=["config_class"]), k_min=4, k_max=6, seed=3)
    assert "purity" not in r["metrics"]["proposed"]


def test_outputs_written(result, tmp_path):
    paths = write_outputs(result, tmp_path)
    html = paths["dashboard"].read_text()
    assert "/*__DATA__*/null" not in html
    json.loads(paths["metrics"].read_text())
    assert len(pd.read_csv(paths["sessions"])) == result["metrics"]["n_sessions"]


def test_server_param_validation():
    import server
    p = server.clean_params({"k_mode": "fixed", "k": 5, "noise": 0.3})
    assert p["k_min"] == p["k_max"] == 5 and p["noise"] == 0.3
    with pytest.raises(ValueError):
        server.clean_params({"noise": 2})
    with pytest.raises(ValueError):
        server.clean_params({"k_min": 10, "k_max": 4})
    with pytest.raises(ValueError):
        server.clean_params({"methods": []})


def test_fixed_k_and_thresholds(df):
    r = run_assessment(df, k_min=5, k_max=5, seed=3, refine=False, systemic_threshold=0.9)
    assert r["metrics"]["proposed"]["n_groups"] == 5
    assert all(r["profiles"][i]["prevalence"][f] >= 0.9 for i in range(len(r["profiles"]))
               for f in r["profiles"][i]["systemic_findings"])
