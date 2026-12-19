import random

import pytest

from netsentinel import iforest


def cloud(n=400, seed=1):
    rnd = random.Random(seed)
    return [[rnd.gauss(0, 1), rnd.gauss(0, 1), rnd.gauss(5, 0.5)] for _ in range(n)]


def test_c_matches_known_values():
    assert iforest.c(1) == 0 and iforest.c(2) == 1
    assert 10.2 < iforest.c(256) < 10.3


def test_outlier_scores_higher_than_inliers():
    forest = iforest.fit(cloud(), n_trees=60, seed=3)
    inlier = iforest.score(forest, [0.0, 0.0, 5.0])
    outlier = iforest.score(forest, [6.0, -6.0, 9.0])
    assert 0 < inlier < 0.55 < outlier <= 1


def test_fit_is_deterministic_for_a_seed():
    a = iforest.fit(cloud(), n_trees=20, seed=7)
    b = iforest.fit(cloud(), n_trees=20, seed=7)
    c = iforest.fit(cloud(), n_trees=20, seed=8)
    assert a == b and a != c


def test_range_awareness_isolates_far_values_quickly():
    rows = cloud()
    plain = iforest.fit(rows, n_trees=60, seed=3, range_margin=None)
    aware = iforest.fit(rows, n_trees=60, seed=3)
    far = [0.0, 40.0, 5.0]
    assert iforest.score(aware, far) >= iforest.score(plain, far)
    assert aware["range_margin"] == 0.5 and plain["range_margin"] is None


def test_artifact_shape_is_plain_json():
    import json
    forest = iforest.fit(cloud(64), n_trees=3, seed=1, sample_size=32)
    assert json.loads(json.dumps(forest)) == forest
    assert forest["dims"] == 3 and len(forest["trees"]) == 3 and forest["sample_size"] == 32


def test_input_validation():
    with pytest.raises(ValueError):
        iforest.fit([[1.0, 2.0], [1.0]], n_trees=2)
    forest = iforest.fit(cloud(64), n_trees=2, seed=1)
    with pytest.raises(ValueError):
        iforest.score(forest, [1.0, 2.0])
