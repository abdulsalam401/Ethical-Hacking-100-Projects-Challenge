from authguard.baseline.stats import hour_distance, mean_resultant


def test_tight_pattern_has_high_resultant():
    mean, r = mean_resultant([9, 9.2, 8.8, 9.1, 9.3])
    assert r > 0.99 and 8.5 < mean < 9.5


def test_scattered_pattern_has_low_resultant():
    assert mean_resultant([0, 6, 12, 18])[1] < 0.1


def test_midnight_wrap():
    mean, r = mean_resultant([23, 23.5, 0, 0.5])
    assert r > 0.9 and (mean > 23 or mean < 1)


def test_hour_distance_wraps():
    assert hour_distance(23, 1) == 2


def test_empty_hours_returns_zeros():
    assert mean_resultant([]) == (0.0, 0.0)
