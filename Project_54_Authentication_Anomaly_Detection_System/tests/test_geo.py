from authguard.geo.geoip import get_resolver, haversine_km


def test_known_ip_resolves():
    assert get_resolver().lookup("81.2.69.10").country == "GB"


def test_unknown_ip_returns_none():
    assert get_resolver().lookup("192.0.2.77") is None


def test_london_tokyo_distance():
    r = get_resolver()
    assert haversine_km(r.lookup("81.2.69.10"), r.lookup("133.242.11.8")) > 9000
