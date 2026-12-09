from __future__ import annotations

from correngine.correlation.entities import is_external_ip


def test_external_ip_classification():
    assert is_external_ip("198.51.100.23") is True
    assert is_external_ip("185.199.110.153") is True
    assert is_external_ip("10.20.4.11") is False
    assert is_external_ip("192.168.1.10") is False
    assert is_external_ip("127.0.0.1") is False
    assert is_external_ip("not-an-ip") is False
    assert is_external_ip(None) is False
