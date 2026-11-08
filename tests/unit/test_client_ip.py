"""The audit log's client address: the proxy's word is taken, a stranger's is not."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from banteay.api.deps import client_ip


def _request(peer: str | None, forwarded: str | None = None):
    headers = {"x-forwarded-for": forwarded} if forwarded is not None else {}
    return SimpleNamespace(client=SimpleNamespace(host=peer) if peer else None, headers=headers)


@pytest.mark.parametrize("peer", ["172.18.0.5", "10.1.2.3", "192.168.1.9", "127.0.0.1"])
def test_a_private_proxy_is_believed(peer):
    assert client_ip(_request(peer, "203.0.113.7")) == "203.0.113.7"


def test_the_address_the_nearest_proxy_added_wins_over_what_the_caller_wrote():
    assert client_ip(_request("172.18.0.5", "6.6.6.6, 203.0.113.7")) == "203.0.113.7"


def test_a_public_peer_cannot_set_its_own_address():
    for peer in ("8.8.4.4", "198.51.100.4", "100.64.0.1"):   # public, documentation range, carrier-grade NAT
        assert client_ip(_request(peer, "6.6.6.6")) == peer


def test_no_header_means_the_peer():
    assert client_ip(_request("172.18.0.5")) == "172.18.0.5"


@pytest.mark.parametrize("junk", ["not-an-ip", "", "1.2.3.4.5", "<script>"])
def test_a_malformed_header_falls_back_to_the_peer(junk):
    assert client_ip(_request("172.18.0.5", junk)) == "172.18.0.5"


def test_no_peer_is_none():
    assert client_ip(_request(None)) is None
