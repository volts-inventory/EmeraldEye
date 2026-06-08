"""Tests for multi-PSK rotation logic on the server side.

The protocol primitives are tested in test_protocol.py; here we exercise
the server's higher-level behaviour: send N OFFERs (one per accepted
PSK), verify a RESPOND under any of them, and reject a RESPOND that
matches none.
"""

from emeraldeye.protocol import (
    make_offer,
    make_respond,
    parse_respond,
)

SERVER_CERT = b"-----BEGIN CERTIFICATE-----\nFAKE_SERVER\n-----END CERTIFICATE-----\n"
AGENT_CERT = b"-----BEGIN CERTIFICATE-----\nFAKE_AGENT\n-----END CERTIFICATE-----\n"


def _try_each(psks, nonces, respond_msg):
    """Mirror the server's RESPOND-matching loop."""
    for index, (psk, nonce) in enumerate(zip(psks, nonces)):
        try:
            cert = parse_respond(respond_msg, psk, nonce)
            return index, cert
        except ValueError:
            continue
    return -1, None


def test_agent_with_old_psk_still_authenticates():
    psks = [b"new-psk", b"old-psk"]
    offers_and_nonces = [make_offer(SERVER_CERT, p) for p in psks]
    nonces = [n for _, n in offers_and_nonces]

    # Agent's PSK is the *old* one. It picks the second OFFER.
    agent_psk = b"old-psk"
    agent_nonce = nonces[1]
    respond = make_respond(AGENT_CERT, agent_psk, agent_nonce)

    matched_index, cert = _try_each(psks, nonces, respond)
    assert matched_index == 1
    assert cert == AGENT_CERT


def test_agent_with_new_psk_authenticates():
    psks = [b"new-psk", b"old-psk"]
    offers_and_nonces = [make_offer(SERVER_CERT, p) for p in psks]
    nonces = [n for _, n in offers_and_nonces]

    agent_psk = b"new-psk"
    agent_nonce = nonces[0]
    respond = make_respond(AGENT_CERT, agent_psk, agent_nonce)

    matched_index, cert = _try_each(psks, nonces, respond)
    assert matched_index == 0
    assert cert == AGENT_CERT


def test_agent_with_unknown_psk_rejected():
    psks = [b"new-psk", b"old-psk"]
    offers_and_nonces = [make_offer(SERVER_CERT, p) for p in psks]
    nonces = [n for _, n in offers_and_nonces]

    # Use one of the server's nonces but the wrong PSK.
    bad_respond = make_respond(AGENT_CERT, b"unknown-psk", nonces[0])
    matched_index, cert = _try_each(psks, nonces, bad_respond)
    assert matched_index == -1
    assert cert is None


def test_load_psks_combines_inline_and_file(tmp_path):
    from emeraldeye.server import load_psks
    import argparse
    psk_file = tmp_path / "psks.txt"
    psk_file.write_text("# header comment\nfile-psk-a\n\nfile-psk-b\n")
    args = argparse.Namespace(psk="inline-psk", psk_file=str(psk_file))
    out = load_psks(args)
    # inline goes first, both file entries follow, blank/comment lines dropped
    assert out == [b"inline-psk", b"file-psk-a", b"file-psk-b"]


def test_load_psks_dedupes_inline_already_in_file(tmp_path):
    from emeraldeye.server import load_psks
    import argparse
    psk_file = tmp_path / "psks.txt"
    psk_file.write_text("inline-psk\nother\n")
    args = argparse.Namespace(psk="inline-psk", psk_file=str(psk_file))
    out = load_psks(args)
    assert out == [b"inline-psk", b"other"]


def test_load_psks_dedupes_within_file(tmp_path):
    from emeraldeye.server import load_psks
    import argparse
    psk_file = tmp_path / "psks.txt"
    psk_file.write_text("a\nb\na\nb\nc\n")
    args = argparse.Namespace(psk=None, psk_file=str(psk_file))
    assert load_psks(args) == [b"a", b"b", b"c"]


def test_load_psks_empty_returns_empty_list():
    from emeraldeye.server import load_psks
    import argparse
    args = argparse.Namespace(psk=None, psk_file=None)
    assert load_psks(args) == []
