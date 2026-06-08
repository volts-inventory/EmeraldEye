"""Tests for emeraldeye.protocol wire-format helpers."""

import pytest

from emeraldeye.protocol import (
    FrameDecoder,
    MAX_FRAME,
    NONCE_LEN,
    HMAC_LEN,
    TAG_HELLO,
    TAG_KNOCK,
    TAG_OFFER,
    TAG_RESPOND,
    TAG_GO,
    make_go,
    make_hello,
    make_knock,
    make_offer,
    make_respond,
    message_tag,
    pack_frame,
    parse_hello,
    parse_offer,
    parse_respond,
)

PSK = b"test-pre-shared-key"
SERVER_CERT = b"-----BEGIN CERTIFICATE-----\nFAKE_SERVER\n-----END CERTIFICATE-----\n"
AGENT_CERT = b"-----BEGIN CERTIFICATE-----\nFAKE_AGENT\n-----END CERTIFICATE-----\n"


# ---------------------------------------------------------------------------
# pack_frame / FrameDecoder
# ---------------------------------------------------------------------------

class TestFraming:
    def test_roundtrip_empty(self):
        d = FrameDecoder()
        d.feed(pack_frame(b""))
        assert list(d) == [b""]

    def test_roundtrip_small(self):
        d = FrameDecoder()
        d.feed(pack_frame(b"hello"))
        assert list(d) == [b"hello"]

    def test_roundtrip_multiple(self):
        d = FrameDecoder()
        for msg in [b"one", b"two", b"three"]:
            d.feed(pack_frame(msg))
        assert list(d) == [b"one", b"two", b"three"]

    def test_split_header(self):
        data = pack_frame(b"split")
        d = FrameDecoder()
        d.feed(data[:2])
        assert list(d) == []
        d.feed(data[2:])
        assert list(d) == [b"split"]

    def test_split_body(self):
        data = pack_frame(b"abcdefgh")
        d = FrameDecoder()
        d.feed(data[:5])
        assert list(d) == []
        d.feed(data[5:])
        assert list(d) == [b"abcdefgh"]

    def test_two_frames_split(self):
        blob = pack_frame(b"AAA") + pack_frame(b"BBB")
        d = FrameDecoder()
        d.feed(blob[:4])
        frames = list(d)
        d.feed(blob[4:])
        frames += list(d)
        assert frames == [b"AAA", b"BBB"]

    def test_exact_max_frame_allowed(self):
        payload = b"x" * MAX_FRAME
        data = pack_frame(payload)
        d = FrameDecoder()
        d.feed(data)
        assert list(d) == [payload]

    def test_over_max_frame_pack_raises(self):
        with pytest.raises(ValueError, match="too large"):
            pack_frame(b"x" * (MAX_FRAME + 1))

    def test_over_max_frame_decode_raises(self):
        import struct
        bad_header = struct.pack("!I", MAX_FRAME + 1)
        d = FrameDecoder()
        d.feed(bad_header + b"x")
        with pytest.raises(ValueError, match="too large"):
            list(d)

    def test_partial_then_more(self):
        d = FrameDecoder()
        d.feed(pack_frame(b"X"))
        d.feed(pack_frame(b"Y"))
        assert list(d) == [b"X", b"Y"]

    def test_feed_empty_bytes_ignored(self):
        d = FrameDecoder()
        d.feed(b"")
        assert list(d) == []


# ---------------------------------------------------------------------------
# message_tag
# ---------------------------------------------------------------------------

class TestMessageTag:
    def test_knock_tag(self):
        assert message_tag(make_knock()) == TAG_KNOCK

    def test_go_tag(self):
        assert message_tag(make_go()) == TAG_GO

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            message_tag(b"")


# ---------------------------------------------------------------------------
# make_offer / parse_offer
# ---------------------------------------------------------------------------

class TestOffer:
    def test_roundtrip(self):
        msg, nonce = make_offer(SERVER_CERT, PSK)
        nonce2, cert = parse_offer(msg, PSK)
        assert nonce2 == nonce
        assert len(nonce) == NONCE_LEN
        assert cert == SERVER_CERT

    def test_tag_is_offer(self):
        msg, _ = make_offer(SERVER_CERT, PSK)
        assert msg[0] == TAG_OFFER

    def test_wrong_psk_rejected(self):
        msg, _ = make_offer(SERVER_CERT, PSK)
        with pytest.raises(ValueError, match="HMAC"):
            parse_offer(msg, b"wrong-key")

    def test_tampered_cert_rejected(self):
        msg, _ = make_offer(SERVER_CERT, PSK)
        tampered = msg[:-1] + bytes([msg[-1] ^ 0xFF])
        with pytest.raises(ValueError, match="HMAC"):
            parse_offer(tampered, PSK)

    def test_tampered_nonce_rejected(self):
        msg, _ = make_offer(SERVER_CERT, PSK)
        # flip a byte inside the nonce region (bytes 1..NONCE_LEN)
        ba = bytearray(msg)
        ba[1] ^= 0xFF
        with pytest.raises(ValueError, match="HMAC"):
            parse_offer(bytes(ba), PSK)

    def test_wrong_tag_rejected(self):
        msg, _ = make_offer(SERVER_CERT, PSK)
        with pytest.raises(ValueError, match="OFFER tag"):
            parse_offer(b"\x99" + msg[1:], PSK)

    def test_too_short_rejected(self):
        with pytest.raises(ValueError, match="too short"):
            parse_offer(bytes([TAG_OFFER]) + b"\x00" * 5, PSK)

    def test_nonce_is_random(self):
        _, n1 = make_offer(SERVER_CERT, PSK)
        _, n2 = make_offer(SERVER_CERT, PSK)
        assert n1 != n2


# ---------------------------------------------------------------------------
# make_respond / parse_respond
# ---------------------------------------------------------------------------

class TestRespond:
    def _offer_nonce(self):
        _, nonce = make_offer(SERVER_CERT, PSK)
        return nonce

    def test_roundtrip(self):
        nonce = self._offer_nonce()
        msg = make_respond(AGENT_CERT, PSK, nonce)
        cert = parse_respond(msg, PSK, nonce)
        assert cert == AGENT_CERT

    def test_tag_is_respond(self):
        nonce = self._offer_nonce()
        msg = make_respond(AGENT_CERT, PSK, nonce)
        assert msg[0] == TAG_RESPOND

    def test_wrong_psk_rejected(self):
        nonce = self._offer_nonce()
        msg = make_respond(AGENT_CERT, PSK, nonce)
        with pytest.raises(ValueError, match="HMAC"):
            parse_respond(msg, b"wrong", nonce)

    def test_wrong_nonce_rejected(self):
        nonce = self._offer_nonce()
        msg = make_respond(AGENT_CERT, PSK, nonce)
        bad_nonce = bytes([b ^ 0xFF for b in nonce])
        with pytest.raises(ValueError, match="HMAC"):
            parse_respond(msg, PSK, bad_nonce)

    def test_tampered_cert_rejected(self):
        nonce = self._offer_nonce()
        msg = make_respond(AGENT_CERT, PSK, nonce)
        tampered = msg[:-1] + bytes([msg[-1] ^ 0xFF])
        with pytest.raises(ValueError, match="HMAC"):
            parse_respond(tampered, PSK, nonce)

    def test_wrong_tag_rejected(self):
        nonce = self._offer_nonce()
        msg = make_respond(AGENT_CERT, PSK, nonce)
        with pytest.raises(ValueError, match="RESPOND tag"):
            parse_respond(b"\x99" + msg[1:], PSK, nonce)

    def test_too_short_rejected(self):
        nonce = self._offer_nonce()
        with pytest.raises(ValueError, match="too short"):
            parse_respond(bytes([TAG_RESPOND]) + b"\x00" * 5, PSK, nonce)


# ---------------------------------------------------------------------------
# make_hello / parse_hello
# ---------------------------------------------------------------------------

class TestHello:
    def test_roundtrip(self):
        meta = {"id": "abc-123", "hostname": "host1", "platform": "Linux 6.8"}
        msg = make_hello(meta)
        assert message_tag(msg) == TAG_HELLO
        assert parse_hello(msg) == meta

    def test_keys_sorted_for_stability(self):
        a = make_hello({"b": 1, "a": 2})
        b = make_hello({"a": 2, "b": 1})
        assert a == b

    def test_unicode_values(self):
        meta = {"hostname": "münchen-01", "user": "admin"}
        assert parse_hello(make_hello(meta)) == meta

    def test_wrong_tag_rejected(self):
        with pytest.raises(ValueError, match="HELLO tag"):
            parse_hello(b"\x99{}")

    def test_invalid_json_rejected(self):
        with pytest.raises(ValueError, match="JSON"):
            parse_hello(bytes([TAG_HELLO]) + b"not json")

    def test_non_object_payload_rejected(self):
        with pytest.raises(ValueError, match="JSON object"):
            parse_hello(bytes([TAG_HELLO]) + b"[1,2,3]")

    def test_control_chars_stripped(self):
        # ANSI escape that would otherwise let a hostile agent rewrite
        # the operator's terminal.
        meta = {"hostname": "evil\x1b[2Jpwn", "user": "ok\rnope"}
        out = parse_hello(make_hello(meta))
        assert "\x1b" not in out["hostname"]
        assert "\r" not in out["user"]
        assert "?" in out["hostname"]

    def test_oversized_payload_rejected(self):
        meta = {"hostname": "x" * 10_000}
        with pytest.raises(ValueError, match="too large|exceeds"):
            parse_hello(make_hello(meta))

    def test_oversized_field_rejected(self):
        meta = {"hostname": "x" * 1024}
        with pytest.raises(ValueError, match="exceeds"):
            parse_hello(make_hello(meta))

    def test_unsupported_field_type_rejected(self):
        with pytest.raises(ValueError, match="unsupported type"):
            parse_hello(make_hello({"weird": [1, 2]}))


# ---------------------------------------------------------------------------
# Role-binding: server HMAC must not verify as agent and vice versa
# ---------------------------------------------------------------------------

class TestRoleBinding:
    def test_offer_mac_does_not_verify_as_respond(self):
        """An OFFER message body must not pass parse_respond."""
        msg, nonce = make_offer(SERVER_CERT, PSK)
        # Rewrite the tag to RESPOND and try to parse
        forged = bytes([TAG_RESPOND]) + msg[1:]
        with pytest.raises(ValueError):
            parse_respond(forged, PSK, nonce)

    def test_respond_mac_does_not_verify_as_offer(self):
        """A RESPOND message body must not pass parse_offer."""
        _, nonce = make_offer(SERVER_CERT, PSK)
        msg = make_respond(AGENT_CERT, PSK, nonce)
        forged = bytes([TAG_OFFER]) + msg[1:]
        with pytest.raises(ValueError):
            parse_offer(forged, PSK)


# ---------------------------------------------------------------------------
# Full handshake simulation
# ---------------------------------------------------------------------------

class TestFullHandshake:
    def test_server_agent_exchange(self):
        # Server builds OFFER
        offer_msg, server_nonce = make_offer(SERVER_CERT, PSK)

        # Agent verifies OFFER, builds RESPOND
        agent_nonce, received_server_cert = parse_offer(offer_msg, PSK)
        assert received_server_cert == SERVER_CERT
        respond_msg = make_respond(AGENT_CERT, PSK, agent_nonce)

        # Server verifies RESPOND
        received_agent_cert = parse_respond(respond_msg, PSK, server_nonce)
        assert received_agent_cert == AGENT_CERT

    def test_wrong_psk_on_agent_side_fails_on_server(self):
        offer_msg, server_nonce = make_offer(SERVER_CERT, PSK)
        agent_nonce, _ = parse_offer(offer_msg, PSK)
        bad_respond = make_respond(AGENT_CERT, b"wrong-key", agent_nonce)
        with pytest.raises(ValueError, match="HMAC"):
            parse_respond(bad_respond, PSK, server_nonce)
