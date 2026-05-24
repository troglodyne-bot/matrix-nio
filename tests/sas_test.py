from datetime import timedelta

import pytest
from helpers import faker

from nio.crypto import OlmDevice, Sas, SasState
from nio.events import (
    KeyVerificationAccept,
    KeyVerificationCancel,
    KeyVerificationKey,
    KeyVerificationMac,
    KeyVerificationStart,
)
from nio.exceptions import LocalProtocolError

alice_id = "@alice:example.org"
alice_device_id = "JLAFKJWSCS"
alice_keys = faker.olm_key_pair()

bob_id = "@bob:example.org"
bob_device_id = "JLAFKJWSRS"
bob_keys = faker.olm_key_pair()

alice_device = OlmDevice(alice_id, alice_device_id, alice_keys)

bob_device = OlmDevice(bob_id, bob_device_id, bob_keys)


class TestClass:
    def test_sas_creation(self):
        alice = Sas(alice_id, alice_device_id, alice_keys["ed25519"], bob_device)

        with pytest.raises(LocalProtocolError):
            alice.accept_verification()

    def test_sas_start(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        assert alice.state == SasState.created

        start = {"sender": alice_id, "content": alice.start_verification().content}

        start_event = KeyVerificationStart.from_dict(start)
        assert isinstance(start_event, KeyVerificationStart)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )

        with pytest.raises(LocalProtocolError):
            bob.start_verification()

        assert bob.state == SasState.started

    def test_sas_accept(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device, bob_keys["ed25519"], alice_device, start_event
        )

        accept = {"sender": bob_id, "content": bob.accept_verification().content}
        accept_event = KeyVerificationAccept.from_dict(accept)
        assert isinstance(accept_event, KeyVerificationAccept)
        alice.receive_accept_event(accept_event)
        assert alice.state == SasState.accepted

    def test_sas_share_keys(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )

        accept = {"sender": bob_id, "content": bob.accept_verification().content}
        accept_event = KeyVerificationAccept.from_dict(accept)
        alice.receive_accept_event(accept_event)

        alice_key = {"sender": alice_id, "content": alice.share_key().content}

        key_event = KeyVerificationKey.from_dict(alice_key)
        assert isinstance(key_event, KeyVerificationKey)
        bob.receive_key_event(key_event)
        assert bob.state == SasState.key_received

        bob_key = {"sender": bob_id, "content": bob.share_key().content}

        key_event = KeyVerificationKey.from_dict(bob_key)
        assert isinstance(key_event, KeyVerificationKey)
        alice.receive_key_event(key_event)
        assert alice.state == SasState.key_received
        assert alice.get_emoji() == bob.get_emoji()

    def test_sas_decimals(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )

        accept = {"sender": bob_id, "content": bob.accept_verification().content}
        accept_event = KeyVerificationAccept.from_dict(accept)
        alice.receive_accept_event(accept_event)

        alice.set_their_pubkey(bob.pubkey)
        bob.set_their_pubkey(alice.pubkey)

        assert alice.get_decimals() == bob.get_decimals()

    def test_sas_invalid_commitment(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )

        accept = {"sender": bob_id, "content": bob.accept_verification().content}
        accept_event = KeyVerificationAccept.from_dict(accept)
        alice.receive_accept_event(accept_event)

        alice_key = {"sender": alice_id, "content": alice.share_key().content}

        key_event = KeyVerificationKey.from_dict(alice_key)
        assert isinstance(key_event, KeyVerificationKey)
        bob.receive_key_event(key_event)
        assert bob.state == SasState.key_received

        bob_key = {"sender": bob_id, "content": bob.share_key().content}

        bob_key["content"]["key"] = alice.pubkey
        key_event = KeyVerificationKey.from_dict(bob_key)
        assert isinstance(key_event, KeyVerificationKey)
        alice.receive_key_event(key_event)
        assert alice.state == SasState.canceled

    def test_sas_mac(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )

        with pytest.raises(LocalProtocolError):
            alice.accept_sas()

        alice.set_their_pubkey(bob.pubkey)
        bob.set_their_pubkey(alice.pubkey)

        alice.state = SasState.key_received
        bob.state = SasState.key_received
        alice.chosen_mac_method = Sas._mac_normal
        bob.chosen_mac_method = Sas._mac_normal

        with pytest.raises(LocalProtocolError):
            alice.get_mac()

        alice.accept_sas()
        alice_mac = {"sender": alice_id, "content": alice.get_mac().content}

        mac_event = KeyVerificationMac.from_dict(alice_mac)
        assert isinstance(mac_event, KeyVerificationMac)
        assert not bob.verified

        bob.receive_mac_event(mac_event)
        assert bob.state == SasState.mac_received
        assert not bob.verified

        bob.accept_sas()
        assert bob.verified

    def test_sas_old_mac_method(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)
        start_event.message_authentication_codes.remove(Sas._mac_normal)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )

        with pytest.raises(LocalProtocolError):
            alice.accept_sas()

        alice.set_their_pubkey(bob.pubkey)
        bob.set_their_pubkey(alice.pubkey)

        alice.state = SasState.key_received
        bob.state = SasState.key_received
        alice.chosen_mac_method = Sas._mac_normal
        bob.chosen_mac_method = Sas._mac_normal

        with pytest.raises(LocalProtocolError):
            alice.get_mac()

        alice.accept_sas()
        alice_mac = {"sender": alice_id, "content": alice.get_mac().content}

        mac_event = KeyVerificationMac.from_dict(alice_mac)
        assert isinstance(mac_event, KeyVerificationMac)
        assert not bob.verified

        bob.receive_mac_event(mac_event)
        assert bob.state == SasState.mac_received
        assert not bob.verified

        bob.accept_sas()
        assert bob.verified

    def test_sas_cancellation(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        assert not alice.canceled

        with pytest.raises(LocalProtocolError):
            alice.get_cancellation()

        alice.cancel()
        assert alice.canceled

        with pytest.raises(LocalProtocolError):
            alice.start_verification()

        cancellation = alice.get_cancellation().content
        assert cancellation == {
            "transaction_id": alice.transaction_id,
            "code": "m.user",
            "reason": "Canceled by user",
        }

    def test_sas_invalid_start(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )

        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)
        start_event.method = "m.sas.v0"

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )

        assert bob.canceled

    def test_sas_reject(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )

        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )

        with pytest.raises(LocalProtocolError):
            alice.reject_sas()

        alice.set_their_pubkey(bob.pubkey)
        bob.set_their_pubkey(alice.pubkey)
        alice.state = SasState.key_received
        bob.state = SasState.key_received

        alice.reject_sas()

        assert alice.canceled

    def test_sas_timeout(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )

        assert not alice.timed_out

        minute = timedelta(minutes=1)
        alice.creation_time -= minute

        assert not alice.timed_out
        alice.creation_time -= minute * 4
        assert alice.timed_out
        assert alice.canceled

    def test_sas_event_timeout(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        minute = timedelta(minutes=1)

        assert not alice.timed_out
        alice._last_event_time -= minute
        assert alice.timed_out
        assert alice.canceled

    def test_sas_local_errors(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )

        alice.set_their_pubkey(bob.pubkey)
        alice.state = SasState.canceled
        bob.state = SasState.canceled

        with pytest.raises(LocalProtocolError):
            bob.accept_verification()

        with pytest.raises(LocalProtocolError):
            alice.share_key()

        alice.sas_accepted = True

        with pytest.raises(LocalProtocolError):
            alice.get_mac()

    def test_sas_not_ok_events(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )
        accept = {"sender": bob_id, "content": bob.accept_verification().content}
        accept_event = KeyVerificationAccept.from_dict(accept)
        accept_event.sender = faker.mx_id()
        alice.receive_accept_event(accept_event)
        assert alice.canceled

        alice.state = SasState.created
        accept_event.sender = bob_id
        accept_event.transaction_id = "fake_id"
        alice.receive_accept_event(accept_event)
        assert alice.canceled

        accept_event.transaction_id = alice.transaction_id
        alice.receive_accept_event(accept_event)
        assert alice.canceled

        alice.state = SasState.created
        accept_event.hash = "fake_hash"
        alice.receive_accept_event(accept_event)
        assert alice.canceled

        alice.state = SasState.created
        accept_event.hash = Sas._hash_v1
        alice.receive_accept_event(accept_event)
        alice_key = {"sender": alice_id, "content": alice.share_key().content}
        alice_key_event = KeyVerificationKey.from_dict(alice_key)

        alice_key_event.sender = faker.mx_id()
        bob.receive_key_event(alice_key_event)
        assert bob.canceled

        bob.set_their_pubkey(alice.pubkey)
        bob.state = SasState.key_received
        bob.chosen_mac_method = Sas._mac_normal

        alice.chosen_mac_method = Sas._mac_normal
        alice.set_their_pubkey(bob.pubkey)
        alice.state = SasState.key_received

        bob.accept_sas()
        bob_mac = {"sender": bob_id, "content": bob.get_mac().content}

        mac_event = KeyVerificationMac.from_dict(bob_mac)

        mac_event.sender = faker.mx_id()
        alice.receive_mac_event(mac_event)
        assert alice.canceled

    def test_sas_mac_before_key(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )
        bob.set_their_pubkey(alice.pubkey)
        bob.state = SasState.key_received

        bob.chosen_mac_method = Sas._mac_normal
        bob.accept_sas()
        bob_mac = {"sender": bob_id, "content": bob.get_mac().content}

        mac_event = KeyVerificationMac.from_dict(bob_mac)

        alice.receive_mac_event(mac_event)

        assert alice.canceled

    def test_sas_invalid_mac(self):
        alice = Sas(
            alice_id,
            alice_device_id,
            alice_keys["ed25519"],
            bob_device,
        )
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )

        with pytest.raises(LocalProtocolError):
            alice.accept_sas()

        alice.set_their_pubkey(bob.pubkey)
        bob.set_their_pubkey(alice.pubkey)

        alice.state = SasState.key_received
        bob.state = SasState.key_received
        alice.chosen_mac_method = Sas._mac_normal
        bob.chosen_mac_method = Sas._mac_normal

        alice.accept_sas()
        alice_mac = {"sender": alice_id, "content": alice.get_mac().content}

        mac_event = KeyVerificationMac.from_dict(alice_mac)
        mac_event.keys = "FAKEKEYS"

        bob.receive_mac_event(mac_event)
        assert bob.canceled
        assert not bob.verified

        bob.state = SasState.key_received
        assert not bob.canceled

        mac_event = KeyVerificationMac.from_dict(alice_mac)
        mac_event.mac[f"ed25519:{alice_device_id}"] = "FAKEKEYS"

        bob.receive_mac_event(mac_event)
        assert bob.canceled
        assert not bob.verified

    def test_client_creation(self, olm_machine):
        bob_sas = Sas(
            bob_id,
            bob_device_id,
            olm_machine.account.identity_keys["ed25519"],
            bob_device,
        )

        start = {"sender": bob_id, "content": bob_sas.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        assert olm_machine.device_store[bob_id][bob_device_id]
        olm_machine.handle_key_verification(start_event)

        alice_sas = olm_machine.key_verifications[start_event.transaction_id]

        assert alice_sas

    def test_client_gc(self, olm_machine):
        bob_sas = Sas(
            bob_id,
            bob_device_id,
            olm_machine.account.identity_keys["ed25519"],
            bob_device,
        )

        start = {"sender": bob_id, "content": bob_sas.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)
        olm_machine.handle_key_verification(start_event)
        alice_sas = olm_machine.key_verifications[start_event.transaction_id]
        alice_sas.cancel()
        olm_machine.clear_verifications()
        alice_sas = olm_machine.key_verifications[start_event.transaction_id]
        assert alice_sas
        alice_sas.creation_time -= timedelta(minutes=25)
        olm_machine.clear_verifications()
        with pytest.raises(KeyError):
            alice_sas = olm_machine.key_verifications[start_event.transaction_id]

    def test_client_full_sas(self, olm_machine):
        alice_device = OlmDevice(
            olm_machine.user_id,
            olm_machine.device_id,
            olm_machine.account.identity_keys,
        )
        bob_device = olm_machine.device_store[bob_id][bob_device_id]
        bob_sas = Sas(
            bob_id,
            bob_device_id,
            bob_device.ed25519,
            alice_device,
        )

        start = {"sender": bob_id, "content": bob_sas.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        assert olm_machine.device_store[bob_id][bob_device_id]
        olm_machine.handle_key_verification(start_event)

        alice_sas = olm_machine.key_verifications[start_event.transaction_id]

        accept = {
            "sender": olm_machine.user_id,
            "content": alice_sas.accept_verification().content,
        }
        accept_event = KeyVerificationAccept.from_dict(accept)

        bob_sas.receive_accept_event(accept_event)

        bob_key = {"sender": bob_id, "content": bob_sas.share_key().content}
        bob_key_event = KeyVerificationKey.from_dict(bob_key)

        assert bob_sas.chosen_key_agreement == Sas._key_agreement_v2
        assert alice_sas.chosen_key_agreement == Sas._key_agreement_v2

        olm_machine.handle_key_verification(bob_key_event)

        alice_key = {"sender": alice_id, "content": alice_sas.share_key().content}
        alice_key_event = KeyVerificationKey.from_dict(alice_key)
        bob_sas.receive_key_event(alice_key_event)

        assert alice_sas.other_key_set
        assert bob_sas.other_key_set

        bob_sas.accept_sas()

        bob_mac = {"sender": bob_id, "content": bob_sas.get_mac().content}

        bob_mac_event = KeyVerificationMac.from_dict(bob_mac)

        olm_machine.handle_key_verification(bob_mac_event)
        assert alice_sas.state == SasState.mac_received
        assert not alice_sas.verified

        alice_sas.accept_sas()
        assert alice_sas.verified
        bob_mac_event.keys = "fake_keys"
        olm_machine.handle_key_verification(bob_mac_event)
        assert alice_sas.verified

    def test_client_invalid_key(self, olm_machine):
        alice_device = OlmDevice(
            olm_machine.user_id,
            olm_machine.device_id,
            olm_machine.account.identity_keys,
        )
        bob_sas = Sas(
            bob_id,
            bob_device_id,
            faker.olm_key_pair()["ed25519"],
            alice_device,
        )

        start = {"sender": bob_id, "content": bob_sas.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        assert olm_machine.device_store[bob_id][bob_device_id]
        olm_machine.handle_key_verification(start_event)

        alice_sas = olm_machine.key_verifications[start_event.transaction_id]

        accept = {
            "sender": olm_machine.user_id,
            "content": alice_sas.accept_verification().content,
        }
        accept_event = KeyVerificationAccept.from_dict(accept)

        bob_sas.receive_accept_event(accept_event)

        bob_key = {"sender": bob_id, "content": bob_sas.share_key().content}
        bob_key_event = KeyVerificationKey.from_dict(bob_key)

        olm_machine.handle_key_verification(bob_key_event)

        alice_key = {"sender": alice_id, "content": alice_sas.share_key().content}
        alice_key_event = KeyVerificationKey.from_dict(alice_key)
        bob_sas.receive_key_event(alice_key_event)

        assert alice_sas.other_key_set
        assert bob_sas.other_key_set

        bob_sas.accept_sas()

        bob_mac = {"sender": bob_id, "content": bob_sas.get_mac().content}

        bob_mac_event = KeyVerificationMac.from_dict(bob_mac)

        olm_machine.handle_key_verification(bob_mac_event)
        assert alice_sas.state == SasState.canceled
        assert not alice_sas.verified

        with pytest.raises(LocalProtocolError):
            alice_sas.accept_sas()

    def test_client_full_we_start(self, olm_machine):
        alice_device = OlmDevice(
            olm_machine.user_id,
            olm_machine.device_id,
            olm_machine.account.identity_keys,
        )
        bob_device = olm_machine.device_store[bob_id][bob_device_id]

        start = {
            "sender": alice_device.user_id,
            "content": olm_machine.create_sas(bob_device).content,
        }
        start_event = KeyVerificationStart.from_dict(start)

        bob_sas = Sas.from_key_verification_start(
            bob_device.user_id,
            bob_device.id,
            bob_device.ed25519,
            alice_device,
            start_event,
        )

        alice_sas = olm_machine.key_verifications[start_event.transaction_id]
        assert alice_sas

        accept = {"sender": bob_id, "content": bob_sas.accept_verification().content}
        accept_event = KeyVerificationAccept.from_dict(accept)
        olm_machine.handle_key_verification(accept_event)

        alice_key = {"sender": alice_id, "content": alice_sas.share_key().content}
        alice_key_event = KeyVerificationKey.from_dict(alice_key)
        bob_sas.receive_key_event(alice_key_event)

        bob_key = {"sender": bob_id, "content": bob_sas.share_key().content}
        bob_key_event = KeyVerificationKey.from_dict(bob_key)

        olm_machine.handle_key_verification(bob_key_event)

        assert alice_sas.other_key_set
        assert bob_sas.other_key_set

        bob_sas.accept_sas()

        bob_mac = {"sender": bob_id, "content": bob_sas.get_mac().content}

        bob_mac_event = KeyVerificationMac.from_dict(bob_mac)

        assert not olm_machine.is_device_verified(bob_device)
        alice_sas.accept_sas()
        olm_machine.handle_key_verification(bob_mac_event)
        assert alice_sas.state == SasState.mac_received
        assert alice_sas.verified
        assert olm_machine.is_device_verified(bob_device)

    def test_client_unknown_device(self, olm_machine):
        alice_device = OlmDevice(
            olm_machine.user_id,
            olm_machine.device_id,
            olm_machine.account.identity_keys,
        )

        bob_device = faker.olm_device()

        bob_sas = Sas(
            bob_device.user_id, bob_device.id, bob_device.ed25519, alice_device
        )

        start = {
            "sender": bob_device.user_id,
            "content": bob_sas.start_verification().content,
        }
        start_event = KeyVerificationStart.from_dict(start)
        olm_machine.handle_key_verification(start_event)

        assert start_event.transaction_id not in olm_machine.key_verifications
        assert bob_device.user_id in olm_machine.users_for_key_query

    def test_client_unsupported_method(self, olm_machine):
        alice_device = OlmDevice(
            olm_machine.user_id,
            olm_machine.device_id,
            olm_machine.account.identity_keys,
        )
        bob_device = olm_machine.device_store[bob_id][bob_device_id]

        bob_sas = Sas(
            bob_device.user_id, bob_device.id, bob_device.ed25519, alice_device
        )

        start = {
            "sender": bob_device.user_id,
            "content": bob_sas.start_verification().content,
        }
        start_event = KeyVerificationStart.from_dict(start)
        start_event.method = "unsupported"
        assert not olm_machine.outgoing_to_device_messages

        olm_machine.handle_key_verification(start_event)

        assert start_event.transaction_id not in olm_machine.key_verifications
        assert olm_machine.outgoing_to_device_messages
        to_device = olm_machine.outgoing_to_device_messages[0]
        assert start_event.transaction_id == to_device.content["transaction_id"]

    def test_client_unknown_txid(self, olm_machine):
        alice_device = OlmDevice(
            olm_machine.user_id,
            olm_machine.device_id,
            olm_machine.account.identity_keys,
        )
        bob_device = olm_machine.device_store[bob_id][bob_device_id]

        bob_sas = Sas(
            bob_device.user_id, bob_device.id, bob_device.ed25519, alice_device
        )

        start = {
            "sender": bob_device.user_id,
            "content": bob_sas.start_verification().content,
        }
        start_event = KeyVerificationStart.from_dict(start)
        olm_machine.handle_key_verification(start_event)

        bob_key = {"sender": bob_id, "content": bob_sas.share_key().content}
        bob_key_event = KeyVerificationKey.from_dict(bob_key)
        bob_key_event.transaction_id = "unknown"
        olm_machine.handle_key_verification(bob_key_event)
        alice_sas = olm_machine.key_verifications[start_event.transaction_id]
        assert alice_sas
        assert not alice_sas.other_key_set

        assert bob_key_event.transaction_id not in olm_machine.key_verifications

    def test_client_accept_cancel(self, olm_machine):
        alice_device = OlmDevice(
            olm_machine.user_id,
            olm_machine.device_id,
            olm_machine.account.identity_keys,
        )
        bob_device = olm_machine.device_store[bob_id][bob_device_id]

        start = {
            "sender": alice_device.user_id,
            "content": olm_machine.create_sas(bob_device).content,
        }
        start_event = KeyVerificationStart.from_dict(start)

        bob_sas = Sas.from_key_verification_start(
            bob_device.user_id,
            bob_device.id,
            bob_device.ed25519,
            alice_device,
            start_event,
        )

        alice_sas = olm_machine.key_verifications[start_event.transaction_id]
        assert alice_sas

        accept = {"sender": bob_id, "content": bob_sas.accept_verification().content}
        accept_event = KeyVerificationAccept.from_dict(accept)
        olm_machine.handle_key_verification(accept_event)
        assert not alice_sas.canceled
        olm_machine.handle_key_verification(accept_event)
        assert alice_sas.canceled

    def test_client_cancel_event(self, olm_machine):
        alice_device = OlmDevice(
            olm_machine.user_id,
            olm_machine.device_id,
            olm_machine.account.identity_keys,
        )
        bob_device = olm_machine.device_store[bob_id][bob_device_id]

        start = {
            "sender": alice_device.user_id,
            "content": olm_machine.create_sas(bob_device).content,
        }
        start_event = KeyVerificationStart.from_dict(start)

        bob_sas = Sas.from_key_verification_start(
            bob_device.user_id,
            bob_device.id,
            bob_device.ed25519,
            alice_device,
            start_event,
        )

        alice_sas = olm_machine.key_verifications[start_event.transaction_id]
        assert alice_sas

        bob_sas.cancel()
        cancel = {"sender": bob_id, "content": bob_sas.get_cancellation().content}
        cancel_event = KeyVerificationCancel.from_dict(cancel)
        assert not alice_sas.canceled
        olm_machine.handle_key_verification(cancel_event)
        assert alice_sas.canceled
        assert alice_sas.transaction_id not in olm_machine.key_verifications

    def test_key_cancel(self, olm_machine):
        alice_device = OlmDevice(
            olm_machine.user_id,
            olm_machine.device_id,
            olm_machine.account.identity_keys,
        )
        bob_device = olm_machine.device_store[bob_id][bob_device_id]

        bob_sas = Sas(
            bob_device.user_id, bob_device.id, bob_device.ed25519, alice_device
        )

        start = {
            "sender": bob_device.user_id,
            "content": bob_sas.start_verification().content,
        }
        start_event = KeyVerificationStart.from_dict(start)
        olm_machine.handle_key_verification(start_event)

        bob_key = {"sender": bob_id, "content": bob_sas.share_key().content}
        assert not olm_machine.outgoing_to_device_messages
        bob_key_event = KeyVerificationKey.from_dict(bob_key)
        olm_machine.handle_key_verification(bob_key_event)
        alice_sas = olm_machine.key_verifications[start_event.transaction_id]

        assert alice_sas
        assert not alice_sas.canceled
        assert alice_sas.other_key_set

        olm_machine.handle_key_verification(bob_key_event)
        assert alice_sas.canceled
        assert olm_machine.outgoing_to_device_messages
        to_device = olm_machine.outgoing_to_device_messages[0]
        assert start_event.transaction_id == to_device.content["transaction_id"]

    def test_duplicate_verification(self, olm_machine):
        alice_device = OlmDevice(
            olm_machine.user_id,
            olm_machine.device_id,
            olm_machine.account.identity_keys,
        )
        bob_device = olm_machine.device_store[bob_id][bob_device_id]

        bob_sas = Sas(
            bob_device.user_id, bob_device.id, bob_device.ed25519, alice_device
        )
        start = {
            "sender": bob_device.user_id,
            "content": bob_sas.start_verification().content,
        }

        start_event = KeyVerificationStart.from_dict(start)

        olm_machine.handle_key_verification(start_event)
        alice_sas = olm_machine.key_verifications[start_event.transaction_id]
        assert alice_sas
        olm_machine.handle_key_verification(start_event)

        assert alice_sas.canceled

        new_alice_sas = olm_machine.get_active_sas(bob_id, bob_device_id)
        assert new_alice_sas
        assert not new_alice_sas.canceled

    def test_client_sas_expiration(self, olm_machine):
        bob_device = olm_machine.device_store[bob_id][bob_device_id]
        olm_machine.create_sas(bob_device)
        sas = olm_machine.get_active_sas(bob_id, bob_device_id)
        assert sas

        olm_machine.clear_verifications()

        assert sas in olm_machine.key_verifications.values()
        minute = timedelta(minutes=1)
        sas.creation_time -= minute * 5

        olm_machine.clear_verifications()
        assert sas.canceled
        assert sas not in olm_machine.key_verifications.values()

    def test_full_sas_key_agreement_v1(self, olm_machine):
        alice_device = OlmDevice(
            olm_machine.user_id,
            olm_machine.device_id,
            olm_machine.account.identity_keys,
        )

        bob_device = olm_machine.device_store[bob_id][bob_device_id]
        bob_sas = Sas(
            bob_id,
            bob_device_id,
            bob_device.ed25519,
            alice_device,
        )

        start = {"sender": bob_id, "content": bob_sas.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)
        start_event.key_agreement_protocols = [Sas._key_agreement_v1]

        assert olm_machine.device_store[bob_id][bob_device_id]
        olm_machine.handle_key_verification(start_event)

        alice_sas = olm_machine.key_verifications[start_event.transaction_id]

        accept = {
            "sender": olm_machine.user_id,
            "content": alice_sas.accept_verification().content,
        }
        accept_event = KeyVerificationAccept.from_dict(accept)

        bob_sas.receive_accept_event(accept_event)

        assert bob_sas.chosen_key_agreement == Sas._key_agreement_v1
        assert alice_sas.chosen_key_agreement == Sas._key_agreement_v1

        bob_key = {"sender": bob_id, "content": bob_sas.share_key().content}
        bob_key_event = KeyVerificationKey.from_dict(bob_key)

        olm_machine.handle_key_verification(bob_key_event)

        alice_key = {"sender": alice_id, "content": alice_sas.share_key().content}
        alice_key_event = KeyVerificationKey.from_dict(alice_key)
        bob_sas.receive_key_event(alice_key_event)

        assert alice_sas.other_key_set
        assert bob_sas.other_key_set

        assert alice_sas.get_emoji() == alice_sas.get_emoji()

        bob_sas.accept_sas()

        bob_mac = {"sender": bob_id, "content": bob_sas.get_mac().content}

        bob_mac_event = KeyVerificationMac.from_dict(bob_mac)

        olm_machine.handle_key_verification(bob_mac_event)
        assert alice_sas.state == SasState.mac_received
        assert not alice_sas.verified

        alice_sas.accept_sas()
        assert alice_sas.verified
        bob_mac_event.keys = "fake_keys"
        olm_machine.handle_key_verification(bob_mac_event)
        assert alice_sas.verified


class TestModernFlow:
    """Tests for the modern (request/ready/done) key verification flow and
    the MSC3783 fixed-base64 MAC method that modern Element clients require.

    See https://github.com/matrix-nio/matrix-nio/issues/430 — without these
    additions, matrix-nio's SAS verification cancels against modern Element
    clients with "The expected key did not match the verified one".
    """

    def test_v2_mac_method_is_advertised(self):
        """The start event must advertise hkdf-hmac-sha256.v2 so modern
        Element will select it. Without it the MAC computed by libolm's
        original hkdf-hmac-sha256 carries the long-standing base64 bug
        that modern crypto rejects.
        """
        alice = Sas(alice_id, alice_device_id, alice_keys["ed25519"], bob_device)
        start_content = alice.start_verification().content
        assert "hkdf-hmac-sha256.v2" in start_content["message_authentication_codes"]

    def test_v2_mac_method_is_chosen_when_offered(self):
        """When the responder side accepts a start that advertises v2, it
        must pick v2 in preference to the buggy v1 variant.
        """
        alice = Sas(alice_id, alice_device_id, alice_keys["ed25519"], bob_device)
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )
        accept_content = bob.accept_verification().content
        assert accept_content["message_authentication_code"] == "hkdf-hmac-sha256.v2"

    def test_v2_mac_roundtrip_uses_calculate_mac_fixed_base64(self):
        """A full alice→bob MAC exchange must validate when both sides use
        the v2 method. This is the bytes-on-the-wire test: bob receives
        alice's MAC and verifies it.
        """
        alice = Sas(alice_id, alice_device_id, alice_keys["ed25519"], bob_device)
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)

        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )

        accept = {"sender": bob_id, "content": bob.accept_verification().content}
        accept_event = KeyVerificationAccept.from_dict(accept)
        alice.receive_accept_event(accept_event)
        assert alice.chosen_mac_method == "hkdf-hmac-sha256.v2"

        alice.set_their_pubkey(bob.pubkey)
        bob.set_their_pubkey(alice.pubkey)
        alice.state = SasState.key_received
        bob.state = SasState.key_received

        alice.accept_sas()
        alice_mac = {"sender": alice_id, "content": alice.get_mac().content}
        mac_event = KeyVerificationMac.from_dict(alice_mac)

        bob.receive_mac_event(mac_event)
        assert not bob.canceled
        assert bob.state == SasState.mac_received
        bob.accept_sas()
        assert bob.verified

    def test_request_event_parses(self):
        """m.key.verification.request must surface as a KeyVerificationRequest
        event, not the UnknownToDeviceEvent fallback. Without this, the modern
        flow is invisible to library users.
        """
        from nio.events import KeyVerificationRequest
        from nio.events.to_device import ToDeviceEvent

        event_dict = {
            "type": "m.key.verification.request",
            "sender": bob_id,
            "content": {
                "from_device": bob_device_id,
                "transaction_id": "txn-modern-001",
                "methods": ["m.sas.v1"],
                "timestamp": 1700000000000,
            },
        }
        parsed = ToDeviceEvent.parse_event(event_dict)
        assert isinstance(parsed, KeyVerificationRequest)
        assert parsed.transaction_id == "txn-modern-001"
        assert parsed.from_device == bob_device_id
        assert parsed.methods == ["m.sas.v1"]

    def test_ready_event_parses(self):
        """m.key.verification.ready, sent by the responder in the modern
        flow, must surface as a KeyVerificationReady event.
        """
        from nio.events import KeyVerificationReady
        from nio.events.to_device import ToDeviceEvent

        event_dict = {
            "type": "m.key.verification.ready",
            "sender": bob_id,
            "content": {
                "from_device": bob_device_id,
                "transaction_id": "txn-modern-002",
                "methods": ["m.sas.v1"],
            },
        }
        parsed = ToDeviceEvent.parse_event(event_dict)
        assert isinstance(parsed, KeyVerificationReady)
        assert parsed.transaction_id == "txn-modern-002"
        assert parsed.methods == ["m.sas.v1"]

    def test_done_event_parses(self):
        """m.key.verification.done — the final ack of the modern flow —
        must surface as a KeyVerificationDone event. Without it both sides
        cannot signal success and Element marks verification incomplete.
        """
        from nio.events import KeyVerificationDone
        from nio.events.to_device import ToDeviceEvent

        event_dict = {
            "type": "m.key.verification.done",
            "sender": bob_id,
            "content": {"transaction_id": "txn-modern-003"},
        }
        parsed = ToDeviceEvent.parse_event(event_dict)
        assert isinstance(parsed, KeyVerificationDone)
        assert parsed.transaction_id == "txn-modern-003"

    def test_sas_responds_to_request_with_ready(self):
        """A Sas built from a verification request must be able to emit a
        ready response advertising the SAS method.
        """
        from nio.events import KeyVerificationRequest

        request_dict = {
            "type": "m.key.verification.request",
            "sender": alice_id,
            "content": {
                "from_device": alice_device_id,
                "transaction_id": "txn-modern-004",
                "methods": ["m.sas.v1", "m.qr_code.scan.v1"],
                "timestamp": 1700000000000,
            },
        }
        request_event = KeyVerificationRequest.from_dict(request_dict)

        bob = Sas.from_key_verification_request(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, request_event
        )
        assert not bob.we_started_it
        assert bob.transaction_id == "txn-modern-004"

        ready_msg = bob.accept_request()
        assert ready_msg.type == "m.key.verification.ready"
        assert ready_msg.content["from_device"] == bob_device_id
        assert ready_msg.content["transaction_id"] == "txn-modern-004"
        assert "m.sas.v1" in ready_msg.content["methods"]

    def test_sas_emits_done_after_verification(self):
        """Once both sides have exchanged valid MACs and accepted the SAS,
        the modern flow requires emitting m.key.verification.done.
        """
        alice = Sas(alice_id, alice_device_id, alice_keys["ed25519"], bob_device)
        start = {"sender": alice_id, "content": alice.start_verification().content}
        start_event = KeyVerificationStart.from_dict(start)
        bob = Sas.from_key_verification_start(
            bob_id, bob_device_id, bob_keys["ed25519"], alice_device, start_event
        )
        accept = {"sender": bob_id, "content": bob.accept_verification().content}
        alice.receive_accept_event(KeyVerificationAccept.from_dict(accept))
        alice.set_their_pubkey(bob.pubkey)
        bob.set_their_pubkey(alice.pubkey)
        alice.state = SasState.key_received
        bob.state = SasState.key_received
        alice.accept_sas()
        bob.accept_sas()
        bob.receive_mac_event(
            KeyVerificationMac.from_dict(
                {"sender": alice_id, "content": alice.get_mac().content}
            )
        )
        assert bob.verified

        done_msg = bob.get_done()
        assert done_msg.type == "m.key.verification.done"
        assert done_msg.content == {"transaction_id": bob.transaction_id}

    def test_sas_get_done_rejects_unverified(self):
        """get_done must refuse if the SAS hasn't actually verified — sending
        done prematurely would tell Element the keys are trusted before any
        MAC has been validated.
        """
        alice = Sas(alice_id, alice_device_id, alice_keys["ed25519"], bob_device)
        with pytest.raises(LocalProtocolError):
            alice.get_done()


class TestModernFlowOlmMachine:
    """Integration tests for the modern flow at the OlmMachine layer.

    These walk handle_key_verification end-to-end so the wiring between
    received events and the outgoing_to_device_messages queue is exercised
    just like a real Element session would drive it.
    """

    def _make_request_event(self, transaction_id="txn-int-001"):
        from nio.events import KeyVerificationRequest

        return KeyVerificationRequest.from_dict(
            {
                "type": "m.key.verification.request",
                "sender": "@bob:example.org",
                "content": {
                    "from_device": "JLAFKJWSRS",
                    "transaction_id": transaction_id,
                    "methods": ["m.sas.v1"],
                    "timestamp": 1700000000000,
                },
            }
        )

    def test_olm_machine_replies_to_request_with_ready(self, olm_machine):
        """Receiving a verification request must queue a ready response in
        outgoing_to_device_messages and register a SAS for the txn id.
        """
        olm_machine.outgoing_to_device_messages.clear()
        request = self._make_request_event("txn-int-ready")

        olm_machine.handle_key_verification(request)

        assert request.transaction_id in olm_machine.key_verifications
        sas = olm_machine.key_verifications[request.transaction_id]
        assert not sas.canceled
        assert sas.state == SasState.requested

        assert len(olm_machine.outgoing_to_device_messages) == 1
        ready = olm_machine.outgoing_to_device_messages[0]
        assert ready.type == "m.key.verification.ready"
        assert ready.content["from_device"] == olm_machine.device_id
        assert ready.content["transaction_id"] == request.transaction_id

    def test_olm_machine_cancels_request_with_no_supported_methods(
        self, olm_machine
    ):
        from nio.events import KeyVerificationRequest

        bad_request = KeyVerificationRequest.from_dict(
            {
                "type": "m.key.verification.request",
                "sender": "@bob:example.org",
                "content": {
                    "from_device": "JLAFKJWSRS",
                    "transaction_id": "txn-int-bad",
                    "methods": ["m.qr_code.scan.v1"],
                    "timestamp": 1700000000000,
                },
            }
        )
        olm_machine.outgoing_to_device_messages.clear()

        olm_machine.handle_key_verification(bad_request)

        assert len(olm_machine.outgoing_to_device_messages) == 1
        msg = olm_machine.outgoing_to_device_messages[0]
        assert msg.type == "m.key.verification.cancel"

    def test_olm_machine_absorbs_start_into_existing_request_sas(
        self, olm_machine
    ):
        """When Start arrives for a txn id we already created from a Request,
        the SAS must transition in place rather than being replaced.
        """
        olm_machine.outgoing_to_device_messages.clear()
        request = self._make_request_event("txn-int-absorb")
        olm_machine.handle_key_verification(request)
        sas_before = olm_machine.key_verifications[request.transaction_id]
        olm_machine.outgoing_to_device_messages.clear()

        # Build a Start that matches the request's txn id.
        bob_sas = Sas(
            "@bob:example.org",
            "JLAFKJWSRS",
            olm_machine.account.identity_keys["ed25519"],
            sas_before.other_olm_device,
            transaction_id=request.transaction_id,
        )
        start = {
            "sender": "@bob:example.org",
            "content": bob_sas.start_verification().content,
        }
        start_event = KeyVerificationStart.from_dict(start)

        olm_machine.handle_key_verification(start_event)

        # Same SAS object, now started.
        sas_after = olm_machine.key_verifications[request.transaction_id]
        assert sas_after is sas_before
        assert sas_after.state == SasState.started
        assert not sas_after.canceled
        # No cancel/start replies should have been queued — the next outgoing
        # message in the legacy flow is the Accept, sent by client.accept_key_verification.
        for msg in olm_machine.outgoing_to_device_messages:
            assert msg.type != "m.key.verification.cancel"

    def test_olm_machine_emits_done_after_successful_mac(self, olm_machine):
        """End-to-end: drive the legacy flow through to MAC and assert that
        the m.key.verification.done message is queued once the SAS reaches
        the verified state. This mimics a bot that auto-confirms the SAS
        before receiving the peer's MAC (the koan E2EE bot's behaviour).
        """
        alice_olm_device = OlmDevice(
            olm_machine.user_id,
            olm_machine.device_id,
            olm_machine.account.identity_keys,
        )
        bob_olm_device = olm_machine.device_store[bob_id][bob_device_id]
        bob_sas = Sas(
            bob_id,
            bob_device_id,
            bob_olm_device.ed25519,
            alice_olm_device,
        )

        start = {
            "sender": bob_id,
            "content": bob_sas.start_verification().content,
        }
        olm_machine.handle_key_verification(KeyVerificationStart.from_dict(start))
        alice_sas = olm_machine.key_verifications[bob_sas.transaction_id]

        accept_msg = alice_sas.accept_verification()
        bob_sas.receive_accept_event(
            KeyVerificationAccept.from_dict(
                {"sender": olm_machine.user_id, "content": accept_msg.content}
            )
        )

        bob_key = {
            "sender": bob_id,
            "content": bob_sas.share_key().content,
        }
        olm_machine.handle_key_verification(KeyVerificationKey.from_dict(bob_key))
        alice_key = {
            "sender": olm_machine.user_id,
            "content": alice_sas.share_key().content,
        }
        bob_sas.receive_key_event(KeyVerificationKey.from_dict(alice_key))

        # Bot-style auto-accept on both ends, BEFORE the peer's MAC arrives.
        alice_sas.accept_sas()
        bob_sas.accept_sas()

        olm_machine.outgoing_to_device_messages.clear()
        bob_mac = {
            "sender": bob_id,
            "content": bob_sas.get_mac().content,
        }
        olm_machine.handle_key_verification(
            KeyVerificationMac.from_dict(bob_mac)
        )

        assert alice_sas.verified
        msg_types = [m.type for m in olm_machine.outgoing_to_device_messages]
        assert "m.key.verification.done" in msg_types

    def test_olm_machine_handles_done_event_silently(self, olm_machine):
        """Receiving a done from the other side after we've already done our
        bit must be a no-op (no cancellation, no extra queued messages).
        """
        from nio.events import KeyVerificationDone

        # Stand up a SAS so the lookup succeeds.
        request = self._make_request_event("txn-int-done")
        olm_machine.handle_key_verification(request)
        olm_machine.outgoing_to_device_messages.clear()

        done = KeyVerificationDone.from_dict(
            {
                "type": "m.key.verification.done",
                "sender": "@bob:example.org",
                "content": {"transaction_id": request.transaction_id},
            }
        )
        olm_machine.handle_key_verification(done)

        assert olm_machine.outgoing_to_device_messages == []
        # And the request-state SAS is still there, not canceled.
        assert not olm_machine.key_verifications[request.transaction_id].canceled
