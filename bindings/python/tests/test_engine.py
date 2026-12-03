"""The engine through the Python binding, with no relay."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
import snailfish as sf
from keystores import MemStore, stored

if TYPE_CHECKING:
    from pathlib import Path

LOG = "l_" + "1" * 32


def space(log_id: str) -> sf.SpaceRef:
    """A space reference on a relay that the test never calls."""
    return sf.SpaceRef(
        relay_url="https://r.example/",
        tenant="t_" + "0" * 32,
        log_id=log_id,
        app_id="com.example.tasks",
    )


def test_second_engine_on_one_directory_is_refused(tmp_path: Path) -> None:
    sp = space(LOG)
    ks = stored(sf.new_device_keys(), sp.log_id)
    first = sf.Engine.open(str(tmp_path), sp, ks)
    with pytest.raises(sf.SnailfishError.Locked):
        sf.Engine.open(str(tmp_path), sp, ks)
    del first


def test_enqueue_refuses_other_bytes_for_a_known_change_id(tmp_path: Path) -> None:
    keys = sf.new_device_keys()
    keys.app_key = bytes(range(32))
    engine = sf.Engine.open(str(tmp_path), space(LOG), stored(keys, LOG))
    cid = engine.new_change_id()
    assert len(cid) == 16
    row = sf.OutboxRow(change_id=cid, change_bytes=b"x")
    assert engine.enqueue_many([row]).stored == [cid]
    assert engine.enqueue_many([row]).stored == []
    other = sf.OutboxRow(change_id=cid, change_bytes=b"y")
    assert engine.enqueue_many([other]).refused == [cid]
    assert engine.outbox_len() == 1


def test_enqueue_without_an_app_key_is_invalid(tmp_path: Path) -> None:
    """A new device has no app key until its enrollment check passes, so the
    engine cannot encrypt a change yet."""
    keys = sf.new_device_keys()
    engine = sf.Engine.open(str(tmp_path), space(LOG), stored(keys, LOG))
    row = sf.OutboxRow(change_id=engine.new_change_id(), change_bytes=b"x")
    with pytest.raises(sf.SnailfishError.Invalid):
        engine.enqueue_many([row])


@pytest.mark.parametrize(
    ("levels", "status"),
    [
        # A relay of release 0.2 (PROTOCOL.md 10.4).
        (b"[1]", sf.Status.RELAY_TOO_OLD()),
        # A relay with only higher levels: the app needs an update.
        (b"[3]", sf.Status.UPDATE_REQUIRED()),
    ],
)
def test_info_without_the_engine_level_names_the_update(
    tmp_path: Path, levels: bytes, status: sf.Status
) -> None:
    keys = sf.new_device_keys()
    engine = sf.Engine.open(str(tmp_path), space(LOG), stored(keys, LOG))
    sync = engine.start_sync()
    req = sync.next_request()
    assert req is not None
    assert (req.method, req.url) == ("GET", "https://r.example/v1/info")
    sync.handle_response(200, [], b'{"levels":' + levels + b',"limits":{}}')
    assert sync.next_request() is None
    assert engine.status() == status


def test_release_0_2_key_item_is_recreate_required(tmp_path: Path) -> None:
    """A 96-byte item of release 0.2 (a 32-byte Ed25519 seed) crosses the
    binding as its own error, so the app can reset the space ([FRK-6])."""
    s = MemStore()
    s.items[LOG] = bytes(96)
    with pytest.raises(sf.SnailfishError.RecreateRequired, match="key store item"):
        sf.Engine.open(str(tmp_path), space(LOG), s)


def test_short_key_item_is_a_key_store_error(tmp_path: Path) -> None:
    keys = sf.new_device_keys()
    keys.app_key = bytes(31)
    with pytest.raises(sf.SnailfishError.KeyStore):
        sf.Engine.open(str(tmp_path), space(LOG), stored(keys, LOG))


def test_key_store_failure_crosses_the_binding(tmp_path: Path) -> None:
    """A store that raises, as the keychain does without its entitlement,
    stops the open with the cause (C62). An empty store also stops it."""
    with pytest.raises(sf.SnailfishError.KeyStore, match="errSecMissingEntitlement"):
        sf.Engine.open(str(tmp_path), space(LOG), MemStore(fail=True))
    with pytest.raises(sf.SnailfishError.KeyStore, match="no keys"):
        sf.Engine.open(str(tmp_path), space(LOG), MemStore())


def test_device_id_refuses_a_short_seal_key() -> None:
    with pytest.raises(sf.SnailfishError.Invalid):
        sf.device_id(bytes(32), bytes(1215))
