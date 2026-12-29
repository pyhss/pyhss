# Copyright 2026 PyHSS contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest
from osmocom.gsup.message import MsgType

from S6a_crypt import ResyncMacError
from database import AUC, SUBSCRIBER, Database
from gsup.controller.air import AIRController
from gsup.protocol.gsup_msg import GMMCause, GsupMessageBuilder, GsupMessageUtil
from logtool import LogTool
from milenage import Milenage, xor
from pyhss_config import config

IMSI = "001019000000555"
KI_HEX = "3c6e0b8a9c15224a8228b9a98ca1531d"
OPC_HEX = "762a2206fe0b4151ace403c86a11e479"
KI = bytes.fromhex(KI_HEX)
OPC = bytes.fromhex(OPC_HEX)
RAND = bytes.fromhex("00112233445566778899aabbccddeeff")


def make_auts(rand, sqn_ms, amf=b"\x00\x00"):
    ak = Milenage.f5_star(KI, rand, OPC)
    sqn_bytes = sqn_ms.to_bytes(6, "big")
    _, mac_s = Milenage.f1(KI, sqn_bytes, rand, OPC, amf)
    return xor(sqn_bytes, ak) + mac_s


@pytest.fixture(scope="module")
def resync_db(create_test_db):
    database = Database(LogTool(config))
    auc_id = database.CreateObj(
        AUC,
        {
            "ki": KI_HEX,
            "opc": OPC_HEX,
            "amf": "8000",
            "sqn": 0,
            "imsi": IMSI,
            "algo": "0",
        },
    )["auc_id"]
    subscriber_id = database.CreateObj(
        SUBSCRIBER,
        {"auc_id": auc_id, "default_apn": 1, "apn_list": "1", "imsi": IMSI, "msisdn": "555"},
    )["subscriber_id"]
    database.resync_auc_id = auc_id
    database.resync_subscriber_id = subscriber_id
    yield database
    database.DeleteObj(SUBSCRIBER, subscriber_id)
    database.DeleteObj(AUC, auc_id)


def get_sqn(db):
    return db.GetObj(AUC, db.resync_auc_id)["sqn"]


def set_sqn(db, sqn):
    db.Update_AuC_SQN(db.resync_auc_id, set_sqn=sqn, policy="set")


def handle_air(db, rand, auts, num_vectors=1):
    logger = MagicMock()
    logger.logAsync = AsyncMock()
    controller = AIRController(logger, db)
    responses = []

    async def capture_send(peer, response):
        responses.append(response)

    controller._send_gsup_response = capture_send
    message = (
        GsupMessageBuilder()
        .with_msg_type(MsgType.SEND_AUTH_INFO_REQUEST)
        .with_ie("imsi", IMSI)
        .with_ie("rand", rand)
        .with_ie("auts", auts)
        .with_ie("num_vectors_req", num_vectors)
        .build()
    )
    asyncio.run(controller.handle_message(MagicMock(), message))
    assert len(responses) == 1
    return responses[0]


def invalid_auts(case):
    auts = make_auts(RAND, 0x123)
    if case == "corrupt_mac":
        return auts[:-1] + bytes([auts[-1] ^ 0x01]), RAND
    if case == "mismatched_rand":
        return auts, bytes(b ^ 0xFF for b in RAND)
    raise AssertionError(case)


def test_generate_auts_uses_fixed_amf_star():
    sqn_bytes = (0x123).to_bytes(6, "big")
    auts = Milenage(b"\x80\x00").generate_auts(KI, OPC, RAND, 0x123)
    assert auts[6:] == Milenage.f1(KI, sqn_bytes, RAND, OPC, b"\x00\x00")[1]
    assert auts[6:] != Milenage.f1(KI, sqn_bytes, RAND, OPC, b"\x80\x00")[1]


def test_valid_resync_with_fixed_amf_star_updates_sqn(resync_db):
    set_sqn(resync_db, 100)
    auts = make_auts(RAND, 0x123)
    resync_db.Get_Vectors_AuC(resync_db.resync_auc_id, "sqn_resync", auts=auts.hex(), rand=RAND)
    assert get_sqn(resync_db) == 0x123 + resync_db.sqn_increment


def test_gsup_air_valid_resync_with_fixed_amf_star_returns_vectors(resync_db):
    set_sqn(resync_db, 100)
    auts = make_auts(RAND, 0x123)
    response = handle_air(resync_db, RAND, auts)
    assert response.msg_type == MsgType.SEND_AUTH_INFO_RESULT
    assert any("auth_tuple" in ie for ie in response.to_dict()["ies"])
    assert get_sqn(resync_db) == 0x123 + 2 * resync_db.sqn_increment


def test_valid_resync_can_lower_poisoned_sqn(resync_db):
    set_sqn(resync_db, 5000)
    auts = make_auts(RAND, 0x123)
    resync_db.Get_Vectors_AuC(resync_db.resync_auc_id, "sqn_resync", auts=auts.hex(), rand=RAND)
    assert get_sqn(resync_db) == 0x123 + resync_db.sqn_increment


@pytest.mark.parametrize("case", ["corrupt_mac", "mismatched_rand"])
def test_resync_rejects_invalid_mac_s_without_updating_sqn(resync_db, case):
    set_sqn(resync_db, 5000)
    auts, resync_rand = invalid_auts(case)
    with pytest.raises(ResyncMacError):
        resync_db.Get_Vectors_AuC(resync_db.resync_auc_id, "sqn_resync", auts=auts.hex(), rand=resync_rand)
    assert get_sqn(resync_db) == 5000


def test_resync_rejects_malformed_auts(resync_db):
    set_sqn(resync_db, 5000)
    with pytest.raises(ResyncMacError):
        resync_db.Get_Vectors_AuC(resync_db.resync_auc_id, "sqn_resync", auts="00112233", rand=RAND)
    assert get_sqn(resync_db) == 5000


@pytest.mark.parametrize("case", ["corrupt_mac", "mismatched_rand"])
def test_gsup_air_invalid_resync_returns_error_without_sqn_change(resync_db, case):
    set_sqn(resync_db, 5000)
    auts, resync_rand = invalid_auts(case)
    response = handle_air(resync_db, resync_rand, auts)
    response_dict = response.to_dict()
    assert response.msg_type == MsgType.SEND_AUTH_INFO_ERROR
    assert GsupMessageUtil.get_first_ie_by_name("cause", response_dict) == GMMCause.MAC_FAIL.value
    assert not any("auth_tuple" in ie for ie in response_dict["ies"])
    assert get_sqn(resync_db) == 5000
