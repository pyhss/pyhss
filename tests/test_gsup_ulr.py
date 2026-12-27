# Copyright 2026 PyHSS contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from gsup.controller.ulr import ULRController
from gsup.protocol.gsup_msg import GsupMessageBuilder
from osmocom.gsup.message import MsgType

IMSI = "262423403000001"


def _attributes(geran="allowed", utran="allowed", eutran="allowed"):
    return [
        {"key": "rat_restriction_2g", "value": geran},
        {"key": "rat_restriction_3g", "value": utran},
        {"key": "rat_restriction_4g", "value": eutran},
    ]


def _message(rat_type=None):
    builder = (GsupMessageBuilder()
               .with_msg_type(MsgType.UPDATE_LOCATION_REQUEST)
               .with_ie("imsi", IMSI))
    if rat_type is not None:
        builder.with_ie("current_rat_type", [rat_type])
    return builder.build()


def _handle_ulr(attributes, rat_type=None):
    logger = MagicMock()
    logger.logAsync = AsyncMock()
    database = MagicMock()
    database.Get_Gsup_SubscriberInfo.return_value = MagicMock(imsi=IMSI)
    database.Get_Subscriber.return_value = {"attributes": attributes}
    transactions = {}
    controller = ULRController(logger, database, transactions, {})
    controller._send_gsup_response = AsyncMock()
    transaction = MagicMock()
    transaction.begin_invoke = AsyncMock()
    peer = MagicMock()
    peer.name = "SGSN"

    with patch("gsup.controller.ulr.ULRTransaction", return_value=transaction):
        asyncio.run(controller.handle_message(peer, _message(rat_type)))

    return controller, transaction


def _assert_accepted(controller, transaction):
    transaction.begin_invoke.assert_awaited_once()
    controller._send_gsup_response.assert_not_awaited()


def _assert_rejected(controller, transaction):
    transaction.begin_invoke.assert_not_awaited()
    response = controller._send_gsup_response.await_args.args[1]
    assert response.msg_type == MsgType.UPDATE_LOCATION_ERROR


@pytest.mark.parametrize("geran, utran, accepted", [
    ("allowed", "forbidden", True),
    ("forbidden", "allowed", True),
    ("forbidden", "forbidden", False),
])
def test_missing_rat_type_rejects_only_if_all_checked_rats_are_forbidden(geran, utran, accepted):
    controller, transaction = _handle_ulr(_attributes(geran=geran, utran=utran))

    if accepted:
        _assert_accepted(controller, transaction)
    else:
        _assert_rejected(controller, transaction)


@pytest.mark.parametrize("rat_type, attributes, accepted", [
    ("geran", _attributes(geran="forbidden", utran="allowed"), False),
    ("utran", _attributes(geran="forbidden", utran="allowed"), True),
    ("eutran", _attributes(geran="allowed", utran="allowed", eutran="forbidden"), False),
])
def test_explicit_rat_type_checks_only_that_rat(rat_type, attributes, accepted):
    controller, transaction = _handle_ulr(attributes, rat_type=rat_type)

    if accepted:
        _assert_accepted(controller, transaction)
    else:
        _assert_rejected(controller, transaction)
