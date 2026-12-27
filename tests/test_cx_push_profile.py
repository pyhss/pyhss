# Copyright 2026 PyHSS contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
import importlib
import json
from types import SimpleNamespace
from unittest.mock import Mock, patch

import jinja2
import pytest
import sqlalchemy

import database
import diameter as DiameterLib


PROFILE_XML = "<IMSSubscription><PrivateID>{{ iFC_vars['imsi'] }}</PrivateID><MSISDN>{{ iFC_vars['msisdn'] }}</MSISDN></IMSSubscription>"


def make_diameter():
    diameter = DiameterLib.Diameter.__new__(DiameterLib.Diameter)
    diameter.OriginHost = diameter.string_to_hex("hss01")
    diameter.OriginRealm = diameter.string_to_hex("hss.realm")
    diameter.ProductName = diameter.string_to_hex("PyHSS-test")
    diameter.MNC = "01"
    diameter.MCC = "001"
    diameter.hostname = "hss01"
    diameter.machineHostname = "machine01"
    diameter.imsAliasPlmns = []
    diameter.diameterRequestTimeout = 3
    diameter.diameterPeerKey = "diameterPeers"
    diameter.useDraFallback = False
    diameter.logTool = Mock()
    diameter.database = Mock()
    diameter.redisMessaging = Mock()
    diameter.templateEnv = jinja2.Environment(
        loader=jinja2.DictLoader({"profile.xml": PROFILE_XML})
    )
    diameter.diameterRequestList = [
        {
            "commandCode": 304,
            "applicationId": 16777216,
            "requestMethod": diameter.Request_16777216_304,
            "requestAcronym": "RTR",
            "responseAcronym": "RTA",
        },
        {
            "commandCode": 305,
            "applicationId": 16777216,
            "requestMethod": diameter.Request_16777216_305,
            "requestAcronym": "PPR",
            "responseAcronym": "PPA",
        }
    ]
    return diameter


def subscriber(**overrides):
    details = {
        "ims_subscriber_id": 7,
        "imsi": "262423403000001",
        "msisdn": "491701234567",
        "ifc_path": "profile.xml",
        "scscf": "sip:scscf.ims.realm",
        "scscf_realm": "ims.realm",
        "scscf_peer": "scscf01;hss01",
    }
    details.update(overrides)
    return details


def connected_peer():
    return SimpleNamespace(
        IpAddress="192.0.2.10",
        Port="3868",
        Hostname="scscf01",
        Connected=True,
    )


def test_ppr_contains_cx_header_mandatory_avps_and_current_user_data():
    diameter = make_diameter()
    user_data = "<IMSSubscription><PrivateID>new-identity</PrivateID></IMSSubscription>"

    packet = diameter.Request_16777216_305(
        imsi="262423403000001",
        domain="ims.mnc001.mcc001.3gppnetwork.org",
        destinationHost="scscf01",
        destinationRealm="ims.realm",
        userData=user_data,
    )
    packet_vars, avps = diameter.decode_diameter_packet(packet)

    assert packet_vars["command_code"] == 305
    assert packet_vars["ApplicationId"] == 16777216
    assert packet_vars["flags"] == "c0"
    for avp_code in (263, 260, 277, 264, 296, 293, 283, 1, 606):
        assert diameter.get_avp_data(avps, avp_code), avp_code

    assert bytes.fromhex(diameter.get_avp_data(avps, 1)[0]).decode() == (
        "262423403000001@ims.mnc001.mcc001.3gppnetwork.org"
    )
    assert bytes.fromhex(diameter.get_avp_data(avps, 293)[0]).decode() == "scscf01"
    assert bytes.fromhex(diameter.get_avp_data(avps, 283)[0]).decode() == "ims.realm"
    assert bytes.fromhex(diameter.get_avp_data(avps, 606)[0]).decode() == user_data
    assert "01000000" in diameter.get_avp_data(avps, 258)
    user_data_avp = next(avp for avp in avps if avp["avp_code"] == 606)
    assert user_data_avp["vendor_id"] == 10415


def test_alias_domains_follow_the_imsi_plmn():
    diameter = make_diameter()
    diameter.imsAliasPlmns = [
        {"mcc": "262", "mnc": "042"},
        {"mcc": "999", "mnc": "042"},
    ]

    assert diameter.getAliasDomains("262423403000001") == ["ims.mnc042.mcc262.3gppnetwork.org"]
    assert diameter.getAliasDomains("999423403000001") == ["ims.mnc042.mcc999.3gppnetwork.org"]
    assert diameter.getAliasDomains("262433403000001") == []


def test_alias_domain_accepts_two_or_three_digit_mnc():
    diameter = make_diameter()
    diameter.imsAliasPlmns = [{"mcc": "262", "mnc": "42"}]

    assert diameter.getAliasDomains("262423403000001") == ["ims.mnc042.mcc262.3gppnetwork.org"]
    assert diameter.getAliasDomains("262042403000001") == ["ims.mnc042.mcc262.3gppnetwork.org"]


def test_alias_domain_skips_the_home_domain():
    diameter = make_diameter()
    diameter.imsAliasPlmns = [{"mcc": "001", "mnc": "01"}]

    assert diameter.getAliasDomains("001011234567890") == []


def test_render_ims_user_data_exposes_alias_domains():
    diameter = make_diameter()
    diameter.imsAliasPlmns = [{"mcc": "262", "mnc": "042"}]
    diameter.templateEnv = jinja2.Environment(
        loader=jinja2.DictLoader({"profile.xml": "{{ iFC_vars['alias_domains'] | join(',') }}"})
    )

    assert diameter.renderImsUserData(subscriber()) == "ims.mnc042.mcc262.3gppnetwork.org"


def test_default_ifc_renders_alias_imsi_public_identity():
    diameter = make_diameter()
    diameter.imsAliasPlmns = [{"mcc": "262", "mnc": "042"}]
    diameter.templateEnv = jinja2.Environment(loader=jinja2.FileSystemLoader("."))

    user_data = diameter.renderImsUserData(subscriber(ifc_path="default_ifc.xml"))

    assert "<Identity>sip:262423403000001@ims.mnc042.mcc262.3gppnetwork.org</Identity>" in user_data
    assert "<Identity>sip:262423403000001@ims.mnc001.mcc001.3gppnetwork.org</Identity>" in user_data


def test_default_ifc_omits_alias_identity_for_other_plmns():
    diameter = make_diameter()
    diameter.imsAliasPlmns = [{"mcc": "262", "mnc": "042"}]
    diameter.templateEnv = jinja2.Environment(loader=jinja2.FileSystemLoader("."))

    user_data = diameter.renderImsUserData(
        subscriber(ifc_path="default_ifc.xml", imsi="999423403000001")
    )

    assert "ims.mnc042.mcc262.3gppnetwork.org" not in user_data


def test_profile_comparison_ignores_runtime_fields_but_detects_profile_changes():
    diameter = make_diameter()
    previous = subscriber()

    assert diameter.imsProfileChanged(previous, subscriber(msisdn="491709876543"))
    assert not diameter.imsProfileChanged(previous, subscriber(scscf="sip:other.ims.realm"))
    assert not diameter.imsProfileChanged(previous, subscriber(last_modified="later"))


def test_imsi_change_prevents_profile_push():
    diameter = make_diameter()

    assert diameter.imsProfileChanged(
        subscriber(),
        subscriber(imsi="262423403000002", msisdn="491709876543"),
    ) is False
    assert diameter.redisMessaging.sendMetric.called


def test_push_profile_uses_normalized_peer_and_rendered_profile():
    diameter = make_diameter()
    diameter.getPeerByHostname = Mock(return_value=connected_peer())
    diameter.sendDiameterRequest = Mock(return_value="ppr-packet")
    details = subscriber(msisdn="491709876543")

    assert diameter.pushImsProfile(details) is True

    diameter.getPeerByHostname.assert_called_once_with(hostname="scscf01")
    kwargs = diameter.sendDiameterRequest.call_args.kwargs
    assert kwargs["requestType"] == "PPR"
    assert kwargs["hostname"] == "scscf01"
    assert kwargs["require_queue_success"] is True
    assert kwargs["destinationHost"] == "scscf01"
    assert kwargs["destinationRealm"] == "ims.realm"
    assert "491709876543" in kwargs["userData"]


def test_push_profile_queues_ppr_for_connected_peer():
    diameter = make_diameter()
    diameter.getPeerByHostname = Mock(return_value=connected_peer())

    assert diameter.pushImsProfile(subscriber()) is True

    diameter.redisMessaging.sendMessage.assert_called_once()
    queue_kwargs = diameter.redisMessaging.sendMessage.call_args.kwargs
    assert queue_kwargs["queue"] == "diameter-outbound-192.0.2.10-3868"
    outbound = json.loads(queue_kwargs["message"])
    packet_vars, _ = diameter.decode_diameter_packet(outbound["OutboundHex"])
    assert packet_vars["command_code"] == 305
    assert packet_vars["ApplicationId"] == 16777216


@pytest.mark.parametrize(
    "overrides",
    [
        {"scscf": None},
        {"scscf_realm": None},
        {"scscf_peer": None},
        {"scscf_peer": "missing;hss01"},
    ],
)
def test_push_profile_skips_missing_registration_or_peer(overrides):
    diameter = make_diameter()
    diameter.getPeerByHostname = Mock(return_value={})
    diameter.sendDiameterRequest = Mock()

    assert diameter.pushImsProfile(subscriber(**overrides)) is False
    diameter.sendDiameterRequest.assert_not_called()


def test_send_ppr_without_peer_does_not_queue_invalid_destination():
    diameter = make_diameter()
    diameter.getPeerByHostname = Mock(return_value={})

    request = diameter.sendDiameterRequest(
        requestType="PPR",
        hostname="scscf01",
        imsi="262423403000001",
        domain="ims.realm",
        destinationHost="scscf01",
        destinationRealm="ims.realm",
        userData=PROFILE_XML,
    )

    assert request == ""
    diameter.redisMessaging.sendMessage.assert_not_called()


def test_push_profile_queue_failure_emits_failure_metric():
    diameter = make_diameter()
    diameter.getPeerByHostname = Mock(return_value=connected_peer())
    diameter.redisMessaging.sendMessage.return_value = ""

    assert diameter.pushImsProfile(subscriber()) is False
    assert diameter.redisMessaging.sendMetric.called


def test_push_profile_missing_peer_emits_failure_metric():
    diameter = make_diameter()
    diameter.getPeerByHostname = Mock(return_value={})

    assert diameter.pushImsProfile(subscriber()) is False
    assert diameter.redisMessaging.sendMetric.called


def test_profile_render_error_emits_failure_metric():
    diameter = make_diameter()
    diameter.templateEnv = jinja2.Environment(
        loader=jinja2.DictLoader({"profile.xml": "{{ iFC_vars['missing'] }}"}),
        undefined=jinja2.StrictUndefined,
    )

    assert diameter.imsProfileChanged(subscriber(), subscriber()) is False
    assert diameter.redisMessaging.sendMetric.called


def test_previous_profile_render_error_prevents_push_and_emits_metric():
    diameter = make_diameter()
    previous = subscriber()
    current = subscriber(msisdn="491709876543")
    render = diameter.renderImsUserData

    def render_with_previous_error(details):
        if details is previous:
            raise ValueError("old template missing")
        return render(details)

    diameter.renderImsUserData = Mock(side_effect=render_with_previous_error)

    assert diameter.imsProfileChanged(previous, current) is False
    assert diameter.redisMessaging.sendMetric.called


def test_push_profile_rejects_malformed_xml():
    diameter = make_diameter()
    diameter.templateEnv = jinja2.Environment(
        loader=jinja2.DictLoader({"profile.xml": "<IMSSubscription>"})
    )
    diameter.getPeerByHostname = Mock(return_value=connected_peer())
    diameter.sendDiameterRequest = Mock()

    assert diameter.pushImsProfile(subscriber()) is False
    diameter.sendDiameterRequest.assert_not_called()


def make_ppa(diameter, result_code=None, experimental_result_code=None):
    avp = diameter.generate_avp(263, 40, diameter.string_to_hex("session-1"))
    avp += diameter.generate_avp(264, 40, diameter.string_to_hex("scscf01"))
    if result_code is not None:
        avp += diameter.generate_avp(268, 40, diameter.int_to_hex(result_code, 4))
    if experimental_result_code is not None:
        experimental = diameter.generate_avp(266, 40, diameter.int_to_hex(10415, 4))
        experimental += diameter.generate_avp(298, 40, diameter.int_to_hex(experimental_result_code, 4))
        avp += diameter.generate_avp(297, 40, experimental)
    return diameter.generate_diameter_packet(
        "01", "40", 305, 16777216, "00000001", "00000002", avp
    )


def test_ppa_success_is_recognized_and_decoded():
    diameter = make_diameter()
    packet = make_ppa(diameter, result_code=2001)

    assert diameter.isCxAnswer(packet) is True
    result = diameter.handleCxAnswer(packet)
    assert result["result_code"] == 2001
    assert result["session_id"] == "session-1"


def test_ppa_experimental_error_is_decoded():
    diameter = make_diameter()
    packet = make_ppa(diameter, experimental_result_code=5001)

    result = diameter.handleCxAnswer(packet)
    assert result["experimental_result_code"] == 5001


def test_api_profile_patch_notifies_and_errors_do_not_change_response(create_test_db):
    api_service = importlib.import_module("services.apiService")
    client = api_service.apiService.test_client()
    previous = subscriber()
    updated = subscriber(msisdn="491709876543")

    with (
        patch.object(api_service.databaseClient, "GetObj", return_value=previous),
        patch.object(api_service.databaseClient, "UpdateObj", return_value=updated),
        patch.object(
            api_service.diameterClient, "notifyImsProfileChange", side_effect=RuntimeError("send failed")
        ) as notify,
    ):
        response = client.patch("/ims_subscriber/7", json={"msisdn": "491709876543"})

    assert response.status_code == 200
    assert response.get_json()["msisdn"] == "491709876543"
    notify.assert_called_once_with(previous, updated)


def test_api_non_profile_patch_does_not_trigger_push(create_test_db):
    api_service = importlib.import_module("services.apiService")
    client = api_service.apiService.test_client()
    previous = subscriber()
    updated = subscriber(scscf="sip:other.ims.realm")

    with (
        patch.object(api_service.databaseClient, "GetObj", return_value=previous),
        patch.object(api_service.databaseClient, "UpdateObj", return_value=updated),
        patch.object(api_service.diameterClient, "imsProfileChanged", return_value=False),
        patch.object(api_service.diameterClient, "pushImsProfile") as push,
    ):
        response = client.patch("/ims_subscriber/7", json={"scscf": "sip:other.ims.realm"})

    assert response.status_code == 200
    push.assert_not_called()


def test_api_imsi_patch_does_not_trigger_push(create_test_db):
    api_service = importlib.import_module("services.apiService")
    client = api_service.apiService.test_client()
    previous = subscriber()
    updated = subscriber(imsi="262423403000002")

    def render_profile(details):
        return f"<IMSSubscription><PrivateID>{details['imsi']}</PrivateID></IMSSubscription>"

    with (
        patch.object(api_service.databaseClient, "GetObj", return_value=previous),
        patch.object(api_service.databaseClient, "UpdateObj", return_value=updated),
        patch.object(api_service.diameterClient, "renderImsUserData", side_effect=render_profile),
        patch.object(api_service.diameterClient, "_pushProfileFailure"),
        patch.object(api_service.diameterClient, "pushImsProfile") as push,
    ):
        response = client.patch("/ims_subscriber/7", json={"imsi": updated["imsi"]})

    assert response.status_code == 200
    push.assert_not_called()


def test_api_previous_render_error_does_not_trigger_push(create_test_db):
    api_service = importlib.import_module("services.apiService")
    client = api_service.apiService.test_client()
    previous = subscriber()
    updated = subscriber(msisdn="491709876543")

    def render_profile(details):
        if details is previous:
            raise ValueError("old template missing")
        return "<IMSSubscription><PrivateID>new</PrivateID></IMSSubscription>"

    with (
        patch.object(api_service.databaseClient, "GetObj", return_value=previous),
        patch.object(api_service.databaseClient, "UpdateObj", return_value=updated),
        patch.object(api_service.diameterClient, "renderImsUserData", side_effect=render_profile),
        patch.object(api_service.diameterClient, "_pushProfileFailure"),
        patch.object(api_service.diameterClient, "pushImsProfile") as push,
    ):
        response = client.patch("/ims_subscriber/7", json={"msisdn": updated["msisdn"]})

    assert response.status_code == 200
    push.assert_not_called()


def test_api_previous_read_failure_still_updates_without_push(create_test_db):
    api_service = importlib.import_module("services.apiService")
    client = api_service.apiService.test_client()
    updated = subscriber(msisdn="491709876543")

    with (
        patch.object(api_service.databaseClient, "GetObj", side_effect=RuntimeError("read failed")),
        patch.object(api_service.databaseClient, "UpdateObj", return_value=updated) as update,
        patch.object(api_service.diameterClient, "imsProfileChanged") as changed,
        patch.object(api_service.diameterClient, "pushImsProfile") as push,
        patch.object(api_service.logTool, "log"),
    ):
        response = client.patch("/ims_subscriber/7", json={"msisdn": updated["msisdn"]})

    assert response.status_code == 200
    update.assert_called_once()
    changed.assert_not_called()
    push.assert_not_called()


def test_api_diameter_client_uses_configured_redis_namespace(create_test_db):
    api_service = importlib.import_module("services.apiService")

    assert api_service.diameterClient.hostname == api_service.originHost


def identity_template(*public_identities):
    elements = "".join(public_identities)
    return f"<IMSSubscription><ServiceProfile>{elements}</ServiceProfile></IMSSubscription>"


def public_identity(identity, barred=None):
    barring = "" if barred is None else f"<BarringIndication>{barred}</BarringIndication>"
    return f"<PublicIdentity>{barring}<Identity>{identity}</Identity></PublicIdentity>"


# The default identity follows msisdn, a later identity follows msisdn_list.
IDENTITY_PROFILE = identity_template(
    public_identity("sip:{{ iFC_vars['msisdn'] }}@ims.test"),
    public_identity("tel:{{ iFC_vars['msisdn_list'] }}"),
)


def use_template(diameter, template):
    diameter.templateEnv = jinja2.Environment(loader=jinja2.DictLoader({"profile.xml": template}))


def make_notifying_diameter(template=IDENTITY_PROFILE):
    diameter = make_diameter()
    use_template(diameter, template)
    diameter.getPeerByHostname = Mock(return_value=connected_peer())
    return diameter


def queued_requests(redis_messaging):
    requests = []
    for call in redis_messaging.sendMessage.call_args_list:
        if not call.kwargs.get("queue", "").startswith("diameter-outbound-"):
            continue
        outbound = json.loads(call.kwargs["message"])
        requests.append((outbound["DestinationIp"], outbound["OutboundHex"]))
    return requests


def queued_command_codes(diameter):
    return [
        diameter.decode_diameter_packet(packet)[0]["command_code"]
        for _, packet in queued_requests(diameter.redisMessaging)
    ]


def avp_text(diameter, packet, avp_code):
    _, avps = diameter.decode_diameter_packet(packet)
    return bytes.fromhex(diameter.get_avp_data(avps, avp_code)[0]).decode()


def failure_reasons(diameter):
    return [
        call.kwargs["metricLabels"]["reason"]
        for call in diameter.redisMessaging.sendMetric.call_args_list
    ]


def test_default_identity_change_sends_rtr_instead_of_ppr():
    diameter = make_notifying_diameter()

    previous = subscriber(msisdn_list="100")
    current = subscriber(msisdn="491709876543", msisdn_list="100")

    assert diameter.notifyImsProfileChange(previous, current) is True
    assert queued_command_codes(diameter) == [304]


def test_other_profile_change_sends_ppr_instead_of_rtr():
    diameter = make_notifying_diameter()

    assert diameter.notifyImsProfileChange(subscriber(msisdn_list="100"), subscriber(msisdn_list="200")) is True
    assert queued_command_codes(diameter) == [305]
    diameter.database.Update_Serving_CSCF.assert_not_called()


def test_unchanged_profile_sends_nothing():
    diameter = make_notifying_diameter()

    previous = subscriber(msisdn_list="100")
    current = subscriber(msisdn_list="100", last_modified="later")

    assert diameter.notifyImsProfileChange(previous, current) is False
    assert queued_command_codes(diameter) == []


@pytest.mark.parametrize("barred", ["1", "true"])
def test_barred_identity_is_not_the_default_identity(barred):
    template = identity_template(
        public_identity("sip:{{ iFC_vars['msisdn_list'] }}@ims.test", barred=barred),
        public_identity("sip:{{ iFC_vars['msisdn'] }}@ims.test", barred="0"),
    )
    previous = subscriber(msisdn_list="100")

    diameter = make_notifying_diameter(template)
    diameter.notifyImsProfileChange(previous, subscriber(msisdn_list="200"))
    assert queued_command_codes(diameter) == [305]

    diameter = make_notifying_diameter(template)
    diameter.notifyImsProfileChange(previous, subscriber(msisdn="491709876543", msisdn_list="100"))
    assert queued_command_codes(diameter) == [304]


def test_rtr_uses_previous_registration_and_default_identity():
    diameter = make_notifying_diameter()
    previous = subscriber(msisdn_list="100")
    current = subscriber(
        msisdn="491709876543", msisdn_list="100",
        scscf=None, scscf_realm=None, scscf_peer=None,
    )

    assert diameter.notifyImsProfileChange(previous, current) is True

    diameter.getPeerByHostname.assert_called_with(hostname="scscf01")
    [(_, packet)] = queued_requests(diameter.redisMessaging)
    assert avp_text(diameter, packet, 293) == "scscf01"
    assert avp_text(diameter, packet, 283) == "ims.realm"
    assert avp_text(diameter, packet, 601) == "sip:491701234567@ims.test"
    assert avp_text(diameter, packet, 1) == "262423403000001@ims.mnc001.mcc001.3gppnetwork.org"


def test_rtr_without_public_identity_argument_keeps_imsi_identity():
    diameter = make_diameter()

    packet = diameter.Request_16777216_304(
        imsi="262423403000001", domain="ims.realm", destinationHost="scscf01", destinationRealm="ims.realm"
    )

    assert avp_text(diameter, packet, 601) == "sip:262423403000001@ims.realm"


def test_serving_scscf_is_cleared_after_rtr_is_queued():
    diameter = make_notifying_diameter()

    diameter.notifyImsProfileChange(subscriber(), subscriber(msisdn="491709876543"))

    diameter.database.Update_Serving_CSCF.assert_called_once_with(imsi="262423403000001", serving_cscf=None)


@pytest.mark.parametrize("failure, reason", [
    ("queue", "queue_failed"),
    ("peer", "peer_not_connected"),
    ("send", "exception"),
])
def test_serving_scscf_is_cleared_when_rtr_cannot_be_sent(failure, reason):
    diameter = make_notifying_diameter()
    if failure == "queue":
        diameter.redisMessaging.sendMessage.return_value = ""
    elif failure == "peer":
        diameter.getPeerByHostname.return_value = {}
    else:
        diameter.sendDiameterRequest = Mock(side_effect=RuntimeError("send failed"))

    assert diameter.notifyImsProfileChange(subscriber(), subscriber(msisdn="491709876543")) is False
    diameter.database.Update_Serving_CSCF.assert_called_once_with(imsi="262423403000001", serving_cscf=None)
    assert reason in failure_reasons(diameter)


def test_unregistered_subscriber_has_no_serving_scscf_to_clear():
    diameter = make_notifying_diameter()
    previous = subscriber(scscf=None, scscf_realm=None, scscf_peer=None)

    assert diameter.notifyImsProfileChange(previous, subscriber(msisdn="491709876543")) is False
    diameter.database.Update_Serving_CSCF.assert_not_called()


def reason_avps(diameter, packet):
    _, avps = diameter.decode_diameter_packet(packet)
    grouped = diameter.get_avp_data(avps, 615)[0]
    values = {avp["avp_code"]: avp["misc_data"] for avp in grouped}
    return int(values[616], 16), bytes.fromhex(values[617]).decode()


def test_default_identity_rtr_asks_for_a_new_registration():
    diameter = make_notifying_diameter()

    diameter.notifyImsProfileChange(subscriber(), subscriber(msisdn="491709876543"))

    [(_, packet)] = queued_requests(diameter.redisMessaging)
    assert reason_avps(diameter, packet) == (2, "Administrative Deregistration")


def test_rtr_reason_code_defaults_to_permanent_termination():
    diameter = make_diameter()

    packet = diameter.Request_16777216_304(
        imsi="262423403000001", domain="ims.realm", destinationHost="scscf01", destinationRealm="ims.realm"
    )

    assert reason_avps(diameter, packet) == (0, "Administrative Deregistration")


@pytest.mark.parametrize("malformed_msisdn", ["491701234567", "491709876543"])
def test_malformed_profile_sends_nothing(malformed_msisdn):
    template = (
        "{% if iFC_vars['msisdn'] == '" + malformed_msisdn + "' %}<IMSSubscription>"
        "{% else %}<IMSSubscription>{{ iFC_vars['msisdn'] }}</IMSSubscription>{% endif %}"
    )
    diameter = make_notifying_diameter(template)

    assert diameter.notifyImsProfileChange(subscriber(), subscriber(msisdn="491709876543")) is False
    assert queued_command_codes(diameter) == []
    diameter.database.Update_Serving_CSCF.assert_not_called()
    assert failure_reasons(diameter) == ["invalid_xml"]


def peer_record(address, hostname, peer_type):
    return DiameterLib.Peer(
        IpAddress=address,
        Port="3868",
        Hostname=hostname,
        Connected=True,
        TransportProtocol="TCP",
        PeerType=peer_type,
        LastConnectTimestamp="",
        LastDisconnectTimestamp="",
        ReconnectionCount=0,
        Metadata=json.dumps({"DiameterPeerType": peer_type}),
    ).model_dump()


@pytest.mark.parametrize("use_dra_fallback", [True, False])
@pytest.mark.parametrize("changed_field, command_code", [("msisdn_list", 305), ("msisdn", 304)])
def test_dra_fallback_reaches_scscf_behind_dra(use_dra_fallback, changed_field, command_code):
    diameter = make_diameter()
    use_template(diameter, IDENTITY_PROFILE)
    diameter.useDraFallback = use_dra_fallback
    diameter.redisMessaging.getAllHashData.return_value = {"dra": peer_record("192.0.2.20", "dra01", "dra")}
    previous = subscriber(msisdn_list="100")
    current = subscriber(msisdn_list="100")
    current[changed_field] = "200"

    result = diameter.notifyImsProfileChange(previous, current)

    requests = queued_requests(diameter.redisMessaging)
    if not use_dra_fallback:
        assert result is False
        assert requests == []
        assert "peer_not_connected" in failure_reasons(diameter)
        return

    assert result is True
    [(destination_ip, packet)] = requests
    assert destination_ip == "192.0.2.20"
    assert diameter.decode_diameter_packet(packet)[0]["command_code"] == command_code
    assert avp_text(diameter, packet, 293) == "scscf01"
    assert avp_text(diameter, packet, 283) == "ims.realm"


def test_rta_is_not_answered():
    diameter = make_diameter()
    rta = diameter.generate_diameter_packet(
        "01", "40", 304, 16777216, "00000001", "00000002",
        diameter.generate_avp(264, 40, diameter.string_to_hex("scscf01")),
    )

    assert diameter.generateDiameterResponse(rta) is None
    diameter.redisMessaging.sendMessage.assert_not_called()


@pytest.fixture
def ims_api(create_test_db, tmp_path):
    """API client backed by an empty database, with a registered IMS subscriber."""
    api_service = importlib.import_module("services.apiService")
    diameter = api_service.diameterClient
    database_client = api_service.databaseClient
    engine = sqlalchemy.create_engine(f"sqlite:///{tmp_path / 'rollback.db'}")
    database.Base.metadata.create_all(engine)

    with (
        patch.object(database_client, "engine", engine),
        patch.object(diameter.database, "engine", engine),
        patch.object(diameter, "redisMessaging", Mock()),
        patch.object(diameter, "getPeerByHostname", return_value=connected_peer()),
        patch.object(
            diameter, "templateEnv",
            jinja2.Environment(loader=jinja2.DictLoader({"profile.xml": IDENTITY_PROFILE})),
        ),
    ):
        created = database_client.CreateObj(database.IMS_SUBSCRIBER, {
            "imsi": "262423403000001",
            "msisdn": "491701234567",
            "msisdn_list": "100",
            "ifc_path": "profile.xml",
        }, operation_id="create-subscriber")
        context = SimpleNamespace(
            service=api_service,
            client=api_service.apiService.test_client(),
            database=database_client,
            diameter=diameter,
            subscriber_id=created["ims_subscriber_id"],
        )
        register(context)
        age_operation_log(context)
        yield context
    engine.dispose()


def register(context):
    context.database.Update_Serving_CSCF(
        "262423403000001", serving_cscf="sip:scscf.ims.realm",
        scscf_realm="ims.realm", scscf_peer="scscf01;hss01",
    )


def age_operation_log(context):
    # The log orders by second-resolution timestamps; keep "last" unambiguous.
    with context.database.engine.begin() as connection:
        connection.execute(sqlalchemy.text("UPDATE operation_log SET timestamp = datetime(timestamp, '-1 hour')"))


def stored_subscriber(context):
    return context.database.GetObj(database.IMS_SUBSCRIBER, context.subscriber_id)


def patch_subscriber(context, **changes):
    response = context.client.patch(
        f"/ims_subscriber/{context.subscriber_id}?operation_id=patch-subscriber", json=changes
    )
    assert response.status_code == 200
    register(context)
    context.diameter.redisMessaging.reset_mock()


def rollback(context, operation):
    path = "last" if operation == "last" else operation
    response = context.client.get(f"/oam/rollback_operation/{path}")
    assert response.status_code == 200
    return response.get_json()


def test_patch_rtr_does_not_add_an_operation_log_entry(ims_api):
    response = ims_api.client.patch(
        f"/ims_subscriber/{ims_api.subscriber_id}?operation_id=patch-subscriber",
        json={"msisdn": "491709876543"},
    )

    assert response.status_code == 200
    assert queued_command_codes(ims_api.diameter) == [304]
    assert stored_subscriber(ims_api)["scscf"] is None
    assert ims_api.database.get_last_operation_log()["operation_id"] == "patch-subscriber"


@pytest.mark.parametrize("operation", ["last", "patch-subscriber"])
def test_rollback_restoring_msisdn_sends_rtr(ims_api, operation):
    patch_subscriber(ims_api, msisdn="491709876543")

    body = rollback(ims_api, operation)

    assert body.startswith("Rolled back operation with operation_id: ")
    assert stored_subscriber(ims_api)["msisdn"] == "491701234567"
    [(_, packet)] = queued_requests(ims_api.diameter.redisMessaging)
    assert ims_api.diameter.decode_diameter_packet(packet)[0]["command_code"] == 304
    assert avp_text(ims_api.diameter, packet, 601) == "sip:491709876543@ims.test"
    assert stored_subscriber(ims_api)["scscf"] is None


@pytest.mark.parametrize("operation", ["last", "patch-subscriber"])
def test_rollback_of_other_profile_change_sends_ppr(ims_api, operation):
    patch_subscriber(ims_api, msisdn_list="200")

    rollback(ims_api, operation)

    assert queued_command_codes(ims_api.diameter) == [305]
    assert stored_subscriber(ims_api)["scscf"] == "sip:scscf.ims.realm"


@pytest.mark.parametrize("operation", ["last", "create-subscriber"])
def test_rollback_of_insert_sends_nothing(ims_api, operation):
    rollback(ims_api, operation)

    assert queued_requests(ims_api.diameter.redisMessaging) == []


@pytest.mark.parametrize("operation", ["last", "delete-subscriber"])
def test_rollback_of_delete_sends_nothing(ims_api, operation):
    ims_api.database.DeleteObj(database.IMS_SUBSCRIBER, ims_api.subscriber_id, operation_id="delete-subscriber")

    rollback(ims_api, operation)

    assert queued_requests(ims_api.diameter.redisMessaging) == []


@pytest.mark.parametrize("operation", ["last", "patch-apn"])
def test_rollback_of_another_table_sends_nothing(ims_api, operation):
    apn = ims_api.database.CreateObj(database.APN, {
        "apn": "internet", "apn_ambr_dl": 0, "apn_ambr_ul": 0,
    })
    age_operation_log(ims_api)
    ims_api.database.UpdateObj(database.APN, {"apn": "other"}, apn["apn_id"], operation_id="patch-apn")

    rollback(ims_api, operation)

    assert queued_requests(ims_api.diameter.redisMessaging) == []


def test_failed_rollback_sends_nothing(ims_api):
    patch_subscriber(ims_api, msisdn_list="200")
    ims_api.database.DeleteObj(database.IMS_SUBSCRIBER, ims_api.subscriber_id, disable_logging=True)

    body = rollback(ims_api, "patch-subscriber")

    assert body.startswith("Error: Could not find item")
    assert queued_requests(ims_api.diameter.redisMessaging) == []


@pytest.mark.parametrize("operation", ["last", "patch-subscriber"])
def test_notification_failure_does_not_fail_rollback(ims_api, operation):
    patch_subscriber(ims_api, msisdn_list="200")

    with patch.object(
        ims_api.diameter, "sendDiameterRequest", side_effect=RuntimeError("send failed")
    ) as send:
        body = rollback(ims_api, operation)

    send.assert_called_once()
    assert body.startswith("Rolled back operation with operation_id: ")
    assert stored_subscriber(ims_api)["msisdn_list"] == "100"


@pytest.mark.parametrize("operation", ["last", "patch-subscriber"])
@pytest.mark.parametrize("previous_value", ["100", "7", "", None])
def test_rollback_restores_exact_string_value(ims_api, operation, previous_value):
    ims_api.database.UpdateObj(
        database.IMS_SUBSCRIBER, {"msisdn_list": previous_value}, ims_api.subscriber_id
    )
    age_operation_log(ims_api)
    patch_subscriber(ims_api, msisdn_list="200")

    body = rollback(ims_api, operation)

    assert body.startswith("Rolled back operation with operation_id: ")
    assert stored_subscriber(ims_api)["msisdn_list"] == previous_value


@pytest.mark.parametrize("operation", ["last", "patch-apn"])
@pytest.mark.parametrize("previous_value", [9, 0, 15, None])
def test_rollback_restores_exact_integer_value(ims_api, operation, previous_value):
    apn = ims_api.database.CreateObj(database.APN, {
        "apn": "internet", "apn_ambr_dl": 0, "apn_ambr_ul": 0, "charging_rule_list": "1", "nbiot": False,
        "sst": previous_value,
    })
    age_operation_log(ims_api)
    ims_api.database.UpdateObj(database.APN, {"sst": 5}, apn["apn_id"], operation_id="patch-apn")

    body = rollback(ims_api, operation)

    assert body.startswith("Rolled back operation with operation_id: ")
    assert ims_api.database.GetObj(database.APN, apn["apn_id"])["sst"] == previous_value


def test_default_identity_change_with_peer_down_is_not_followed_by_ppr(ims_api):
    ims_api.diameter.getPeerByHostname.return_value = {}
    url = f"/ims_subscriber/{ims_api.subscriber_id}"
    assert ims_api.client.patch(url, json={"msisdn": "491709876543"}).status_code == 200
    assert stored_subscriber(ims_api)["scscf"] is None

    ims_api.diameter.getPeerByHostname.return_value = connected_peer()
    assert ims_api.client.patch(url, json={"msisdn_list": "200"}).status_code == 200

    assert queued_requests(ims_api.diameter.redisMessaging) == []


def cx_answer(diameter, command_code, result_code=None, experimental_result_code=None):
    avp = diameter.generate_avp(263, 40, diameter.string_to_hex("session-1"))
    avp += diameter.generate_avp(264, 40, diameter.string_to_hex("scscf01"))
    if result_code is not None:
        avp += diameter.generate_avp(268, 40, diameter.int_to_hex(result_code, 4))
    if experimental_result_code is not None:
        experimental = diameter.generate_avp(266, 40, diameter.int_to_hex(10415, 4))
        experimental += diameter.generate_avp(298, 40, diameter.int_to_hex(experimental_result_code, 4))
        avp += diameter.generate_avp(297, 40, experimental)
    return diameter.generate_diameter_packet(
        "01", "40", command_code, 16777216, "00000001", "00000002", avp
    )


@pytest.mark.parametrize("command_code, acronym, metric_name", [
    (304, "RTA", "prom_diam_cx_registration_termination_answer"),
    (305, "PPA", "prom_diam_cx_push_profile_answer"),
])
@pytest.mark.parametrize("result_code, experimental_result_code, level", [
    (2001, None, "info"),
    (5012, None, "error"),
    (None, 5001, "error"),
])
def test_cx_answer_is_logged_and_counted(
    command_code, acronym, metric_name, result_code, experimental_result_code, level
):
    diameter = make_diameter()
    packet = cx_answer(diameter, command_code, result_code, experimental_result_code)

    assert diameter.isCxAnswer(packet) is True
    diameter.handleCxAnswer(packet)

    log = diameter.logTool.log.call_args.kwargs
    assert log["level"] == level
    for expected in (acronym, "session-1", str(result_code), str(experimental_result_code), "scscf01"):
        assert expected in log["message"]
    metric = diameter.redisMessaging.sendMetric.call_args.kwargs
    assert metric["metricName"] == metric_name
    assert metric["metricLabels"] == {
        "result_code": str(result_code),
        "experimental_result_code": str(experimental_result_code),
    }
    diameter.redisMessaging.sendMessage.assert_not_called()


def test_cx_requests_and_other_answers_are_not_observed_answers():
    diameter = make_diameter()
    rtr = diameter.Request_16777216_304(
        imsi="262423403000001", domain="ims.realm", destinationHost="scscf01", destinationRealm="ims.realm"
    )

    assert diameter.isCxAnswer(rtr) is False
    assert diameter.isCxAnswer(cx_answer(diameter, 303, result_code=2001)) is False


def test_hss_service_observes_rta_without_answering_it():
    hss_service_module = importlib.import_module("services.hssService")
    diameter = make_diameter()
    diameter.handleCxAnswer = Mock()
    diameter.generateDiameterResponse = Mock()
    diameter.split_diameter_message = Mock(side_effect=lambda binary: [binary.hex()])
    service = hss_service_module.HssService.__new__(hss_service_module.HssService)
    service.diameterLibrary = diameter
    service.redisMessaging = Mock()
    service.logTool = Mock()
    service.hostname = "hss01"
    service.diameterPeerKey = "diameterPeers"
    service.benchmarking = False
    inbound = json.dumps({
        "SenderIp": "192.0.2.10", "SenderPort": "3868",
        "InitialReceiveTimestamp": 1, "InboundHex": cx_answer(diameter, 304, result_code=2001),
    }).encode()

    class StopLoop(BaseException):
        pass

    service.redisMessaging.awaitBulkMessage.side_effect = [["queue", [inbound]], StopLoop]
    service.redisMessaging.getAllHashData.return_value = {}

    with pytest.raises(StopLoop):
        service.handleQueue()

    diameter.handleCxAnswer.assert_called_once()
    diameter.generateDiameterResponse.assert_not_called()
    service.redisMessaging.sendMessage.assert_not_called()


def sar(diameter, route_records):
    values = [
        (263, "session-1"), (264, "scscf01"), (296, "ims.realm"),
        *[(282, record) for record in route_records],
    ]
    avp = "".join(diameter.generate_avp(code, 40, diameter.string_to_hex(value)) for code, value in values)
    avp += diameter.generate_vendor_avp(601, "c0", 10415, diameter.string_to_hex("sip:491701234567@ims.test"))
    avp += diameter.generate_vendor_avp(602, "c0", 10415, diameter.string_to_hex("sip:scscf.ims.realm"))
    avp += diameter.generate_vendor_avp(614, "c0", 10415, diameter.int_to_hex(1, 4))
    return diameter.generate_diameter_packet("01", "c0", 301, 16777216, "00000001", "00000002", avp)


@pytest.mark.parametrize("route_records, connected_hostname, peer_type", [
    ([], "scscf01", "scscf"),
    (["scscf01"], "dra01", "dra"),
    (["scscf01", "dra01"], "dra02", "dra"),
])
def test_ppr_after_sar_is_addressed_to_the_scscf(route_records, connected_hostname, peer_type):
    diameter = make_diameter()
    diameter.useDraFallback = True
    diameter.Get_IMS_Subscriber_Details_from_AVP = Mock(return_value=subscriber())
    packet_vars, avps = diameter.decode_diameter_packet(sar(diameter, route_records))

    diameter.Answer_16777216_301(packet_vars, avps)

    stored = diameter.database.Update_Serving_CSCF.call_args.kwargs
    assert stored["scscf_peer"] == "scscf01;hss01"

    diameter.redisMessaging.getAllHashData.return_value = {
        "peer": peer_record("192.0.2.20", connected_hostname, peer_type)
    }
    assert diameter.pushImsProfile(subscriber(scscf_peer=stored["scscf_peer"])) is True
    [(destination_ip, packet)] = queued_requests(diameter.redisMessaging)
    assert destination_ip == "192.0.2.20"
    assert avp_text(diameter, packet, 293) == "scscf01"


@pytest.mark.parametrize("peer_type, expected_hostnames", [("", ["dra01"]), ("dra", ["dra02", "dra01"])])
def test_dra_peers_survive_a_peer_with_empty_metadata(peer_type, expected_hostnames):
    diameter = make_diameter()
    unidentified = peer_record("192.0.2.30", "dra02", "dra")
    unidentified.update(Metadata="", PeerType=peer_type)
    diameter.redisMessaging.getAllHashData.return_value = {
        "unidentified": unidentified,
        "dra": peer_record("192.0.2.20", "dra01", "dra"),
    }

    assert [peer.Hostname for peer in diameter.getDraPeers()] == expected_hostnames
