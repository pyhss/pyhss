# Copyright 2026 PyHSS contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
import ast
import importlib
import socket
from pathlib import Path

import pytest

from test_cx_push_profile import make_diameter

REPOSITORY = Path(__file__).resolve().parent.parent


def queue_prefixes(source_file):
    """Yields (line, service name, hostname expression) of every prefixed Redis call."""
    tree = ast.parse((REPOSITORY / source_file).read_text())
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        arguments = {keyword.arg: keyword.value for keyword in node.keywords}
        if "prefixServiceName" in arguments and "prefixHostname" in arguments:
            service_name = ast.literal_eval(arguments["prefixServiceName"])
            yield node.lineno, service_name, ast.unparse(arguments["prefixHostname"])


@pytest.mark.parametrize("source_file", ["lib/diameter.py", "services/hssService.py", "services/diameterService.py"])
def test_only_diameter_queues_use_the_origin_host(source_file):
    expected = {
        "diameter": "self.hostname",
        "metric": "self.machineHostname",
        "webhook": "self.machineHostname",
    }
    prefixes = list(queue_prefixes(source_file))
    assert prefixes
    wrong = [prefix for prefix in prefixes if prefix[2] != expected[prefix[1]]]
    assert wrong == []


def test_push_profile_failure_metric_uses_the_machine_hostname():
    diameter = make_diameter()
    diameter.machineHostname = "machine01"

    diameter._pushProfileFailure("reason", "message")

    metric = diameter.redisMessaging.sendMetric.call_args.kwargs
    assert metric["prefixHostname"] == "machine01"


def test_api_diameter_client_knows_both_hostnames(create_test_db):
    api_service = importlib.import_module("services.apiService")

    assert api_service.diameterClient.hostname == api_service.originHost
    assert api_service.diameterClient.machineHostname == socket.gethostname()
