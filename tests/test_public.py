"""Public smoke tests for the Modbus/TCP Security gate."""

from __future__ import annotations

import pytest

from modbussecure import (
    EXCEPTIONS,
    FUNCTIONS,
    MAX_ADDRESS,
    ROLES,
    STAGES,
    authorize,
    check_frame,
    check_quantity,
    execute_request,
    normalize_role,
    parse_mbap,
    parse_pdu,
    profile,
    run_modbus_session,
)


def _mbap(length="0006", unit="01", txn="0001", protocol="0000"):
    return "%s|%s|%s|%s" % (txn, protocol, length, unit)


def _pdu(function, data):
    return "%02x:%s" % (function, data)


def _doc(**over):
    base = {
        "mbap": _mbap(),
        "pdu": _pdu(3, "0000000a"),
        "role": "operator",
        "policy": {"max_address": MAX_ADDRESS},
    }
    base.update(over)
    return base


def test_profile_and_header_parsing():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["functions"] == list(FUNCTIONS)
    assert front["roles"] == list(ROLES)
    assert front["exceptions"] == EXCEPTIONS
    assert front["max_read_registers"] == 125
    header = parse_mbap(_mbap())
    assert header == {"transaction": 1, "protocol": 0, "length": 6, "unit": 1}
    upper = parse_mbap("00FF|0000|0006|F7")
    assert upper["transaction"] == 0x00FF
    assert upper["unit"] == 0xF7
    with pytest.raises(ValueError):
        parse_mbap(_mbap(protocol="0001"))
    with pytest.raises(ValueError):
        parse_mbap("0001|0000|0006")
    with pytest.raises(ValueError):
        parse_mbap("000|0000|0006|01")
    with pytest.raises(ValueError):
        parse_mbap("0001|0000|0006|01|00")
    body = parse_pdu("03:0000000A")
    assert body["function"] == 3
    assert body["data"] == "0000000a"
    with pytest.raises(ValueError):
        parse_pdu("03")
    with pytest.raises(ValueError):
        parse_pdu("3:0000")
    with pytest.raises(ValueError):
        parse_pdu("03:000")
    with pytest.raises(ValueError):
        parse_pdu("03:0000000a:")


def test_header_cross_check():
    body = parse_pdu(_pdu(3, "0000000a"))
    verdict = check_frame(parse_mbap(_mbap()), body)
    assert verdict["state"] == "ok"
    assert verdict["size"] == 6
    assert check_frame(parse_mbap(_mbap(unit="f7")), body)["state"] == "ok"
    with pytest.raises(ValueError):
        check_frame(parse_mbap(_mbap(unit="00")), body)
    with pytest.raises(ValueError):
        check_frame(parse_mbap(_mbap(unit="f8")), body)
    with pytest.raises(ValueError):
        check_frame(parse_mbap(_mbap(length="0005")), body)
    with pytest.raises(ValueError):
        check_frame(parse_mbap(_mbap(length="0007")), body)
    with pytest.raises(ValueError):
        check_frame(parse_mbap(_mbap(length="0004")), parse_pdu(_pdu(8, "0000")))


def test_role_and_function_matrix():
    assert normalize_role(" Operator ") == "operator"
    assert normalize_role("AUDITOR") == "auditor"
    assert normalize_role("engineer") == "engineer"
    with pytest.raises(ValueError):
        normalize_role("root")
    with pytest.raises(ValueError):
        normalize_role("")
    assert authorize(3, "auditor", {})["state"] == "ok"
    assert authorize(4, "auditor", {})["state"] == "ok"
    assert authorize(6, "auditor", {})["reason"] == "role_not_permitted"
    assert authorize(16, "auditor", {})["reason"] == "role_not_permitted"
    assert authorize(6, "operator", {})["state"] == "ok"
    assert authorize(16, "operator", {})["reason"] == "role_not_permitted"
    assert authorize(16, "engineer", {})["state"] == "ok"
    assert authorize(6, "operator", {"read_only": True})["reason"] == "read_only_policy"
    with pytest.raises(ValueError):
        authorize(3, "root", {})


def test_quantity_limits_and_exception_precedence():
    assert check_quantity(3, "0000007d")["valid"] is True
    assert check_quantity(3, "0000007e")["valid"] is False
    assert check_quantity(1, "000007d0")["valid"] is True
    assert check_quantity(1, "000007d1")["valid"] is False
    assert check_quantity(16, "0000000204" "00010002")["valid"] is True
    with pytest.raises(ValueError):
        check_quantity(16, "0000000206000100020003")
    with pytest.raises(ValueError):
        check_quantity(3, "0000")
    with pytest.raises(ValueError):
        check_quantity(9, "0000")
    wide = parse_pdu(_pdu(3, "0010007e"))
    assert execute_request(wide, {"max_address": 10})["exception"] == 2
    assert execute_request(wide, {"max_address": MAX_ADDRESS})["exception"] == 3
    fine = execute_request(parse_pdu(_pdu(3, "0000000a")), {"max_address": MAX_ADDRESS})
    assert fine["state"] == "ok"
    assert fine["address"] == 0
    write = execute_request(parse_pdu(_pdu(6, "0002002a")), {"max_address": MAX_ADDRESS})
    assert write["values"] == (42,)


def test_session_walk_and_rollback():
    accepted = run_modbus_session(_doc())
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["address"] == 0
    assert accepted["exception"] == 0
    writer = run_modbus_session(
        _doc(mbap=_mbap(length="0006"), pdu=_pdu(6, "0002002a"), role="operator")
    )
    assert writer["values"] == (42,)
    denied = run_modbus_session(_doc(pdu=_pdu(6, "0002002a"), role="auditor"))
    assert denied["state"] == "rejected"
    assert denied["stage"] == "authorize"
    assert denied["reason"] == "role_not_permitted"
    assert denied["stages"] == ["mbap", "pdu", "authorize"]
    assert denied["values"] == ()
    bad_length = run_modbus_session(_doc(mbap=_mbap(length="0005")))
    assert bad_length["stage"] == "pdu"
    assert bad_length["stages"] == ["mbap", "pdu"]
    too_far = run_modbus_session(
        _doc(pdu=_pdu(3, "00100001"), policy={"max_address": 10})
    )
    assert too_far["stage"] == "execute"
    assert too_far["reason"] == "illegal_address"
    assert too_far["stages"] == ["mbap", "pdu", "authorize", "execute"]
    assert too_far["address"] == -1
    assert run_modbus_session(_doc()) == accepted