"""Modbus/TCP Security request gate for one server role.

A request arrives as a header naming the transaction, the protocol identifier,
the declared length and the unit, and a protocol data unit naming the function
code and its payload.  The header length must count the unit plus the whole PDU,
the unit must be a unicast address, the function must be one of the supported
codes, and the role decides which codes may reach execution.  Execution turns a
quantity or an address that cannot be served into an exception code.  The gate
walks mbap, pdu, authorize, execute and emit; a refusal stops at its own stage,
keeps the stages already walked and clears the values it would publish.
"""

from __future__ import annotations

import re

ERROR = "invalid modbus request"
STAGES = ("mbap", "pdu", "authorize", "execute", "emit")
FUNCTIONS = (1, 2, 3, 4, 5, 6, 15, 16)
ROLES = ("auditor", "engineer", "operator")
MATRIX = {
    "auditor": (1, 2, 3, 4),
    "operator": (1, 2, 3, 4, 5, 6),
    "engineer": (1, 2, 3, 4, 5, 6, 15, 16),
}
EXCEPTIONS = {1: "illegal_function", 2: "illegal_address", 3: "illegal_value"}
MAX_READ_COILS = 2000
MAX_READ_REGISTERS = 125
MAX_WRITE_COILS = 1968
MAX_WRITE_REGISTERS = 123
MAX_ADDRESS = 9999
MAX_DATA = 256
HEX_PATTERN = re.compile(r"[0-9a-f]+")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    text = _text(value, limit).lower()
    if not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def profile():
    """Report the supported codes, roles and quantity limits."""
    return {
        "stages": list(STAGES),
        "functions": list(FUNCTIONS),
        "roles": list(ROLES),
        "exceptions": dict(EXCEPTIONS),
        "max_read_coils": MAX_READ_COILS,
        "max_read_registers": MAX_READ_REGISTERS,
        "max_write_coils": MAX_WRITE_COILS,
        "max_write_registers": MAX_WRITE_REGISTERS,
        "max_address": MAX_ADDRESS,
    }


def parse_mbap(text):
    """Decode the four field header."""
    parts = _text(text, 40).split("|")
    if len(parts) != 4:
        raise ValueError(ERROR)
    transaction, protocol, length, unit = parts
    transaction = _hex(transaction, 4)
    protocol = _hex(protocol, 4)
    length = _hex(length, 4)
    unit = _hex(unit, 2)
    if len(transaction) != 4 or len(protocol) != 4:
        raise ValueError(ERROR)
    if len(length) != 4 or len(unit) != 2:
        raise ValueError(ERROR)
    protocol_value = int(protocol, 16)
    if protocol_value != 0:
        raise ValueError(ERROR)
    return {
        "transaction": int(transaction, 16),
        "protocol": protocol_value,
        "length": int(length, 16),
        "unit": int(unit, 16),
    }


def parse_pdu(text):
    """Decode the function code and its payload."""
    body = _text(text, 600)
    function, separator, data = body.partition(":")
    if not separator:
        raise ValueError(ERROR)
    function = _hex(function, 2)
    if len(function) != 2:
        raise ValueError(ERROR)
    data = data.lower()
    if data and not HEX_PATTERN.fullmatch(data):
        raise ValueError(ERROR)
    if len(data) % 2:
        raise ValueError(ERROR)
    if len(data) // 2 > MAX_DATA:
        raise ValueError(ERROR)
    return {"function": int(function, 16), "data": data}


def check_frame(mbap, pdu):
    """Cross check the header, the unit and the declared length."""
    result = {"state": "rejected", "reason": "", "size": 0}
    if not 1 <= mbap["unit"] <= 247:
        raise ValueError(ERROR)
    if pdu["function"] not in FUNCTIONS:
        raise ValueError(ERROR)
    # The MBAP length counts the unit identifier plus the whole PDU, i.e.
    # the function byte and every payload byte.
    size = 1 + 1 + len(pdu["data"]) // 2
    if mbap["length"] != size:
        raise ValueError(ERROR)
    result.update(state="ok", size=size)
    return result


def normalize_role(text):
    """Fold one operator role into its canonical name."""
    body = _text(text, 12).strip().lower()
    if body not in ROLES:
        raise ValueError(ERROR)
    return body


def authorize(function, role, policy):
    """Decide whether one role may send this function code."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(policy, dict):
        raise ValueError(ERROR)
    if role not in ROLES:
        raise ValueError(ERROR)
    if function not in FUNCTIONS:
        result["reason"] = "role_not_permitted"
        return result
    if function not in MATRIX[role]:
        result["reason"] = "role_not_permitted"
        return result
    if policy.get("read_only") and function in (5, 6, 15, 16):
        result["reason"] = "read_only_policy"
        return result
    result["state"] = "ok"
    return result


def check_quantity(function, data):
    """Decode the payload and flag whether its value may be served."""
    if function not in FUNCTIONS:
        raise ValueError(ERROR)
    body = _text(data, MAX_DATA * 2).lower()
    if not HEX_PATTERN.fullmatch(body) or len(body) % 2:
        raise ValueError(ERROR)
    raw = bytes.fromhex(body)
    result = {"address": 0, "quantity": 0, "valid": True, "values": ()}
    if function in (1, 2, 3, 4, 5, 6):
        if len(raw) != 4:
            raise ValueError(ERROR)
        result["address"] = int.from_bytes(raw[0:2], "big")
        number = int.from_bytes(raw[2:4], "big")
        if function in (1, 2):
            result["quantity"] = number
            result["valid"] = 1 <= number <= MAX_READ_COILS
        elif function in (3, 4):
            result["quantity"] = number
            result["valid"] = 1 <= number <= MAX_READ_REGISTERS
        elif function == 5:
            result["quantity"] = 1
            result["valid"] = number in (0x0000, 0xFF00)
            result["values"] = (number,)
        else:
            result["quantity"] = 1
            result["values"] = (number,)
        return result
    if len(raw) < 5:
        raise ValueError(ERROR)
    address = int.from_bytes(raw[0:2], "big")
    quantity = int.from_bytes(raw[2:4], "big")
    count = raw[4]
    if len(raw) != 5 + count:
        raise ValueError(ERROR)
    result["address"] = address
    result["quantity"] = quantity
    if function == 15:
        if count != (quantity + 7) // 8:
            raise ValueError(ERROR)
        result["valid"] = 1 <= quantity <= MAX_WRITE_COILS
        result["values"] = tuple(raw[5:])
        return result
    if count != 2 * quantity:
        raise ValueError(ERROR)
    result["valid"] = 1 <= quantity <= MAX_WRITE_REGISTERS
    result["values"] = tuple(
        int.from_bytes(raw[5 + index * 2 : 7 + index * 2], "big")
        for index in range(quantity)
    )
    return result


def execute_request(pdu, policy):
    """Turn one decoded request into values or an exception code."""
    if not isinstance(policy, dict):
        raise ValueError(ERROR)
    limit = policy.get("max_address", MAX_ADDRESS)
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError(ERROR)
    parsed = check_quantity(pdu["function"], pdu["data"])
    result = {
        "state": "ok",
        "exception": 0,
        "address": parsed["address"],
        "quantity": parsed["quantity"],
        "values": parsed["values"],
    }
    # Address is judged before quantity: when both are wrong the frame is
    # reported as an illegal address (exception 2), not an illegal value (3).
    if parsed["address"] > limit:
        result.update(state="exception", exception=2)
        return result
    if not parsed["valid"]:
        result.update(state="exception", exception=3)
        return result
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["values"] = ()
    result["address"] = -1
    result["exception"] = 0
    return result


def run_modbus_session(document):
    """Walk mbap, pdu, authorize, execute and emit for one request."""
    result = {
        "state": "rejected",
        "stage": "mbap",
        "reason": "",
        "stages": [],
        "values": (),
        "address": -1,
        "exception": 0,
    }
    if not isinstance(document, dict) or set(document) != {"mbap", "pdu", "role", "policy"}:
        return _reject(result, "mbap", "malformed_document")
    try:
        mbap = parse_mbap(document["mbap"])
        pdu = parse_pdu(document["pdu"])
    except (TypeError, ValueError):
        return _reject(result, "mbap", "malformed_mbap")
    try:
        check_frame(mbap, pdu)
    except (TypeError, ValueError):
        return _reject(result, "pdu", "malformed_pdu")
    try:
        role = normalize_role(document["role"])
    except (TypeError, ValueError):
        return _reject(result, "authorize", "unknown_role")
    try:
        verdict = authorize(pdu["function"], role, document["policy"])
    except (TypeError, ValueError):
        return _reject(result, "authorize", "unknown_role")
    if verdict["state"] != "ok":
        return _reject(result, "authorize", verdict["reason"])
    try:
        outcome = execute_request(pdu, document["policy"])
    except (TypeError, ValueError):
        return _reject(result, "execute", "malformed_request")
    if outcome["exception"]:
        reason = "illegal_address" if outcome["exception"] == 2 else "illegal_value"
        return _reject(result, "execute", reason)
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        values=outcome["values"],
        address=outcome["address"],
        exception=0,
    )
    return result
