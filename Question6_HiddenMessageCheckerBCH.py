import requests
import time
import re
import string
from typing import Dict, List, Any, Optional

# Name: Sırrı Yılmaz Keskin
# Student ID: 2740157

# =============================================================================
# Hidden Message Scanner for Bitcoin Cash Block 666666
# =============================================================================
#
# Target:
# -------
# Blockchain : Bitcoin Cash (BCH)
# Block      : 666666
#
# Goal:
# -----
# This script downloads BCH block and transaction data from the online
# Blockchair API and searches for possible hidden messages.
# =============================================================================


# -----------------------------------------------------------------------------
# Configuration
# -----------------------------------------------------------------------------

BLOCK_HEIGHT = 666666

# Blockchair supports "bitcoin-cash" as a Bitcoin-like chain name.
CHAIN = "bitcoin-cash"

API_BASE = f"https://api.blockchair.com/{CHAIN}"

# Blockchair's block dashboard endpoint returns block information and a list of
# transaction hashes. The "limit" parameter controls how many transaction hashes
# are returned. For normal homework use, 10000 is usually enough.
BLOCK_TX_LIMIT = 10000

# Blockchair's transaction batch endpoint supports up to 10 transaction hashes
# in a single request.
TX_BATCH_SIZE = 10

# Minimum printable text length to report.
# Increase this to 6 or 7 if you get too much noise.
MIN_PRINTABLE_LENGTH = 5

# Strong findings only:
#   True  -> report coinbase data and OP_RETURN/nulldata messages only
#   False -> also report readable fragments from other scripts
STRONG_FINDINGS_ONLY = True

# Small delay between API requests to avoid hammering the public API.
REQUEST_DELAY_SECONDS = 0.25

PRINTABLE_ASCII = set(string.printable)


# -----------------------------------------------------------------------------
# HTTP helpers
# -----------------------------------------------------------------------------

def get_json(url: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Download JSON data from a URL.

    Parameters:
        url:
            API endpoint URL.

        params:
            Optional query parameters.

    Returns:
        Parsed JSON response as a Python dictionary.

    Why this helper exists:
        It centralizes timeout handling and HTTP error handling.
        If the API returns an error status code, raise_for_status() stops the
        script instead of silently continuing with bad data.
    """

    response = requests.get(url, params=params, timeout=60)
    response.raise_for_status()
    return response.json()


# -----------------------------------------------------------------------------
# Decoding helpers
# -----------------------------------------------------------------------------

def safe_hex_to_bytes(hex_string: Optional[str]) -> bytes:
    """
    Convert a hexadecimal string into bytes safely.

    Some API fields may be empty or missing. Some strings may also not be valid
    hex. In those cases, this function returns an empty byte string instead of
    crashing the whole script.
    """

    if not hex_string:
        return b""

    try:
        return bytes.fromhex(hex_string)
    except ValueError:
        return b""


def extract_printable_ascii(data: bytes, min_length: int = MIN_PRINTABLE_LENGTH) -> List[str]:
    """
    Extract consecutive printable ASCII fragments from raw bytes.

    Example:
        Input:
            b'\\x01Hello BCH!\\x00abc'

        Output:
            ['Hello BCH!']

    Notes:
        Blockchain scripts are binary data. Hidden messages are often encoded
        as ASCII or UTF-8 text. This function finds readable fragments.
    """

    results = []
    current = []

    for byte in data:
        ch = chr(byte)

        # Keep printable characters, but avoid control whitespace that makes
        # output hard to read.
        if ch in PRINTABLE_ASCII and ch not in "\r\n\t\x0b\x0c":
            current.append(ch)
        else:
            if len(current) >= min_length:
                results.append("".join(current))
            current = []

    if len(current) >= min_length:
        results.append("".join(current))

    return results


def decode_utf8_if_possible(data: bytes) -> Optional[str]:
    """
    Try to decode raw bytes as UTF-8.

    Some OP_RETURN messages are valid UTF-8 text. If decoding works and the
    result looks readable, this gives a cleaner message than raw ASCII scanning.
    """

    try:
        text = data.decode("utf-8", errors="strict").strip()
        if is_meaningful_text(text):
            return text
    except UnicodeDecodeError:
        pass

    return None


def is_meaningful_text(text: str) -> bool:
    """
    Filter out random-looking fragments.

    Binary data can accidentally contain printable characters. This function
    applies simple heuristics:
      - text must be long enough,
      - text must contain at least one alphabetic character,
      - text must not be mostly punctuation.
    """

    text = text.strip()

    if len(text) < MIN_PRINTABLE_LENGTH:
        return False

    if not any(ch.isalpha() for ch in text):
        return False

    useful_chars = sum(ch.isalnum() or ch.isspace() or ch in ".,;:!?'-_/()[]{}" for ch in text)
    if useful_chars / max(len(text), 1) < 0.60:
        return False

    return True


def decode_possible_messages(hex_string: Optional[str]) -> List[str]:
    """
    Decode a hex string and return possible readable messages.

    The function tries:
      1. Full UTF-8 decoding
      2. Printable ASCII fragment extraction

    Duplicate messages are removed while preserving order.
    """

    data = safe_hex_to_bytes(hex_string)
    if not data:
        return []

    candidates = []

    utf8_text = decode_utf8_if_possible(data)
    if utf8_text:
        candidates.append(utf8_text)

    for fragment in extract_printable_ascii(data):
        if is_meaningful_text(fragment):
            candidates.append(fragment.strip())

    # Remove duplicates while preserving order.
    unique = []
    seen = set()

    for item in candidates:
        if item not in seen:
            unique.append(item)
            seen.add(item)

    return unique


# -----------------------------------------------------------------------------
# OP_RETURN parsing helpers
# -----------------------------------------------------------------------------

def parse_op_return_payloads(script_hex: str) -> List[str]:
    """
    Extract pushed data payloads from an OP_RETURN script.

    OP_RETURN opcode:
        0x6a

    Typical script:
        6a <push-length> <data>

    Example:
        6a0b48656c6c6f2057434821

        6a = OP_RETURN
        0b = push 11 bytes
        48656c6c6f2057434821 = "Hello WCH!" style data

    This parser handles common push forms:
      - direct push length: 0x01 to 0x4b
      - OP_PUSHDATA1: 0x4c
      - OP_PUSHDATA2: 0x4d

    It returns hex payload strings.
    """

    if not script_hex:
        return []

    raw = safe_hex_to_bytes(script_hex)
    if not raw:
        return []

    # OP_RETURN scripts should start with 0x6a.
    if raw[0] != 0x6a:
        return []

    payloads = []
    i = 1

    while i < len(raw):
        opcode = raw[i]
        i += 1

        # Direct push: opcode itself is the number of bytes to push.
        if 0x01 <= opcode <= 0x4b:
            length = opcode

        # OP_PUSHDATA1: next byte is length.
        elif opcode == 0x4c:
            if i >= len(raw):
                break
            length = raw[i]
            i += 1

        # OP_PUSHDATA2: next two bytes are little-endian length.
        elif opcode == 0x4d:
            if i + 1 >= len(raw):
                break
            length = raw[i] + (raw[i + 1] << 8)
            i += 2

        # Other opcodes are ignored for message extraction.
        else:
            continue

        if i + length > len(raw):
            break

        payload = raw[i:i + length]
        i += length

        if payload:
            payloads.append(payload.hex())

    return payloads


# -----------------------------------------------------------------------------
# Blockchair-specific data fetching
# -----------------------------------------------------------------------------

def fetch_bch_block(height: int) -> Dict[str, Any]:
    """
    Fetch BCH block dashboard data from Blockchair.

    Endpoint pattern:
        /bitcoin-cash/dashboards/block/<height>

    The response contains:
      - block metadata,
      - transaction hash list,
      - coinbase_data_hex,
      - transaction_count.
    """

    url = f"{API_BASE}/dashboards/block/{height}"
    params = {
        "limit": BLOCK_TX_LIMIT
    }

    data = get_json(url, params=params)

    key = str(height)
    if "data" not in data or key not in data["data"]:
        raise RuntimeError(f"Block {height} was not found in Blockchair response.")

    return data["data"][key]


def fetch_transactions_batch(txids: List[str]) -> Dict[str, Any]:
    """
    Fetch up to 10 BCH transactions from Blockchair in one request.

    Endpoint pattern:
        /bitcoin-cash/dashboards/transactions/<txid1>,<txid2>,...

    The response contains transaction metadata plus input and output objects.
    """

    joined = ",".join(txids)
    url = f"{API_BASE}/dashboards/transactions/{joined}"

    data = get_json(url)

    if "data" not in data:
        return {}

    return data["data"]


# -----------------------------------------------------------------------------
# Scanning logic
# -----------------------------------------------------------------------------

def scan_block_coinbase_data(block_info: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Scan the block-level coinbase_data_hex field.

    Blockchair exposes coinbase_data_hex directly in the block object.
    This data comes from the coinbase transaction input and may include:
      - miner tag,
      - pool identifier,
      - block height,
      - extraNonce,
      - arbitrary message.
    """

    findings = []

    coinbase_hex = block_info.get("coinbase_data_hex")

    for msg in decode_possible_messages(coinbase_hex):
        findings.append({
            "strength": "strong",
            "txid": "coinbase transaction",
            "source": "block.coinbase_data_hex",
            "message": msg,
            "raw_hex": coinbase_hex
        })

    return findings


def scan_transaction_outputs(txid: str, tx_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Scan transaction outputs for hidden messages.

    In Blockchair transaction dashboards:
      data[txid]["outputs"] is a list of output objects.

    Relevant fields may include:
      - script_hex
      - type
      - recipient
      - value

    The strongest hidden-message candidates are outputs with:
      - type == "nulldata"
      - script_hex starting with "6a" meaning OP_RETURN
    """

    findings = []

    outputs = tx_data.get("outputs", [])

    for output in outputs:
        script_hex = output.get("script_hex", "")
        output_type = output.get("type", "")
        index = output.get("index")

        is_op_return = (
            output_type == "nulldata"
            or script_hex.startswith("6a")
        )

        # First, specifically parse OP_RETURN payloads.
        if is_op_return:
            payloads = parse_op_return_payloads(script_hex)

            for payload_hex in payloads:
                for msg in decode_possible_messages(payload_hex):
                    findings.append({
                        "strength": "strong",
                        "txid": txid,
                        "source": "OP_RETURN output payload",
                        "output_index": index,
                        "output_type": output_type,
                        "message": msg,
                        "raw_hex": payload_hex
                    })

        # Then scan the whole output script.
        # If it is OP_RETURN, this is still a strong finding.
        # If it is not OP_RETURN, it is weak and normally hidden unless
        # STRONG_FINDINGS_ONLY is set to False.
        strength = "strong" if is_op_return else "weak"

        for msg in decode_possible_messages(script_hex):
            findings.append({
                "strength": strength,
                "txid": txid,
                "source": "output.script_hex",
                "output_index": index,
                "output_type": output_type,
                "message": msg,
                "raw_hex": script_hex
            })

    return findings


def scan_block_for_hidden_messages() -> List[Dict[str, Any]]:
    """
    Main scanner:
      1. Fetch BCH block 666666.
      2. Scan coinbase data.
      3. Fetch all transactions in batches.
      4. Scan outputs for OP_RETURN and readable data.
    """

    print(f"Fetching Bitcoin Cash block {BLOCK_HEIGHT} from Blockchair...")

    block_dashboard = fetch_bch_block(BLOCK_HEIGHT)
    block_info = block_dashboard["block"]
    txids = block_dashboard["transactions"]

    print(f"Block hash         : {block_info.get('hash')}")
    print(f"Block time         : {block_info.get('time')}")
    print(f"Transaction count  : {block_info.get('transaction_count')}")
    print(f"Fetched txid count : {len(txids)}")

    findings = []

    # Scan block-level coinbase data.
    findings.extend(scan_block_coinbase_data(block_info))

    # Fetch transaction details in batches.
    for start in range(0, len(txids), TX_BATCH_SIZE):
        batch = txids[start:start + TX_BATCH_SIZE]

        print(f"Scanning transactions {start + 1}-{start + len(batch)} of {len(txids)}...")

        tx_batch_data = fetch_transactions_batch(batch)

        for txid, tx_data in tx_batch_data.items():
            tx_findings = scan_transaction_outputs(txid, tx_data)

            for item in tx_findings:
                if STRONG_FINDINGS_ONLY and item["strength"] != "strong":
                    continue
                findings.append(item)

        time.sleep(REQUEST_DELAY_SECONDS)

    return findings


# -----------------------------------------------------------------------------
# Output formatting
# -----------------------------------------------------------------------------

def print_findings(findings: List[Dict[str, Any]]) -> None:
    """
    Print findings in a clean homework-friendly format.
    """

    print("\n" + "=" * 90)
    print("SCAN RESULT")
    print("=" * 90)

    if not findings:
        print("No obvious hidden messages were found in BCH block 666666.")
        return

    print(f"Possible hidden messages found: {len(findings)}")

    for i, item in enumerate(findings, start=1):
        print("\n" + "-" * 90)
        print(f"Finding #{i}")
        print(f"Strength : {item.get('strength')}")
        print(f"TXID     : {item.get('txid')}")
        print(f"Source   : {item.get('source')}")

        if "output_index" in item:
            print(f"VOUT     : {item.get('output_index')}")

        if "output_type" in item:
            print(f"Type     : {item.get('output_type')}")

        print(f"Message  : {item.get('message')}")
        print(f"Raw hex  : {item.get('raw_hex')}")


def main():
    findings = scan_block_for_hidden_messages()
    print_findings(findings)


if __name__ == "__main__":
    main()