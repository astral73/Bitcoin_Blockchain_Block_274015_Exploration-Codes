import requests
import time
import re
import string


# =============================================================================
# Hidden Message Scanner for Bitcoin Block 274015
# =============================================================================
#
# Purpose:
# --------
# This script downloads Bitcoin block data from the public Blockstream/Esplora
# API and scans every transaction in the block for possible hidden messages.
#
# It checks:
#   1. Coinbase transaction input data
#   2. OP_RETURN outputs
#   3. Pushed hex data inside scriptPubKey and scriptSig fields
#   4. Printable ASCII fragments inside raw script bytes
#
# =============================================================================


# -----------------------------------------------------------------------------
# Configuration
# -----------------------------------------------------------------------------

# The block height.
BLOCK_HEIGHT = 274015

# Public Blockstream Esplora-compatible API.
API_BASE = "https://blockstream.info/api"

# Minimum length of readable ASCII strings to report.
#
# Lower values such as 3 or 4 find more strings but also produce more noise.
# Values such as 5 or 6 reduce false positives.
MIN_PRINTABLE_LENGTH = 5

# If True, the script prints only stronger findings:
#   - coinbase messages
#   - OP_RETURN messages
#
# If False, the script also prints weaker findings from normal scripts.
# Normal script findings may include false positives from signatures/public keys.
STRONG_FINDINGS_ONLY = True

# A set of printable ASCII characters.
# Hidden messages are often encoded as normal readable ASCII text.
PRINTABLE_ASCII = set(string.printable)


# -----------------------------------------------------------------------------
# HTTP helper functions
# -----------------------------------------------------------------------------

def get_text(url):
    """
    Download plain text from a URL.

    The Esplora endpoint:
        /block-height/:height

    returns the block hash as plain text, so this helper is used for that.
    """

    response = requests.get(url, timeout=30)
    response.raise_for_status()
    return response.text.strip()


def get_json(url):
    """
    Download JSON data from a URL.

    This is used for endpoints such as:
        /block/:hash/txids
        /tx/:txid

    If the request fails, raise_for_status() raises an exception.
    """

    response = requests.get(url, timeout=30)
    response.raise_for_status()
    return response.json()


# -----------------------------------------------------------------------------
# Decoding helper functions
# -----------------------------------------------------------------------------

def safe_hex_to_bytes(hex_string):
    """
    Safely convert a hexadecimal string into bytes.

    Bitcoin scripts are usually represented as hex strings by APIs.
    If the hex string is empty, missing, or invalid, this function returns b''
    instead of crashing the whole script.
    """

    if not hex_string:
        return b""

    try:
        return bytes.fromhex(hex_string)
    except ValueError:
        return b""


def extract_printable_ascii(data, min_length=MIN_PRINTABLE_LENGTH):
    """
    Extract readable ASCII fragments from binary data.

    Example:
        Input bytes:
            b'\\x01\\x02Hello Bitcoin!\\x00abcd'

        Output:
            ['Hello Bitcoin!', 'abcd']

    The function scans the byte array and groups consecutive printable ASCII
    characters. Only strings with length >= min_length are returned.
    """

    results = []
    current_chars = []

    for byte in data:
        ch = chr(byte)

        # Keep printable characters, but avoid control whitespace characters
        # that usually make output messy.
        if ch in PRINTABLE_ASCII and ch not in "\r\n\t\x0b\x0c":
            current_chars.append(ch)
        else:
            if len(current_chars) >= min_length:
                results.append("".join(current_chars))
            current_chars = []

    # Save the final collected string if it is long enough.
    if len(current_chars) >= min_length:
        results.append("".join(current_chars))

    return results


def is_meaningful_text(text):
    """
    Apply simple filters to reduce false positives.

    Why this is needed:
    -------------------
    Bitcoin signatures and public keys are binary data. Sometimes random bytes
    accidentally decode to printable characters like 'xY2$A'. We do not want
    to report too many meaningless fragments.

    This function keeps strings that:
      - have at least one alphabetic character,
      - are not mostly punctuation,
      - are long enough.
    """

    text = text.strip()

    if len(text) < MIN_PRINTABLE_LENGTH:
        return False

    # Must contain at least one alphabetic character.
    if not any(ch.isalpha() for ch in text):
        return False

    # Ignore strings that are mostly punctuation/symbols.
    alnum_count = sum(ch.isalnum() or ch.isspace() for ch in text)
    if alnum_count / len(text) < 0.60:
        return False

    return True


def extract_hex_tokens_from_asm(asm):
    """
    Extract hex-looking tokens from a Bitcoin script ASM string.

    Esplora often provides script assembly fields such as:
        scriptpubkey_asm
        scriptsig_asm

    Example:
        OP_RETURN 48656c6c6f20576f726c64

    The token:
        48656c6c6f20576f726c64

    decodes to:
        Hello World

    This function finds tokens that look like pushed hexadecimal data.
    """

    if not asm:
        return []

    tokens = asm.split()
    hex_tokens = []

    for token in tokens:
        # A valid hex byte string must:
        #   - contain only 0-9, a-f, A-F
        #   - have an even length
        #   - be long enough to contain a useful message
        if len(token) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", token):
            if len(token) >= MIN_PRINTABLE_LENGTH * 2:
                hex_tokens.append(token)

    return hex_tokens


def decode_possible_messages_from_hex(hex_string):
    """
    Decode a hex string and extract possible readable messages from it.

    Returns a list of readable, filtered ASCII strings.
    """

    raw_bytes = safe_hex_to_bytes(hex_string)
    ascii_fragments = extract_printable_ascii(raw_bytes)

    return [text for text in ascii_fragments if is_meaningful_text(text)]


# -----------------------------------------------------------------------------
# Scanning functions
# -----------------------------------------------------------------------------

def scan_coinbase_input(tx):
    """
    Scan coinbase input data.

    Coinbase transaction:
    ---------------------
    The first transaction in every Bitcoin block is the coinbase transaction.
    Its input does not spend a previous output. Instead, it contains miner-
    controlled data.

    This field may include:
      - BIP34 block height
      - extraNonce
      - mining pool tag
      - arbitrary text/message

    Therefore, the coinbase input is one of the most important places to search
    for hidden or miner-included messages.
    """

    findings = []

    for vin_index, vin in enumerate(tx.get("vin", [])):
        coinbase_hex = vin.get("coinbase")

        if not coinbase_hex:
            continue

        messages = decode_possible_messages_from_hex(coinbase_hex)

        for message in messages:
            findings.append({
                "strength": "strong",
                "source": "coinbase input",
                "vin": vin_index,
                "vout": None,
                "is_op_return": False,
                "message": message,
                "raw_hex": coinbase_hex
            })

    return findings


def scan_inputs(tx):
    """
    Scan normal transaction input scriptSig fields.

    Warning:
    --------
    Most normal input scriptSig fields contain signatures and public keys.
    These are not messages, but binary data. They may accidentally contain
    readable ASCII fragments.

    For this reason, findings from this function are marked as "weak".
    """

    findings = []

    for vin_index, vin in enumerate(tx.get("vin", [])):
        scriptsig_hex = vin.get("scriptsig")
        scriptsig_asm = vin.get("scriptsig_asm")

        # Scan raw scriptSig hex.
        for message in decode_possible_messages_from_hex(scriptsig_hex):
            findings.append({
                "strength": "weak",
                "source": "input scriptSig raw bytes",
                "vin": vin_index,
                "vout": None,
                "is_op_return": False,
                "message": message,
                "raw_hex": scriptsig_hex
            })

        # Scan pushed hex tokens from scriptSig ASM.
        for hex_token in extract_hex_tokens_from_asm(scriptsig_asm):
            for message in decode_possible_messages_from_hex(hex_token):
                findings.append({
                    "strength": "weak",
                    "source": "input scriptSig pushed data",
                    "vin": vin_index,
                    "vout": None,
                    "is_op_return": False,
                    "message": message,
                    "raw_hex": hex_token
                })

    return findings


def scan_outputs(tx):
    """
    Scan transaction outputs.

    The most important output type for hidden messages is OP_RETURN.

    OP_RETURN:
    ----------
    OP_RETURN creates an unspendable output and is commonly used to attach
    arbitrary data to a Bitcoin transaction.

    This function scans:
      - OP_RETURN pushed data
      - raw scriptPubKey bytes
      - pushed hex tokens from scriptPubKey ASM
    """

    findings = []

    for vout_index, vout in enumerate(tx.get("vout", [])):
        script_type = vout.get("scriptpubkey_type", "")
        script_hex = vout.get("scriptpubkey", "")
        script_asm = vout.get("scriptpubkey_asm", "")

        is_op_return = (
            script_type == "op_return"
            or script_asm.startswith("OP_RETURN")
            or script_hex.startswith("6a")  # 0x6a is OP_RETURN
        )

        strength = "strong" if is_op_return else "weak"

        # Scan raw scriptPubKey bytes.
        for message in decode_possible_messages_from_hex(script_hex):
            findings.append({
                "strength": strength,
                "source": "output scriptPubKey raw bytes",
                "vin": None,
                "vout": vout_index,
                "is_op_return": is_op_return,
                "message": message,
                "raw_hex": script_hex
            })

        # Scan pushed hex tokens from scriptPubKey ASM.
        for hex_token in extract_hex_tokens_from_asm(script_asm):
            for message in decode_possible_messages_from_hex(hex_token):
                findings.append({
                    "strength": strength,
                    "source": "output scriptPubKey pushed data",
                    "vin": None,
                    "vout": vout_index,
                    "is_op_return": is_op_return,
                    "message": message,
                    "raw_hex": hex_token
                })

    return findings


def scan_transaction(tx):
    """
    Scan one full transaction for possible hidden messages.

    The result is a list of findings from:
      - coinbase input
      - normal inputs
      - outputs
    """

    findings = []

    findings.extend(scan_coinbase_input(tx))
    findings.extend(scan_inputs(tx))
    findings.extend(scan_outputs(tx))

    return findings


# -----------------------------------------------------------------------------
# Output formatting
# -----------------------------------------------------------------------------

def print_finding(txid, finding):
    """
    Print one finding in a readable format.
    """

    print("-" * 90)
    print(f"TXID       : {txid}")
    print(f"Strength   : {finding['strength']}")
    print(f"Source     : {finding['source']}")

    if finding["vin"] is not None:
        print(f"VIN index  : {finding['vin']}")

    if finding["vout"] is not None:
        print(f"VOUT index : {finding['vout']}")

    print(f"OP_RETURN  : {finding['is_op_return']}")
    print(f"Message    : {finding['message']}")
    print(f"Raw hex    : {finding['raw_hex']}")


# -----------------------------------------------------------------------------
# Main program
# -----------------------------------------------------------------------------

def main():
    """
    Main workflow:

    1. Convert block height to block hash.
    2. Download all transaction IDs in the block.
    3. Download every transaction.
    4. Scan each transaction for possible hidden messages.
    5. Print strong findings first.
    """

    print(f"Scanning Bitcoin block height: {BLOCK_HEIGHT}")

    # Get block hash from block height.
    block_hash = get_text(f"{API_BASE}/block-height/{BLOCK_HEIGHT}")
    print(f"Block hash: {block_hash}")

    # Get all transaction IDs in the block.
    txids = get_json(f"{API_BASE}/block/{block_hash}/txids")
    print(f"Transaction count: {len(txids)}")

    all_findings = []

    for index, txid in enumerate(txids, start=1):
        tx = get_json(f"{API_BASE}/tx/{txid}")

        findings = scan_transaction(tx)

        for finding in findings:
            if STRONG_FINDINGS_ONLY and finding["strength"] != "strong":
                continue

            all_findings.append({
                "txid": txid,
                "finding": finding
            })

        # Small progress message.
        if index % 20 == 0:
            print(f"Processed {index}/{len(txids)} transactions...")
            time.sleep(0.4)

    print("\nScan completed.")
    print(f"Reported findings: {len(all_findings)}")

    if not all_findings:
        print("\nNo obvious hidden messages were found.")
        print(
            "Try setting STRONG_FINDINGS_ONLY = False if you want to inspect "
            "weaker possible ASCII fragments from normal scripts."
        )
        return

    print("\nPossible hidden messages found:")

    for item in all_findings:
        print_finding(item["txid"], item["finding"])


if __name__ == "__main__":
    main()