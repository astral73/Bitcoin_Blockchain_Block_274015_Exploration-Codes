import requests
from collections import Counter

# Name: Sırrı Yılmaz Keskin
# Student ID: 2740157

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Target Bitcoin block height.
BLOCK_HEIGHT = 274015

# Public Esplora-compatible API endpoint.
# Blockstream's Esplora API supports endpoints such as:
#   /block-height/:height
#   /block/:hash/txids
#   /tx/:txid
#
# These endpoints allow us to fetch the block hash, all transaction IDs,
# and each transaction's input/output data.
API_BASE = "https://blockstream.info/api"


# ---------------------------------------------------------------------------
# HTTP helper functions
# ---------------------------------------------------------------------------

def get_text(url):
    """
    Fetch plain text from a URL.

    The endpoint /block-height/:height returns the block hash as plain text,
    not JSON. Therefore, this helper is used for that endpoint.
    """

    response = requests.get(url, timeout=30)
    response.raise_for_status()
    return response.text.strip()


def get_json(url):
    """
    Fetch JSON data from a URL.

    This helper is used for endpoints such as:
        /block/:hash/txids
        /tx/:txid

    If the request fails, raise_for_status() raises an exception instead of
    allowing the script to continue with invalid data.
    """

    response = requests.get(url, timeout=30)
    response.raise_for_status()
    return response.json()


# ---------------------------------------------------------------------------
# Address classification
# ---------------------------------------------------------------------------

def classify_address(address):
    """
    Classify a Bitcoin address by its prefix.

    Bitcoin mainnet address types commonly use these prefixes:

    1. Legacy / regular P2PKH addresses:
       - Start with "1"
       - Example: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa

    2. P2SH addresses:
       - Start with "3"
       - Often used for script-hash transactions, multisig, and later
         nested SegWit compatibility.
       - Example: 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy

    3. Native SegWit / BECH32 addresses:
       - Start with "bc1"
       - Introduced years after this block, so for block 274015 we expect
         this count to be zero.
       - Example: bc1q...
    """

    if address.startswith("1"):
        return "regular_1"
    elif address.startswith("3"):
        return "p2sh_3"
    elif address.lower().startswith("bc1"):
        return "bech32_bc1"
    else:
        return "other"


# ---------------------------------------------------------------------------
# Main analysis logic
# ---------------------------------------------------------------------------

def main():
    print(f"Analyzing Bitcoin block height: {BLOCK_HEIGHT}")

    # -----------------------------------------------------------------------
    # Step 1: Convert block height to block hash.
    # -----------------------------------------------------------------------
    block_hash = get_text(f"{API_BASE}/block-height/{BLOCK_HEIGHT}")
    print(f"Block hash: {block_hash}")

    # -----------------------------------------------------------------------
    # Step 2: Fetch all transaction IDs in the block.
    # -----------------------------------------------------------------------
    txids = get_json(f"{API_BASE}/block/{block_hash}/txids")
    print(f"Number of transactions: {len(txids)}")

    # A set automatically removes duplicates.
    incoming_addresses = set()
    outgoing_addresses = set()

    # -----------------------------------------------------------------------
    # Step 3: Iterate over every transaction in the block.
    # -----------------------------------------------------------------------
    for index, txid in enumerate(txids, start=1):
        tx = get_json(f"{API_BASE}/tx/{txid}")

        # -------------------------------------------------------------------
        # Step 3A: Read input addresses.
        # -------------------------------------------------------------------
        #
        # In the Esplora API, each normal input usually contains a "prevout"
        # object. The prevout object describes the previous transaction output
        # being spent by this input.
        #
        # The address of that previous output is the incoming/source address.
        #
        # Coinbase transaction input is special:
        # - It creates new coins.
        # - It does not spend a previous output.
        # - Therefore it has no real incoming address.
        #
        # For that reason, coinbase inputs are skipped.
        for vin in tx.get("vin", []):
            if vin.get("is_coinbase"):
                continue

            prevout = vin.get("prevout")
            if not prevout:
                continue

            address = prevout.get("scriptpubkey_address")
            if address:
                incoming_addresses.add(address)

        # -------------------------------------------------------------------
        # Step 3B: Read output addresses.
        # -------------------------------------------------------------------
        #
        # Each output may contain a "scriptpubkey_address" field if it is a
        # standard address-based output.
        #
        # Some outputs, such as OP_RETURN or non-standard scripts, may not have
        # a normal address.
        for vout in tx.get("vout", []):
            address = vout.get("scriptpubkey_address")
            if address:
                outgoing_addresses.add(address)

        if index % 25 == 0:
            print(f"Processed {index}/{len(txids)} transactions...")

    # -----------------------------------------------------------------------
    # Step 4: Combine incoming and outgoing addresses.
    # -----------------------------------------------------------------------
    #  This code reports:
    # - unique incoming addresses,
    # - unique outgoing addresses,
    # - unique total addresses, where duplicates between input/output sides
    #   are counted only once.
    all_addresses = incoming_addresses | outgoing_addresses

    # -----------------------------------------------------------------------
    # Step 5: Classify all unique addresses.
    # -----------------------------------------------------------------------
    counts = Counter()

    for address in all_addresses:
        category = classify_address(address)
        counts[category] += 1

    total_unique = len(all_addresses)

    # -----------------------------------------------------------------------
    # Step 6: Print results.
    # -----------------------------------------------------------------------
    print("\nFinal results")
    print("-" * 60)
    print(f"Transactions in block              : {len(txids)}")
    print(f"Unique incoming addresses           : {len(incoming_addresses)}")
    print(f"Unique outgoing addresses           : {len(outgoing_addresses)}")
    print(f"Unique incoming + outgoing addresses: {total_unique}")

    print("\nAddress type distribution")
    print("-" * 60)

    for category in ["regular_1", "p2sh_3", "bech32_bc1", "other"]:
        count = counts[category]

        if total_unique == 0:
            percentage = 0
        else:
            percentage = (count / total_unique) * 100

        print(f"{category:12s}: {count:5d} addresses | {percentage:6.2f}%")

    print("\nNotes")
    print("-" * 60)
    print("Coinbase input is skipped because it has no real incoming address.")
    print("Duplicate addresses are counted only once.")
    print("BECH32 addresses are expected to be zero for this 2013 block.")


if __name__ == "__main__":
    main()