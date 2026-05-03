import requests
import time
import re

# Name: Sırrı Yılmaz Keskin
# Student ID: 2740157

# ---------------------------------------------------------------------------
# Configuration section
# ---------------------------------------------------------------------------

# The Bitcoin block height that we want to investigate.
# The target block is block number 274015.
BLOCK_HEIGHT = 274015

# Blockstream provides a public Esplora-compatible Bitcoin API.
# We use this API to fetch:
# 1. the block hash from the block height,
# 2. all transaction IDs inside the block,
# 3. each transaction's output addresses.
API_BASE = "https://blockstream.info/api"

# Online wordlists that will be used to detect possible vanity addresses.
#
# A vanity address usually contains a human-readable word or pattern,
# for example:
#   1BoatSLRHtKNngkdXEeobR76b53LETtpyT
#
# Instead of manually writing a small list such as ["love", "dice", "btc"],
# this script tries to download a larger English wordlist from the internet.
WORDLIST_URLS = [
    "https://raw.githubusercontent.com/dwyl/english-words/master/words_alpha.txt",
    "https://raw.githubusercontent.com/MichaelWehar/Public-Domain-Word-Lists/master/5000-more-common.txt",
]

# If all online wordlists fail to download, the script will use this small
# fallback list. This prevents the program from completely failing when the
# internet connection is unstable or GitHub is unavailable.
FALLBACK_WORDS = [
    "love", "lucky", "dice", "casino", "boat", "btc", "bitcoin",
    "miner", "satoshi", "nakamoto", "gold", "bank", "money",
    "rich", "moon", "hello", "cool", "hack", "test", "free",
    "win", "winner"
]

# Very short words create too many false positives.
#
# Example:
# If MIN_WORD_LENGTH = 3, random addresses may accidentally start with
# common short words like "man", "cat", "sun", etc.
#
# For this reason, 5 is a reasonable default value.
# If the script finds too many suspicious matches, increase this value to 6.
# If the script finds nothing and you want a looser search, reduce it to 4.
MIN_WORD_LENGTH = 5

# If PREFIX_ONLY is True:
#   The script only checks whether the address starts with a word
#   after removing the Bitcoin address prefix.
#
# Example:
#   1BoatSLRHtKNngkdXEeobR76b53LETtpyT
#   prefix removed -> BoatSLRHtKNngkdXEeobR76b53LETtpyT
#   starts with "boat" -> possible vanity address
#
# If PREFIX_ONLY is False:
#   The script checks whether a word appears anywhere inside the address.
#
# Prefix-only matching is stricter and produces fewer false positives.
PREFIX_ONLY = True


# ---------------------------------------------------------------------------
# HTTP helper functions
# ---------------------------------------------------------------------------

def get_json(url):
    """
    Fetch JSON data from a URL.

    This helper function is used for API endpoints that return JSON.
    For example:
        /block/<block_hash>/txids
        /tx/<txid>

    response.raise_for_status() makes Python raise an exception if the
    HTTP request fails, for example with status code 404 or 500.
    """

    response = requests.get(url, timeout=30)
    response.raise_for_status()
    return response.json()


def get_text(url):
    """
    Fetch plain text data from a URL.

    The Blockstream endpoint /block-height/<height> returns the block hash
    as plain text, not as JSON. Therefore, this separate helper is needed.
    """

    response = requests.get(url, timeout=30)
    response.raise_for_status()
    return response.text.strip()


# ---------------------------------------------------------------------------
# Wordlist loading and filtering
# ---------------------------------------------------------------------------

def download_wordlist():
    """
    Download and prepare an English wordlist for vanity address detection.

    The raw online wordlists contain many words that are not useful for this
    task. Therefore, the script filters the downloaded words.

    Filtering rules:
    1. The word must contain only alphabetic characters.
    2. The word length must be at least MIN_WORD_LENGTH.
    3. The word must not contain characters that are impossible in Bitcoin
       Base58 addresses.

    Important Bitcoin Base58 detail:
    Legacy Bitcoin addresses use the Base58 alphabet.

    Base58 excludes visually confusing characters:
        0  uppercase O  uppercase I  lowercase l

    Therefore, a vanity word containing these letters may not appear exactly
    in a legacy Bitcoin address.
    """

    for url in WORDLIST_URLS:
        try:
            print(f"Downloading wordlist from: {url}")

            response = requests.get(url, timeout=60)
            response.raise_for_status()

            usable_words = []

            for line in response.text.splitlines():
                # Normalize the word:
                # - remove spaces/newline characters,
                # - convert to lowercase for case-insensitive comparison.
                word = line.strip().lower()

                # Ignore empty lines and words containing digits, symbols,
                # hyphens, apostrophes, etc.
                if not word.isalpha():
                    continue

                # Ignore words that are too short.
                if len(word) < MIN_WORD_LENGTH:
                    continue

                # Since the comparison is done in lowercase, we use a lowercase
                # version of the Base58 alphabet here.
                #
                # Excluded letters:
                # - i is excluded because uppercase I is not in Base58
                # - l is excluded because lowercase l is not in Base58
                # - o is excluded because uppercase O and digit 0 are not in Base58
                #
                # This filter is conservative. It reduces false assumptions
                # about words that cannot be represented exactly in Base58.
                if any(ch not in "abcdefghjkmnpqrstuvwxyz" for ch in word):
                    continue

                usable_words.append(word)

            # Remove duplicates and sort by descending length.
            #
            # Sorting longer words first is useful because if an address starts
            # with "bitcoin", we want to report "bitcoin" instead of a shorter
            # word that may also match the beginning.
            usable_words = sorted(set(usable_words), key=len, reverse=True)

            print(f"Loaded {len(usable_words)} usable words from online wordlist.")
            return usable_words

        except Exception as error:
            # If one URL fails, the script tries the next URL.
            print(f"Could not load wordlist from: {url}")
            print(f"Reason: {error}")

    # If every online wordlist fails, use the fallback list.
    print("Using fallback wordlist because online wordlists could not be loaded.")
    return sorted(set(FALLBACK_WORDS), key=len, reverse=True)


# ---------------------------------------------------------------------------
# Vanity address detection logic
# ---------------------------------------------------------------------------

def address_payload(address):
    """
    Remove the network/address-type prefix from a Bitcoin address.

    This makes the vanity detection more meaningful.

    Examples:
        Legacy P2PKH:
            1BoatSLRHtKNngkdXEeobR76b53LETtpyT
            payload -> boatslrhtknngkdxeeobr76b53lettpyt

        P2SH:
            3DiceExample...
            payload -> diceexample...

        Native SegWit Bech32:
            bc1qexample...
            payload -> example...

    Block 274015 is from 2013, so it mostly contains legacy addresses.
    However, this function also supports modern address formats so the code
    remains reusable for other blocks.
    """

    addr = address.lower()

    # Bech32 native SegWit addresses usually start with bc1q.
    if addr.startswith("bc1q"):
        return addr[4:]

    # Taproot addresses usually start with bc1p.
    if addr.startswith("bc1p"):
        return addr[4:]

    # Legacy P2PKH addresses start with 1.
    # P2SH addresses start with 3.
    if addr.startswith("1") or addr.startswith("3"):
        return addr[1:]

    # If the address has an unknown format, return it as-is.
    return addr


def find_vanity_match(address, words):
    """
    Check whether a Bitcoin address looks like a vanity address.

    This function returns:
        matched_word, reason

    If no vanity-like pattern is found, it returns:
        None, None

    Important:
    Vanity address detection is heuristic, not absolute.
    There is no universal mathematical rule that proves an address is vanity.
    This script simply searches for human-readable words or obvious repeated
    character patterns.
    """

    payload = address_payload(address)

    # Check whether the address payload starts with a word from the wordlist.
    for word in words:
        if PREFIX_ONLY:
            # Strict mode:
            # Only count the address as suspicious if it starts with the word.
            if payload.startswith(word):
                return word, f"address payload starts with the word '{word}'"
        else:
            # Loose mode:
            # Count the address as suspicious if the word appears anywhere.
            # This produces more matches but also more false positives.
            if word in payload:
                return word, f"address payload contains the word '{word}'"

    # Additional heuristic:
    # Long repeated character sequences may also indicate a vanity address.
    #
    # Example:
    #   1AAAAAA....
    #   1zzzzzz....
    #
    # This does not prove that the address is vanity, but it is unusual enough
    # to report as a possible pattern.
    repeated = re.search(r"(.)\1{5,}", address)

    if repeated:
        return repeated.group(0), f"contains repeated pattern '{repeated.group(0)}'"

    return None, None


# ---------------------------------------------------------------------------
# Main block scanning logic
# ---------------------------------------------------------------------------

def main():
    """
    Main program flow:

    1. Download a wordlist.
    2. Convert block height 274015 to its block hash.
    3. Fetch all transaction IDs from the block.
    4. Fetch each transaction.
    5. Extract every output address.
    6. Check whether each unique output address looks like a vanity address.
    7. Print the results.
    """

    words = download_wordlist()

    print(f"\nScanning Bitcoin block height: {BLOCK_HEIGHT}")

    # Step 1:
    # Convert the block height to a block hash.
    block_hash = get_text(f"{API_BASE}/block-height/{BLOCK_HEIGHT}")
    print(f"Block hash: {block_hash}")

    # Step 2:
    # Fetch every transaction ID included in this block.
    txids = get_json(f"{API_BASE}/block/{block_hash}/txids")
    print(f"Number of transactions: {len(txids)}")

    # This list stores possible vanity address findings.
    vanity_results = []

    # This set prevents the script from checking/reporting the same address
    # multiple times if it appears in multiple outputs.
    checked_addresses = set()

    # This counter counts all outputs that contain an address.
    total_outputs_checked = 0

    # Step 3:
    # Iterate through all transactions in the block.
    for tx_index, txid in enumerate(txids, start=1):

        # Fetch the full transaction data.
        tx = get_json(f"{API_BASE}/tx/{txid}")

        # Each transaction contains a list of outputs called vout.
        # Each output may contain a scriptpubkey_address field.
        for vout_index, output in enumerate(tx.get("vout", [])):

            # Extract the address from the output.
            #
            # Some outputs may not have a standard address, for example:
            # - OP_RETURN outputs,
            # - non-standard scripts,
            # - bare multisig scripts.
            #
            # In those cases, scriptpubkey_address may be missing.
            address = output.get("scriptpubkey_address")

            if not address:
                continue

            total_outputs_checked += 1

            # Avoid duplicate checks.
            if address in checked_addresses:
                continue

            checked_addresses.add(address)

            # Run the vanity detection function.
            matched_word, reason = find_vanity_match(address, words)

            if matched_word:
                vanity_results.append({
                    "address": address,
                    "matched_word": matched_word,
                    "reason": reason,
                    "txid": txid,
                    "vout": vout_index,
                    "value_btc": output.get("value", 0) / 100_000_000,
                })

        # Print progress every 20 transactions.
        #
        # Public APIs should not be overloaded. A small sleep is also added
        # every 20 transactions to be polite to the service.
        if tx_index % 20 == 0:
            print(f"Checked {tx_index}/{len(txids)} transactions...")
            time.sleep(0.4)

    # -----------------------------------------------------------------------
    # Final result printing
    # -----------------------------------------------------------------------

    print("\nScan completed.")
    print(f"Total outputs checked: {total_outputs_checked}")
    print(f"Unique addresses checked: {len(checked_addresses)}")
    print(f"Possible vanity addresses found: {len(vanity_results)}")

    if not vanity_results:
        print("\nNo obvious vanity addresses were found.")
        return

    print("\nPossible vanity addresses:")

    for item in vanity_results:
        print("-" * 80)
        print(f"Address      : {item['address']}")
        print(f"Matched word : {item['matched_word']}")
        print(f"Reason       : {item['reason']}")
        print(f"TXID         : {item['txid']}")
        print(f"VOUT         : {item['vout']}")
        print(f"Value        : {item['value_btc']} BTC")


# This condition ensures that main() runs only when the file is executed
# directly, not when it is imported as a module from another Python file.
if __name__ == "__main__":
    main()