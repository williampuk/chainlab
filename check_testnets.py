"""Fetch public testnet data once so Go and Rust sign identical examples."""

import json
import os
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parent


def fetch(url, body=None):
    args = ["curl", "-fsS", "--max-time", "20", "--retry", "1"]
    if body is not None:
        args.extend(["-H", "Content-Type: application/json", "-d", json.dumps(body)])
    return json.loads(subprocess.check_output([*args, url]))


def sepolia():
    # All four calls are read-only. The account is the public EIP-155 example.
    calls = [
        ("eth_chainId", []),
        ("eth_getTransactionCount", ["0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f", "pending"]),
        ("eth_gasPrice", []),
        ("eth_estimateGas", [{"to": "0x" + "22" * 20, "value": "0x1"}]),
    ]
    batch = [
        {"jsonrpc": "2.0", "id": i, "method": method, "params": params}
        for i, (method, params) in enumerate(calls)
    ]
    replies = fetch("https://ethereum-sepolia-rpc.publicnode.com", batch)
    # Batch replies may arrive out of order. RPC quantities are hexadecimal.
    values = {}
    for reply in replies:
        if "error" in reply:
            raise SystemExit(f"Sepolia RPC failed: {reply['error']}")
        values[reply["id"]] = int(reply["result"], 16)
    if values[0] != 11155111:
        raise SystemExit("Expected Sepolia chain ID 11155111")
    return {"Nonce": values[1], "GasPrice": values[2], "GasLimit": values[3]}


def shasta():
    block = fetch("https://api.shasta.trongrid.io/wallet/getnowblock")
    header = block["block_header"]["raw_data"]
    now = time.time_ns() // 1_000_000
    if abs(now - header["timestamp"]) > 60_000:
        raise SystemExit("Shasta block is stale or local clock is incorrect")
    if int(block["blockID"][:16], 16) != header["number"]:
        raise SystemExit("Shasta block ID does not match its height")
    return {"Block": block["blockID"], "Now": now}


def fingerprints(folder, command, inputs):
    result = subprocess.run(
        command, cwd=ROOT / folder, text=True, stdout=subprocess.PIPE,
        env={**os.environ, "CHAINLAB_INPUT": json.dumps(inputs)},
    )
    if result.returncode:
        raise SystemExit(result.stdout or f"{folder} test failed")
    for line in result.stdout.splitlines():
        if line.startswith("signed fingerprints "):
            return line
    raise SystemExit(f"Missing fingerprints in {folder} test output")


if __name__ == "__main__":
    inputs = {**sepolia(), **shasta()}
    print("Live inputs:", inputs, flush=True)
    go = fingerprints("go", ["go", "test", "-count=1", "-v", "./testnet"], inputs)
    rust = fingerprints("rust", [
        "cargo", "test", "--locked", "--test", "testnet", "--", "--nocapture"
    ], inputs)
    if go != rust:
        raise SystemExit(f"Signed bytes differ!\nGo: {go}\nRust: {rust}")
    print("Go and Rust match for Sepolia ETH and Shasta TRX, including sample token calls. Nothing was broadcast.")
