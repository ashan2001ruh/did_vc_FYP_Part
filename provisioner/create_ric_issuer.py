import json, os, asyncio, inspect
from pathlib import Path
import didkit

ISSUER_PATH = Path("/home/pasindu/did-vc-setup/ric-issuer.json")
RIC_SOV_DID = os.environ.get("RIC_SOV_DID")

if not RIC_SOV_DID:
    raise Exception("RIC_SOV_DID environment variable is missing")

def didkit_call(fn, *args):
    async def runner():
        result = fn(*args)
        if inspect.isawaitable(result):
            result = await result
        return result
    return asyncio.run(runner())

if ISSUER_PATH.exists():
    print(f"[!] Issuer file already exists: {ISSUER_PATH}")
    print("[!] Not overwriting it.")
    with open(ISSUER_PATH, "r") as f:
        existing = json.load(f)
    safe = dict(existing)
    safe["issuer_jwk"] = "[PRIVATE KEY HIDDEN]"
    print(json.dumps(safe, indent=2))
    exit(0)

issuer_jwk = didkit_call(didkit.generate_ed25519_key)
issuer_did = didkit_call(didkit.key_to_did, "key", issuer_jwk)

fragment = issuer_did.split(":")[-1]
issuer_vm = f"{issuer_did}#{fragment}"

issuer = {
    "label": "RIC Identity Authority",
    "ric_sov_did": RIC_SOV_DID,
    "issuer_did": issuer_did,
    "issuer_vm": issuer_vm,
    "issuer_jwk": issuer_jwk
}

ISSUER_PATH.write_text(json.dumps(issuer, indent=2))
os.chmod(ISSUER_PATH, 0o600)

safe = dict(issuer)
safe["issuer_jwk"] = "[PRIVATE KEY HIDDEN]"

print("[+] Persistent RIC issuer identity created")
print(json.dumps(safe, indent=2))
