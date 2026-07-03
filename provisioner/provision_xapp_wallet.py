"""
Provisions DID/VC wallet for an xApp.
Usage: python3 provision_xapp_wallet.py <xapp_name> <namespaces_csv> <permissions_csv>
Example: python3 provision_xapp_wallet.py ricxapp-sdl-xapp e2-metrics,kpi-store read,write
"""

import sys, json, requests, os, asyncio, inspect, base64
from datetime import datetime, timedelta
from kubernetes import client as k8s_client, config as k8s_config

ACAPY_ADMIN  = "http://localhost:3001"
CONFIG_NAMESPACE = "ricplt"
CONFIGMAP_NAME = "ric-vc-config"
ISSUER_SECRET_NAME = "ric-issuer-secret"
XAPP_NAMESPACE = "ricxapp"
GENESIS_PATH = "/home/pasindu/did-vc-setup/ric-genesis.txn"


# Run DIDKit calls in a thread pool to avoid event loop conflicts
# DIDKit 0.3.3 uses an internal Rust/Tokio runtime that conflicts
# with Python's asyncio event loop context

def didkit_call(fn, *args):
    """
    DIDKit 0.3.3 sometimes returns asyncio Future objects.
    This wrapper executes the call and awaits the Future before returning.
    """
    async def runner():
        result = fn(*args)
        if inspect.isawaitable(result):
            result = await result
        return result

    return asyncio.run(runner())

def load_kubeconfig():
    kubeconfig_paths = [
        os.path.expanduser("~/.kube/config"),
        "/home/pasindu/.kube/config",
        "/root/.kube/config",
        "/etc/kubernetes/admin.conf",
    ]

    for kpath in kubeconfig_paths:
        if os.path.exists(kpath):
            try:
                k8s_config.load_kube_config(config_file=kpath)
                print(f"[+] Loaded kubeconfig from {kpath}")
                return
            except Exception as e:
                print(f"[!] Could not load {kpath}: {e}")

    raise Exception("Cannot find valid kubeconfig")


def load_ric_vc_config():
    v1 = k8s_client.CoreV1Api()
    cm = v1.read_namespaced_config_map(CONFIGMAP_NAME, CONFIG_NAMESPACE)

    data = cm.data or {}

    required = ["RIC_DID", "LEDGER_URL", "SCHEMA_ID", "CRED_DEF_ID"]
    missing = [k for k in required if k not in data]

    if missing:
        raise Exception(f"Missing values in ConfigMap {CONFIGMAP_NAME}: {missing}")

    return {
        "ric_sov_did": data["RIC_DID"],
        "ledger_url": data["LEDGER_URL"],
        "schema_id": data["SCHEMA_ID"],
        "cred_def_id": data["CRED_DEF_ID"],
    }


def load_ric_issuer_secret():
    v1 = k8s_client.CoreV1Api()
    sec = v1.read_namespaced_secret(ISSUER_SECRET_NAME, CONFIG_NAMESPACE)

    encoded = sec.data.get("ric-issuer.json")
    if not encoded:
        raise Exception("ric-issuer.json not found inside ric-issuer-secret")

    issuer_json = base64.b64decode(encoded).decode("utf-8")
    issuer = json.loads(issuer_json)

    required = ["ric_sov_did", "issuer_did", "issuer_vm", "issuer_jwk"]
    missing = [k for k in required if k not in issuer]

    if missing:
        raise Exception(f"Missing values in ric-issuer.json: {missing}")

    return issuer

def provision(xapp_name, allowed_namespaces, permissions):
    load_kubeconfig()

    ric_config = load_ric_vc_config()
    ric_issuer = load_ric_issuer_secret()

    ric_sov_did = ric_config["ric_sov_did"]
    ledger_url = ric_config["ledger_url"]
    schema_id = ric_config["schema_id"]
    cred_def_id = ric_config["cred_def_id"]

    issuer_jwk = ric_issuer["issuer_jwk"]
    issuer_did = ric_issuer["issuer_did"]
    issuer_vm = ric_issuer["issuer_vm"]
    issuer_bound_sov_did = ric_issuer["ric_sov_did"]

    if issuer_bound_sov_did != ric_sov_did:
        raise Exception(
            f"RIC issuer mismatch: Secret has {issuer_bound_sov_did}, ConfigMap has {ric_sov_did}"
        )

    print(f"[+] RIC Indy DID   : {ric_sov_did}")
    print(f"[+] RIC Issuer DID : {issuer_did}")
    print(f"[+] Schema ID      : {schema_id}")
    print(f"[+] Cred Def ID    : {cred_def_id}")
    import didkit
    print(f"\n[*] Provisioning DID/VC wallet for: {xapp_name}")

    # ── Step A: Generate xApp sov DID via ACA-Py (unchanged) ─────────────────
    print("[*] Generating Ed25519 DID keypair via ACA-Py...")
    resp = requests.post(
        f"{ACAPY_ADMIN}/wallet/did/create",
        json={"method": "sov", "options": {"key_type": "ed25519"}},
        timeout=30
    )
    resp.raise_for_status()
    did_data    = resp.json()["result"]
    xapp_did    = did_data["did"]
    xapp_verkey = did_data["verkey"]
    print(f"[+] xApp sov DID: {xapp_did}")

    # ── Step B: Register xApp DID on Indy ledger ─────────────────────────────
    print("[*] Registering DID on Indy ledger...")
    ledger_resp = requests.post(
        f"{ledger_url}/register",
        json={"did": xapp_did, "verkey": xapp_verkey},
        timeout=30
    )
    if ledger_resp.status_code != 200:
        raise Exception(f"Ledger NYM failed: {ledger_resp.status_code} {ledger_resp.text}")
    print(f"[+] DID registered on ledger: {xapp_did}")

    # ── Step C: Generate keypairs via DIDKit ──────────────────────────────────
    # Run in thread pool to avoid Rust/Tokio vs Python asyncio conflict
    """print("[*] Generating issuer keypair via DIDKit...")
    issuer_jwk = didkit_call(didkit.generate_ed25519_key)
    issuer_did = didkit_call(didkit.key_to_did, "key", issuer_jwk)
    issuer_fragment = issuer_did.split(":")[-1]
    issuer_vm = f"{issuer_did}#{issuer_fragment}"
    print(f"[+] Issuer DID: {issuer_did}")
"""
    print("[*] Generating xApp signing keypair via DIDKit...")
    xapp_jwk     = didkit_call(didkit.generate_ed25519_key)
    xapp_key_did = didkit_call(didkit.key_to_did, "key", xapp_jwk)
    xapp_fragment = xapp_key_did.split(":")[-1]
    xapp_vm = f"{xapp_key_did}#{xapp_fragment}"
    print(f"[+] xApp key DID: {xapp_key_did}")

    # ── Step D: Build and sign W3C VC ─────────────────────────────────────────
    print("[*] Signing W3C Verifiable Credential...")
    issued_at   = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    valid_until = (datetime.utcnow() + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")

    vc_unsigned = {
        "@context": [
            "https://www.w3.org/2018/credentials/v1",
            "https://w3id.org/security/suites/ed25519-2020/v1",
            {
                "@vocab": "https://example.org/ric-sdl#"
            }
    	],
        "id": f"urn:uuid:vc-{xapp_name}-{int(datetime.utcnow().timestamp())}",
        "type": ["VerifiableCredential", "SDLAccessCredential"],
        "issuer": issuer_did,
        "issuanceDate": issued_at,
        "expirationDate": valid_until,
        "credentialSubject": {
            "id":                 xapp_key_did,
            "xapp_name":          xapp_name,
            "xapp_version":       "1.0.0",
            "allowed_namespaces": json.dumps(allowed_namespaces),
            "permissions":        json.dumps(permissions),
            "ric_realm":          "ric-realm",
            "ric_issuer_sov_did": ric_sov_did,
            "schema_id": schema_id,
            "cred_def_id": cred_def_id,
            "sov_did":            xapp_did,
            "issued_at":          issued_at,
            "valid_until":        valid_until,
        }
    }

    proof_options = json.dumps({
        "type":               "Ed25519Signature2020",
        "verificationMethod": issuer_vm,
        "proofPurpose":       "assertionMethod"
    })

    vc_signed_str = didkit_call(
        didkit.issue_credential,
        json.dumps(vc_unsigned),
        proof_options,
        issuer_jwk
    )
    vc_signed   = json.loads(vc_signed_str)
    proof_value = vc_signed.get("proof", {}).get("proofValue", "")
    if not proof_value:
        raise Exception("VC signing failed — no proofValue in proof")
    print(f"[+] VC signed. proofValue: {proof_value[:40]}...")

    # ── Step E: Verify the VC ─────────────────────────────────────────────────
    print("[*] Verifying signed VC...")
    verify_raw    = didkit_call(didkit.verify_credential, vc_signed_str, "{}")
    verify_result = json.loads(verify_raw)
    if verify_result.get("errors"):
        raise Exception(f"VC verification failed: {verify_result['errors']}")
    print("[+] VC verification passed")

    # ── Step F: Test VP construction and verification ─────────────────────────
    print("[*] Testing VP construction and verification...")
    nonce  = "provisioner-test-nonce"
    test_vp = {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type":     ["VerifiablePresentation"],
        "verifiableCredential": [vc_signed]
    }
    vp_proof = json.dumps({
        "type":               "Ed25519Signature2020",
        "verificationMethod": xapp_vm,
        "proofPurpose":       "authentication",
        "challenge":          nonce,
        "domain":             "ric.internal"
    })
    vp_signed_str = didkit_call(
        didkit.issue_presentation,
        json.dumps(test_vp),
        vp_proof,
        xapp_jwk
    )
    vp_result = json.loads(didkit_call(
        didkit.verify_presentation,
        vp_signed_str,
        json.dumps({"challenge": nonce, "domain": "ric.internal"})
    ))
    if vp_result.get("errors"):
        raise Exception(f"VP test failed: {vp_result['errors']}")
    print("[+] VP test passed — Auth Agent will verify correctly at runtime")

    # ── Step G: Read genesis file ─────────────────────────────────────────────
    with open(GENESIS_PATH, "r") as f:
        genesis_content = f.read()

    # ── Step H: Load kubeconfig ───────────────────────────────────────────────
    print("[*] Creating K8s wallet Secret...")
    kubeconfig_paths = [
        os.path.expanduser("~/.kube/config"),
        "/home/pasindu/.kube/config",
        "/root/.kube/config",
        "/etc/kubernetes/admin.conf",
    ]
    loaded = False
    for kpath in kubeconfig_paths:
        if os.path.exists(kpath):
            try:
                k8s_config.load_kube_config(config_file=kpath)
                print(f"[+] Loaded kubeconfig from {kpath}")
                loaded = True
                break
            except Exception as e:
                print(f"[!] Could not load {kpath}: {e}")
    if not loaded:
        raise Exception("Cannot find valid kubeconfig")

    # ── Step I: Create K8s Secret ─────────────────────────────────────────────
    v1          = k8s_client.CoreV1Api()
    secret_name = f"xapp-wallet-{xapp_name}"

    try:
        v1.delete_namespaced_secret(secret_name, "ricxapp")
        print(f"[*] Deleted existing wallet for {xapp_name}")
    except k8s_client.exceptions.ApiException as e:
        if e.status != 404:
            raise

    secret = k8s_client.V1Secret(
        metadata=k8s_client.V1ObjectMeta(
            name=secret_name,
            namespace="ricxapp",
            labels={
                "app":        xapp_name,
                "managed-by": "did-vc-provisioner",
                "sov-did":    xapp_did,
            }
        ),
        string_data={
            "did.json": json.dumps({
                "did":     xapp_key_did,
                "sov_did": xapp_did,
                "verkey":  xapp_verkey,
                "jwk":     xapp_jwk
            }),
            "vc.json":     json.dumps(vc_signed),
            "issuer.json": json.dumps({
                "label": "RIC Identity Authority",
                "ric_sov_did": ric_sov_did,
                "issuer_did": issuer_did,
                "issuer_vm": issuer_vm
            }),
            "genesis.txn": genesis_content,
        }
    )

    v1.create_namespaced_secret("ricxapp", secret)
    print(f"[+] Wallet Secret '{secret_name}' created in ricxapp namespace")

    print(f"""
╔══════════════════════════════════════════════════════╗
║  DID/VC Provisioning Complete (Real Signed VC)       ║
╠══════════════════════════════════════════════════════╣
║  xApp Name    : {xapp_name:<37}║
║  Sov DID      : {xapp_did:<37}║
║  Key DID      : {xapp_key_did[:37]:<37}║
║  Issuer DID   : {issuer_did[:37]:<37}║
║  Wallet Secret: {secret_name:<37}║
║  Valid Until  : {valid_until:<37}║
║  Proof        : Ed25519Signature2020 ✓ (real)        ║
╚══════════════════════════════════════════════════════╝
""")
    return xapp_did


if __name__ == "__main__":
    if len(sys.argv) < 4:
        print("Usage: python3 provision_xapp_wallet.py <xapp_name> <namespaces_csv> <permissions_csv>")
        print("Example: python3 provision_xapp_wallet.py ricxapp-sdl-xapp e2-metrics,kpi-store read,write")
        sys.exit(1)

    provision(
        sys.argv[1],
        sys.argv[2].split(","),
        sys.argv[3].split(",")
    )
