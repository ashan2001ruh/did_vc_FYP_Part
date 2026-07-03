#!/bin/bash

set -e

# Usage:
# ./secure_xapp_onboard.sh <repo-path> <descriptor-path> <xapp-name> <version> <namespace> <allowed-namespaces> <permissions>
#
# Example:
# ./secure_xapp_onboard.sh ~/custom-sdl-xapp ~/custom-sdl-xapp/descriptor sdl-xapp 1.0.1 ricxapp ue-metrics read,write

REPO_PATH=$1
DESC_PATH=$2
XAPP_CHART_NAME=$3
VERSION=$4
NAMESPACE=$5
ALLOWED_NAMESPACES=$6
PERMISSIONS=$7

if [ -z "$REPO_PATH" ] || [ -z "$DESC_PATH" ] || [ -z "$XAPP_CHART_NAME" ] || [ -z "$VERSION" ] || [ -z "$NAMESPACE" ] || [ -z "$ALLOWED_NAMESPACES" ] || [ -z "$PERMISSIONS" ]; then
  echo "Usage:"
  echo "./secure_xapp_onboard.sh <repo-path> <descriptor-path> <xapp-name> <version> <namespace> <allowed-namespaces> <permissions>"
  echo
  echo "Example:"
  echo "./secure_xapp_onboard.sh ~/custom-sdl-xapp ~/custom-sdl-xapp/descriptor sdl-xapp 1.0.1 ricxapp ue-metrics read,write"
  exit 1
fi

RUNTIME_XAPP_NAME="${NAMESPACE}-${XAPP_CHART_NAME}"
IMAGE_NAME="127.0.0.1:5000/${XAPP_CHART_NAME}:${VERSION}"

echo "======================================================"
echo "[0] Secure DID/VC xApp onboarding"
echo "Chart xApp name   : $XAPP_CHART_NAME"
echo "Runtime xApp name : $RUNTIME_XAPP_NAME"
echo "Version           : $VERSION"
echo "Namespace         : $NAMESPACE"
echo "Image             : $IMAGE_NAME"
echo "Allowed namespaces: $ALLOWED_NAMESPACES"
echo "Permissions       : $PERMISSIONS"
echo "======================================================"

echo
echo "[1] Building Docker image..."
cd "$REPO_PATH"
sudo docker build -t "$IMAGE_NAME" .

echo
echo "[2] Pushing Docker image..."
sudo docker push "$IMAGE_NAME"

echo
echo "[3] Running dms_cli onboard..."
cd "$DESC_PATH"
CHART_REPO_URL=http://127.0.0.1:8090

sudo CHART_REPO_URL=$CHART_REPO_URL dms_cli onboard \
  --config_file_path=config-file.json \
  --shcema_file_path=schema.json | tee /tmp/dms_onboard.log

if grep -qiE "Cannot connect|Service not ready|error_message|Failed to connect" /tmp/dms_onboard.log; then
  echo "[ERROR] dms_cli onboard failed. Fix local Helm chart repo before continuing."
  exit 1
fi
echo

echo
echo "[4] Checking ACA-Py admin API..."
if ! curl -fsS http://localhost:3001/status >/dev/null; then
  echo "[ERROR] ACA-Py admin API is not reachable at localhost:3001"
  echo
  echo "Open another terminal and run:"
  echo "sudo kubectl port-forward -n ricplt svc/acapy-ric-agent 3001:3001"
  echo
  echo "Then rerun this script."
  exit 1
fi

echo "[5] Provisioning DID/VC wallet before xApp install..."
cd ~/did-vc-setup/provisioner
python3 provision_xapp_wallet.py "$RUNTIME_XAPP_NAME" "$ALLOWED_NAMESPACES" "$PERMISSIONS"

echo
echo "[6] Verifying wallet Secret..."
sudo kubectl get secret "xapp-wallet-${RUNTIME_XAPP_NAME}" -n "$NAMESPACE"

echo
echo "[7] Skipping uninstall. This flow keeps existing xApps running."

echo
echo "[8] Installing xApp using dms_cli..."
sudo CHART_REPO_URL=$CHART_REPO_URL dms_cli install "$XAPP_CHART_NAME" "$VERSION" "$NAMESPACE"

echo
echo "[9] Waiting for xApp pod to appear..."
sleep 15

POD=$(sudo kubectl get pods -n "$NAMESPACE" --sort-by=.metadata.creationTimestamp \
  | grep "$RUNTIME_XAPP_NAME" | tail -n1 | awk '{print $1}')

if [ -z "$POD" ]; then
  echo "[ERROR] No pod found for $RUNTIME_XAPP_NAME"
  sudo kubectl get pods -n "$NAMESPACE"
  exit 1
fi

echo "Pod: $POD"

echo
echo "[10] Waiting for pod to become Ready..."
sudo kubectl wait --for=condition=Ready pod/"$POD" -n "$NAMESPACE" --timeout=180s || true

echo
echo "[11] Showing pod status..."
sudo kubectl get pod "$POD" -n "$NAMESPACE"

echo
echo "[12] Showing injected containers..."
sudo kubectl get pod "$POD" -n "$NAMESPACE" \
  -o jsonpath='{range .spec.containers[*]}{.name}{" -> "}{.image}{"\n"}{end}'

echo
echo "[13] Verifying wallet mount inside Auth-Agent..."
sudo kubectl exec -n "$NAMESPACE" "$POD" -c auth-agent -- ls -l /wallet || {
  echo "[ERROR] Auth-Agent or wallet mount not found. Kyverno injection may have failed."
  exit 1
}

echo
echo "[14] Showing Auth-Agent logs..."
sudo kubectl logs -n "$NAMESPACE" "$POD" -c auth-agent --tail=80

echo
echo "[15] Showing xApp logs..."
sudo kubectl logs -n "$NAMESPACE" "$POD" -c "$XAPP_CHART_NAME" --tail=80 || true

echo
echo "======================================================"
echo "[+] Secure DID/VC onboarding completed"
echo "Runtime xApp name: $RUNTIME_XAPP_NAME"
echo "Wallet Secret    : xapp-wallet-${RUNTIME_XAPP_NAME}"
echo "Pod              : $POD"
echo "======================================================"
