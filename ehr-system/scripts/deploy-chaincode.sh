#!/usr/bin/env bash
#
# Package, install, approve and commit the EHR contract on the running network.
#
#   bash scripts/deploy-chaincode.sh              # first deployment, version 1.0 sequence 1
#   bash scripts/deploy-chaincode.sh 1.1 2        # after editing the chaincode
#
# Fabric will not accept the same sequence number twice, so a redeployment must raise it.
# The script reads the committed sequence from the channel and refuses to go backwards
# rather than failing halfway through with a chaincode definition error.
#
# The peers build the Node chaincode inside a hyperledger/fabric-nodeenv container, pulled
# on demand, so the first run is noticeably slower than later ones.

set -euo pipefail

# Path translation stays ON here. peer, peer lifecycle and configtxlator are native Windows
# binaries and need E:\... rather than /e/...; only the container startup in
# start-network.sh needs it off. Setting it to 1 here makes the install step fail with
# certificates "not found" at paths that visibly exist.
export MSYS_NO_PATHCONV=

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="$(dirname "$HERE")"
SAMPLES="$(dirname "$PROJECT")"
NETWORK="$SAMPLES/test-network"

CHANNEL="${CHANNEL_NAME:-mychannel}"
CHAINCODE="${CHAINCODE_NAME:-ehr}"
VERSION="${1:-}"
SEQUENCE="${2:-}"

red()   { printf '\033[0;31m%s\033[0m\n' "$*"; }
green() { printf '\033[0;32m%s\033[0m\n' "$*"; }
info()  { printf '\033[0;34m==>\033[0m %s\n' "$*"; }

for tool in docker jq; do
    command -v "$tool" >/dev/null 2>&1 || { red "Missing required tool: $tool"; exit 1; }
done

if ! docker ps --format '{{.Names}}' | grep -q '^peer0.org1.example.com$'; then
    red "The network is not running. Start it first:  bash scripts/start-network.sh"
    exit 1
fi

if [ ! -d "$SAMPLES/bin" ]; then
    red "Fabric binaries are missing. From $SAMPLES run:  bash install-fabric.sh docker binary"
    exit 1
fi

cd "$NETWORK"
export PATH="$SAMPLES/bin:$PATH"
export FABRIC_CFG_PATH="$SAMPLES/config"

# --- work out the next sequence --------------------------------------------

# shellcheck source=/dev/null
. scripts/envVar.sh
setGlobals 1 >/dev/null 2>&1 || true

committed=$(peer lifecycle chaincode querycommitted -C "$CHANNEL" -O json 2>/dev/null \
    | jq -r --arg n "$CHAINCODE" '.chaincode_definitions[]? | select(.name == $n) | .sequence' \
    | head -1)

if [ -z "${committed:-}" ] || [ "$committed" = "null" ]; then
    info "'$CHAINCODE' is not yet committed on '$CHANNEL'"
    VERSION="${VERSION:-1.0}"
    SEQUENCE="${SEQUENCE:-1}"
else
    info "'$CHAINCODE' is committed at sequence $committed"
    VERSION="${VERSION:-1.$committed}"
    SEQUENCE="${SEQUENCE:-$((committed + 1))}"
    if [ "$SEQUENCE" -le "$committed" ]; then
        red "Sequence $SEQUENCE is not greater than the committed sequence $committed."
        red "Pass a higher one:  bash scripts/deploy-chaincode.sh <version> $((committed + 1))"
        exit 1
    fi
fi

# --- deploy -----------------------------------------------------------------

info "Deploying '$CHAINCODE' version $VERSION sequence $SEQUENCE from $PROJECT/chaincode"
./network.sh deployCC \
    -c "$CHANNEL" \
    -ccn "$CHAINCODE" \
    -ccp "$PROJECT/chaincode" \
    -ccl javascript \
    -ccv "$VERSION" \
    -ccs "$SEQUENCE"

info "Initialising the ledger"
setGlobals 1
peer chaincode invoke \
    -o localhost:7050 \
    --ordererTLSHostnameOverride orderer.example.com \
    --tls --cafile "$NETWORK/organizations/ordererOrganizations/example.com/orderers/orderer.example.com/msp/tlscacerts/tlsca.example.com-cert.pem" \
    -C "$CHANNEL" -n "$CHAINCODE" \
    --peerAddresses localhost:7051 --tlsRootCertFiles "$NETWORK/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt" \
    --peerAddresses localhost:9051 --tlsRootCertFiles "$NETWORK/organizations/peerOrganizations/org2.example.com/peers/peer0.org2.example.com/tls/ca.crt" \
    -c '{"function":"InitLedger","Args":[]}' 2>&1 | tail -2

green ""
green "'$CHAINCODE' version $VERSION sequence $SEQUENCE is committed on '$CHANNEL'."
green "Restart the API so it picks up the new definition."
