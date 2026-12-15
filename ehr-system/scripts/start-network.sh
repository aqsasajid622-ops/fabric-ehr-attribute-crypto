#!/usr/bin/env bash
#
# Bring up the Fabric test-network with CAs and CouchDB, start the application CouchDB,
# and deploy the EHR chaincode.
#
#   bash scripts/start-network.sh
#   bash scripts/start-network.sh down     # tear everything down
#
# Run from Git Bash on Windows. MSYS_NO_PATHCONV stops MINGW64 rewriting the container
# paths and JSON arguments that network.sh passes to the peer CLI.

set -euo pipefail

# Windows/Git Bash needs MSYS path translation switched on and off at different steps, and
# getting it wrong fails in two different confusing ways. See run_fabric() below.
IS_MSYS=false
case "$(uname -s)" in MINGW* | MSYS*) IS_MSYS=true ;; esac

: "${MSYS_NO_PATHCONV:=}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="$(dirname "$HERE")"
SAMPLES="$(dirname "$PROJECT")"
NETWORK="$SAMPLES/test-network"

CHANNEL="${CHANNEL_NAME:-mychannel}"
CHAINCODE="${CHAINCODE_NAME:-ehr}"

red()   { printf '\033[0;31m%s\033[0m\n' "$*"; }
green() { printf '\033[0;32m%s\033[0m\n' "$*"; }
info()  { printf '\033[0;34m==>\033[0m %s\n' "$*"; }

# ---------------------------------------------------------------------------
# Windows path translation
#
# The Fabric binaries here are native Windows executables, but network.sh passes them
# POSIX paths built from $PWD. Two incompatible things follow:
#
#   Translation ON  (MSYS_NO_PATHCONV unset)
#       fabric-ca-client, configtxgen, configtxlator and peer all receive E:\... and work.
#       docker compose mangles the container-internal /var/run/docker.sock bind into
#       C:\Program Files\Git\var and the peers refuse to start.
#
#   Translation OFF (MSYS_NO_PATHCONV=1)
#       Containers start cleanly, but fabric-ca-client joins /e/Blockchain/... onto its
#       own home directory and cannot find the TLS certificates, and configtxgen cannot
#       read FABRIC_CFG_PATH.
#
# So the phases are run under different settings rather than one blanket value. On Linux
# and macOS none of this applies and the setting is ignored.
# ---------------------------------------------------------------------------

# run_fabric <on|off> <args...>
run_fabric() {
    local conv="$1"
    shift
    if [ "$IS_MSYS" = true ] && [ "$conv" = "off" ]; then
        MSYS_NO_PATHCONV=1 ./network.sh "$@"
    else
        MSYS_NO_PATHCONV= ./network.sh "$@"
    fi
}

if [ "${1:-up}" = "down" ]; then
    info "Stopping the application containers"
    docker compose -f "$PROJECT/docker/compose.yaml" --profile api down
    info "Stopping test-network"
    (cd "$NETWORK" && ./network.sh down)
    green "Everything is down."
    exit 0
fi

# --- prerequisites ----------------------------------------------------------

missing=0
# node is not in this list: the API can run entirely in Docker, and the peers build the
# chaincode inside a fabric-nodeenv container. It is only needed to run the API, the tests
# or the benchmarks on the host.
for tool in docker jq; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        red "Missing required tool: $tool"
        missing=1
    fi
done

if [ ! -d "$SAMPLES/bin" ] || [ ! -d "$SAMPLES/config" ]; then
    red "Fabric binaries not installed. From $SAMPLES run:"
    red "  curl -sSLO https://raw.githubusercontent.com/hyperledger/fabric/main/scripts/install-fabric.sh"
    red "  bash install-fabric.sh docker binary"
    missing=1
fi

if ! curl -s -m 5 -X POST http://127.0.0.1:5001/api/v0/version >/dev/null 2>&1; then
    red "The IPFS daemon is not answering on 127.0.0.1:5001. Start IPFS Desktop or 'ipfs daemon'."
    missing=1
fi

[ "$missing" -eq 0 ] || exit 1

# --- network ----------------------------------------------------------------

cd "$NETWORK"
export PATH="$SAMPLES/bin:$PATH"

info "Stopping anything already running"
run_fabric off down > /dev/null 2>&1 || true

# A previous failed run can leave a CA certificate whose private key was removed. The CA
# container then exits at startup with "Failed to find private key for certificate", which
# surfaces much later as an unexplained connection refused, so clear it out properly.
info "Clearing stale certificate authority material"
for org in org1 org2 ordererOrg; do
    find "organizations/fabric-ca/$org" -mindepth 1 ! -name 'fabric-ca-server-config.yaml' -exec rm -rf {} + 2>/dev/null || true
done
rm -rf organizations/peerOrganizations organizations/ordererOrganizations channel-artifacts 2>/dev/null || true

# Phase 1, translation ON: enrol the CAs and write the crypto material. The compose step
# at the end of this fails on Windows, which is expected and why the failure is tolerated;
# phase 2 starts the containers. On Linux and macOS this single call does both.
info "Generating crypto material from the Certificate Authorities"
run_fabric on up createChannel -c "$CHANNEL" -ca -s couchdb > /dev/null 2>&1 || true

if [ ! -f "organizations/peerOrganizations/org1.example.com/connection-org1.json" ]; then
    red "Certificate Authority enrolment failed - no connection profile was written."
    red "Re-run with output shown:  cd $NETWORK && ./network.sh up createChannel -ca -s couchdb"
    exit 1
fi

# Phase 2, translation OFF: start the containers. createOrgs is skipped because the crypto
# material from phase 1 is already on disk.
info "Starting orderer, peers and CouchDB"
run_fabric off up -c "$CHANNEL" -ca -s couchdb

# Phase 3, translation ON: configtxgen and peer are native binaries again.
info "Creating channel '$CHANNEL'"
run_fabric on createChannel -c "$CHANNEL"

info "Deploying the '$CHAINCODE' contract"
bash "$HERE/deploy-chaincode.sh" 1.0 1

# --- application database ---------------------------------------------------

info "Starting the application CouchDB on port 6984"
docker compose -f "$PROJECT/docker/compose.yaml" up -d

info "Waiting for CouchDB"
for _ in $(seq 1 30); do
    if curl -s -m 2 http://127.0.0.1:6984/_up >/dev/null 2>&1; then
        break
    fi
    sleep 2
done

green ""
green "Network is up and '$CHAINCODE' is committed."
green "  Peer CouchDB (org1)  http://localhost:5984/_utils   admin/adminpw"
green "  Peer CouchDB (org2)  http://localhost:7984/_utils   admin/adminpw"
green "  App  CouchDB         http://localhost:6984/_utils   admin/adminpw"
green ""
green "Start the API either way:"
green "  in Docker:   docker compose -f docker/compose.yaml --profile api up -d --build"
green "  on the host: npm install && npm run init && npm start"
