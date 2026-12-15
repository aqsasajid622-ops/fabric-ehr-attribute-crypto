# Blockchain-based EHR system

Download all the file and extract it
[Download and extract file](https://drive.google.com/file/d/1PACGwX8V6ndw1_tw1kGUhYY0hP213vZQ/view?usp=sharing)

A privacy-preserving electronic health record system: patient records are encrypted with
multi-authority attribute-based encryption and stored off-chain on IPFS, while access
activity and authentication events are recorded on Hyperledger Fabric. Requesters
authenticate with attribute-based signatures that aggregate to a constant size, and
Paillier homomorphic encryption allows computation over encrypted readings.

```
  patient record
        │
        ├─ MA-ABE encapsulates a fresh AES-256 key under an access policy
        ├─ AES-256-GCM seals the record
        ├─ envelope ──────────────────────────────────────────────► IPFS  (off-chain)
        └─ CID + policy + SHA-256 ────────────────────────────────► Fabric (on-chain)

  access request
        ├─ server mints a challenge bound to the action and the record
        ├─ requester signs once per attribute, signatures aggregate to 48 bytes
        ├─ two pairings verify the aggregate against on-chain public keys
        ├─ MA-ABE decrypts only if the attributes satisfy the policy
        └─ granted or denied ────────────────────────────────────► Fabric (on-chain)
```

Everything is JavaScript. The project lives in **[ehr-system/](ehr-system/)**; see
[ehr-system/README.md](ehr-system/README.md) for the architecture, the cryptography and
how to run it.


## 📊 Evaluation Metrics and Experimental Results

The proposed privacy-preserving framework for blockchain-enabled healthcare IoT devices is evaluated in terms of computational efficiency, storage overhead, scalability, authentication performance, and security capabilities.

### 1. Evaluation Metrics

| No. | Evaluation Metric | Mathematical Formula | Unit | Objective |
|:---:|---|---|:---:|:---:|
| 01 | Encryption Time (ET) | $ET = \frac{\sum \Delta t_{enc}}{n}$ | ms | Minimize |
| 02 | Decryption Time (DT) | $DT = \frac{\sum \Delta t_{dec}}{n}$ | ms | Minimize |
| 03 | Header Size (HS) | $HS = \text{len}(\text{header})$ | Bytes | Minimize |
| 04 | Envelope Size (ES) | $ES = HS + CS + JS$ | Bytes | Minimize |
| 05 | Storage Overhead (SO) | $SO = \frac{ES-PS}{PS}\times100$ | % | Minimize |
| 06 | Re-keying Time (RT) | $RT = \frac{\sum \Delta t_{rekey}}{n}$ | ms | Minimize |
| 07 | Keys Re-wrapped (KR) | $KR_{ABE}=0,\ KR_{PKI}=r+1$ | Count | Minimize |
| 08 | Policy Complexity (PC) | $PC = \lvert A \rvert$ | Attributes | Evaluate scalability |
| 09 | Verification Time (VT) | $VT = \frac{\sum \Delta t_{verify}}{n}$ | ms | Minimize |
| 10 | Authentication Latency (AL) | $AL=T_{ch}+T_{prove}+T_{verify}$ | ms | Minimize |
| 11 | Token Size (TS) | $TS=\text{len}(\text{token})$ | Bytes | Minimize |
| 12 | Security Capability (SC) | $SC \in \{0,1\}$ | Boolean | Maximize |

### 2. Experimental Configuration

| Parameter | Configuration |
|---|---|
| Processor | Intel Core i7-9750H |
| RAM | 31.9 GB |
| Runtime Environment | Node.js 24.18.0 |
| Blockchain Framework | Hyperledger Fabric 2.5 |
| Database | CouchDB 3.4.2 |
| Distributed Storage | IPFS 0.43 |
| Authorized Readers | 1–32 |
| EHR Payload Size | 1–1,024 KB |
| Policy Attributes | 1–10 |
| Aggregated Signatures | 10–10,000 |
| Experimental Repetitions | 11 |
| Statistical Reporting | Median and 95th Percentile |

### 3. Encryption Performance Comparison

| Evaluation Metric | MA-ABE | Hybrid PKI | Best Performer |
|---|---:|---:|---|
| Encryption Time (1 Reader) | ~97–100 ms | **0.407 ms** | Hybrid PKI |
| Encryption Time (32 Readers) | ~97–100 ms | **9.658 ms** | Hybrid PKI |
| Header Size (1 Reader) | 3,239 B | **301 B** | Hybrid PKI |
| Header Size (16 Readers) | **3,239 B** | 3,937 B | MA-ABE |
| Header Size (32 Readers) | **3,239 B** | 7,825 B | MA-ABE |
| Keys Re-wrapped (Adding a Reader to 32) | **0** | 33 | MA-ABE |
| Header Size Growth with Readership | **Constant** | Linear | MA-ABE |

> MA-ABE encryption times represent the approximate range across all tested reader counts.

### 4. Authentication Performance Comparison

| Evaluation Metric | ABSA | PKI-ECDSA |
|---|---:|---:|
| Authentication Token Size (10 Credentials) | **63 B** | 2,341 B |
| Verification Time (10–10,000 Signatures) | 53.16–73.77 ms | N/R |
| Pairing Operations | 2 | N/A |
| Aggregate Signature Size | 48 B | N/A |

### 5. Key Experimental Findings

| Performance Indicator | Result |
|---|---|
| MA-ABE Encryption Latency | 97–100 ms |
| Constant MA-ABE Header Size | 3,239 Bytes |
| First Reported Storage Crossover | 16 Readers |
| Header Size Reduction at 32 Readers | **58.61%** |
| Authentication Token Size Reduction | **97.31%** |
| Key Re-wrapping Reduction | **100%** |
| ABSA Verification Time | 53.16–73.77 ms |
| ABSA Pairing Operations | 2 |
| Maximum Signatures Evaluated | 10,000 |

### 6. Comparative Analysis

| Cryptographic Technique | Primary Advantage | Recommended Application |
|---|---|---|
| MA-ABE | Constant header size and zero key re-wrapping | Dynamic clinical access |
| Hybrid PKI | Low encryption latency | Small and fixed reader groups |
| Shared AES | Simple symmetric encryption | Shared-key environments |
| ABSA | Compact authentication tokens | Scalable authentication |
| Homomorphic Encryption | Privacy-preserving computation | Private healthcare analytics |

### 7. Conclusion

The experimental results demonstrate that MA-ABE provides significant storage and key-management advantages for dynamic healthcare environments. Hybrid PKI achieves lower encryption latency across the tested reader counts, while ABSA provides compact authentication tokens and near-constant verification performance across large signature workloads.

---

**Notes**

- **N/R** — Numerical result not reported in the presentation.
- **N/A** — Not applicable.
- Percentage reductions are calculated from the reported experimental results.
- Lower execution time and storage consumption indicate better resource efficiency.




## Layout

| Path | What it is |
| --- | --- |
| [ehr-system/](ehr-system/) | The project: chaincode, crypto library, REST API, frontend |
| [test-network/](test-network/) | The Fabric network, unmodified from fabric-samples |

## Docker

Everything except the IPFS daemon runs in containers. Follow these in order, from **Git
Bash** on Windows (not PowerShell or CMD — the Fabric scripts are bash).

### Step 0 — Prerequisites

| Needed | Check it with | If missing |
| --- | --- | --- |
| Docker Desktop, Linux containers | `docker info --format "{{.OSType}}"` → `linux` | install Docker Desktop and start it |
| `jq` | `jq --version` | `winget install jqlang.jq`, or drop `jq.exe` into `bin/` |
| IPFS (Kubo) daemon running | `curl -X POST http://127.0.0.1:5001/api/v0/version` | start IPFS Desktop, or `ipfs daemon` |

Node.js is **not** required for this path — the API runs in a container and the peers build
the chaincode inside their own. You only need it to run the tests or benchmarks on the host.

### Step 1 — Fabric binaries and images (once)

```bash
cd /e/Blockchain/fabric-samples
curl -sSLO https://raw.githubusercontent.com/hyperledger/fabric/main/scripts/install-fabric.sh
bash install-fabric.sh docker binary
```

Pulls roughly 1.5 GB and creates `bin/` and `config/` (both gitignored). Verify:

```bash
ls bin/ && docker images | grep hyperledger
```

### Step 2 — Start the Fabric network

```bash
cd ehr-system
bash scripts/start-network.sh
```

This tears down anything running, clears stale certificate authority material, generates
crypto from the CAs, starts the orderer and peers, creates the `mychannel` channel and
deploys the `ehr` chaincode. Expect a few minutes; the first chaincode build pulls
`fabric-nodeenv`.

On Windows the script switches MSYS path translation on and off between steps — see
[ehr-system/README.md](ehr-system/README.md#windows-path-translation) for why. Do not add
`MSYS_NO_PATHCONV=1` yourself; a single blanket setting breaks one half or the other.

Check it worked:

```bash
docker ps --format '{{.Names}}'   # orderer, 2 peers, 3 CAs, couchdb0, couchdb1
```

### Step 3 — Build and start the API container

```bash
docker compose -f docker/compose.yaml --profile api up -d --build
```

Builds `ehr-system/api:1.0.0` and starts it with the application CouchDB. The API joins
the `fabric_test` network so it reaches the peers and CAs by container name.

Watch it come up:

```bash
docker compose -f docker/compose.yaml logs -f ehr-api
```

It is ready when the log lists the five attribute authorities and prints the listening
address. Then open **<http://localhost:3000>**.

### Step 4 — Confirm it is healthy

```bash
curl http://localhost:3000/api/system/health
```

All three of `fabric`, `ipfs` and `couchdb` should report reachable. `fabric` returns
`null` until the first user is registered, which is normal on a fresh install, not a fault.

### Step 5 — Load the sample records (optional)

```bash
npm install                       # needs Node on the host
npm run dataset:load
```

Registers every identity in `dataset/dataset.csv` and publishes the records. Without Node,
register users through the Registration tab in the browser instead.

### What ends up running

| Container | Image | Port |
| --- | --- | --- |
| `ehr-api` | `ehr-system/api:1.0.0` | 3000 |
| `ehr-couchdb` | `couchdb:3.4.2` | 6984 |
| `peer0.org1.example.com` | `hyperledger/fabric-peer` | 7051 |
| `peer0.org2.example.com` | `hyperledger/fabric-peer` | 9051 |
| `orderer.example.com` | `hyperledger/fabric-orderer` | 7050 |
| `ca_org1` / `ca_org2` / `ca_orderer` | `hyperledger/fabric-ca` | 7054 / 8054 / 9054 |
| `couchdb0` / `couchdb1` | `couchdb:3.4.2` | 5984 / 7984 |
| `dev-peer0.*-ehr_1.0-*` | built by the peers | — |

Networks `fabric_test` and `ehr_system`; volumes `ehr-system_ehr_wallet` (enrolled
identities), `ehr-system_ehr_couchdb_data`, `ehr-system_ehr_results`.

CouchDB is `admin` / `adminpw` at <http://localhost:6984/_utils>. IPFS has **no
authentication at all**, which is why the API proxies it server-side and why ports 5001 and
8080 must stay bound to localhost.

### Everyday commands

```bash
docker compose -f docker/compose.yaml logs -f ehr-api          # follow the API
docker compose -f docker/compose.yaml --profile api restart    # restart it
docker compose -f docker/compose.yaml --profile api up -d --build   # rebuild after a change
docker compose -f docker/compose.yaml up -d                    # CouchDB only, API on host
bash scripts/start-network.sh down                             # stop everything
```

`start-network.sh down` stops the containers but keeps the volumes. To wipe the enrolled
identities and application data as well:

```bash
docker volume rm ehr-system_ehr_wallet ehr-system_ehr_couchdb_data ehr-system_ehr_results
```

### Building and running by hand

Without compose, from `ehr-system/` — this is what compose does, spelled out:

```bash
docker build -f docker/Dockerfile -t ehr-system/api:1.0.0 .

docker run -d --name ehr-api \
  --network fabric_test \
  -p 3000:3000 \
  -e COUCHDB_URL=http://admin:adminpw@host.docker.internal:6984 \
  -e ORG1_PEER_ENDPOINT=peer0.org1.example.com:7051 \
  -e ORG2_PEER_ENDPOINT=peer0.org2.example.com:9051 \
  -e ORG1_CA_URL=https://ca_org1:7054 \
  -e ORG2_CA_URL=https://ca_org2:8054 \
  -e ORGANIZATIONS_PATH=/fabric/organizations \
  -e IPFS_API_URL=http://host.docker.internal:5001/api/v0 \
  -e IPFS_GATEWAY_URL=http://127.0.0.1:8080/ipfs \
  --add-host host.docker.internal:host-gateway \
  -v "$(pwd)/../test-network/organizations:/fabric/organizations:ro" \
  -v ehr_wallet:/app/wallet \
  ehr-system/api:1.0.0
```

Three details there are not optional:

- **`ORG1_CA_URL` / `ORG2_CA_URL`** — the generated connection profile hard-codes
  `https://localhost:7054`, and inside a container `localhost` is the container itself.
- **`IPFS_GATEWAY_URL` stays `127.0.0.1`** while `IPFS_API_URL` uses
  `host.docker.internal`. The API URL is dialled by the container; the gateway URL is a
  link rendered into the page and opened by the browser on the host.
- **`COUCHDB_URL` uses `host.docker.internal`** here because this container joins only
  `fabric_test`, not the `ehr_system` network compose puts them both on.

The wallet volume holds the enrolled X.509 identities. Starting with an empty one against
an existing CouchDB used to strand every registered user; the API now notices and
re-enrols them from the CA on first use, so a wiped wallet recovers by itself. Mount the
compose volume (`-v ehr-system_ehr_wallet:/app/wallet`) to reuse the existing identities
instead.

### When it will not start

| Symptom | Cause |
| --- | --- |
| `network fabric_test not found` | Step 2 has not run; the Fabric network creates that network |
| API exits immediately | application CouchDB is down — `docker compose -f docker/compose.yaml up -d` |
| `No connection profile at .../connection-org2.json` | network is not up, or was started without `-ca` |
| Peers never start, `mkdir C:\Program Files\Git\var` | MSYS translated the container-internal `/var/run/docker.sock`; let `start-network.sh` manage the setting |
| CA exits with `Failed to find private key for certificate` | stale material from a half-failed run; `start-network.sh` clears it |
| IPFS calls time out | the Kubo daemon is not running on the host |
| `No enrolled identity for 'x'` | the wallet volume and CouchDB have drifted apart; the API re-enrols on the next request, so retry once |

## Endpoints

Base URL <http://localhost:3000>. The links below are live once the stack is up; the ones
marked POST need a body, so they are listed rather than linked.

### Open in a browser

| Link | What it shows |
| --- | --- |
| <http://localhost:3000> | The application — six tabs |
| <http://localhost:3000/api/system/health> | Fabric, IPFS and CouchDB reachability |
| <http://localhost:3000/api/system/attributes> | The attribute catalogue and roles |
| <http://localhost:3000/api/system/authorities> | The five authorities and their published parameters |
| <http://localhost:3000/api/auth/users> | Everyone registered |
| <http://localhost:3000/api/records> | Every published record, with CIDs |
| <http://localhost:3000/api/audit/summary> | Counts: users, records, granted, denied |
| <http://localhost:3000/api/audit/all> | The full on-chain access log |
| <http://localhost:3000/api/audit/denied> | Refused access only — where an audit starts |
| <http://localhost:3000/api/bench/runs> | Previous benchmark runs |
| <http://localhost:3000/data/absa-verification.csv> | A measured dataset |
| <http://localhost:3000/data/paper/fig20-verification-comparison.csv> | A transcribed paper figure |

Other services:

| Link | Credentials |
| --- | --- |
| <http://localhost:6984/_utils> | Application CouchDB — `admin` / `adminpw` |
| <http://localhost:5984/_utils> · <http://localhost:7984/_utils> | Peer world state, org1 / org2 — `admin` / `adminpw` |
| <http://localhost:5001/webui> | IPFS Web UI — no authentication |
| `http://localhost:8080/ipfs/<CID>` | IPFS gateway — no authentication |

### System

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/system/health` | per-component reachability; 503 if IPFS or CouchDB is down |
| GET | `/api/system/attributes` | attribute catalogue, roles, authorities |
| GET | `/api/system/authorities` | live authority parameters and ABSA master public keys |

### Registration and authentication

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/auth/register` | CA enrolment, MA-ABE and ABSA key issuance, on-chain `RegisterUser` |
| GET | `/api/auth/users` | registered users, from the application index |
| GET | `/api/auth/users/:userId` | the on-chain record, which is the authoritative one |
| GET | `/api/auth/users/:userId/keys` | that user's key bundle (custodial deployment only) |
| POST | `/api/auth/challenge` | mint a nonce bound to one action on one resource |
| POST | `/api/auth/sign` | stands in for the wallet: sign per attribute, aggregate |
| POST | `/api/auth/verify` | verify the aggregate, record the attempt, issue a session |
| POST | `/api/auth/logout` | end a session |

### Records

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/records` | seal with MA-ABE + AES-GCM, add to IPFS, commit the CID |
| GET | `/api/records?patientId=&as=` | list, optionally filtered by patient |
| GET | `/api/records/:recordId?as=` | one record's on-chain entry |
| GET | `/api/records/:recordId/history` | every ledger version, from block history |
| POST | `/api/records/:recordId/decrypt` | verify ABSA, check the envelope hash, MA-ABE decrypt |
| GET | `/api/records/:recordId/download/:token` | the decrypted bytes; `?inline=1` for the preview |
| POST | `/api/records/:recordId/grant` · `/revoke` | the patient's explicit consent |

### Homomorphic computation

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/compute/keys` | generate a Paillier key pair |
| GET | `/api/compute/keys/:userId` | the public half only |
| POST | `/api/compute/datasets` | encrypt readings; only ciphertexts are stored |
| GET | `/api/compute/datasets?userId=` | list datasets |
| POST | `/api/compute/run` | sum, mean or weighted sum over ciphertext |
| POST | `/api/compute/reveal` | the only step that uses the private key |

### Audit

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/audit/summary` | counts for the dashboard |
| GET | `/api/audit/all` · `/denied` | every access attempt, or refusals only |
| GET | `/api/audit/record/:recordId` | who touched one record |
| GET | `/api/audit/user/:userId` | what one user did |
| GET | `/api/audit/auth/:userId` | authentication events for one user |
| POST | `/api/audit/query` | any CouchDB selector, for ad-hoc evaluation queries |

### Benchmarks and data

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/bench` | which suites exist |
| POST | `/api/bench/:suite` | run `absa`, `maabe`, `envelope`, `paillier`, `ipfs` or `fabric` |
| GET | `/api/bench/runs` · `/runs/:runId` | previous runs |
| GET | `/api/bench/runs/:runId/csv` | one run as CSV |
| GET | `/data/*.csv` | measured datasets |
| GET | `/data/paper/*.csv` | the source paper's figures, transcribed |

### A worked example

Decryption is three calls, because in a non-custodial deployment the middle one happens on
the user's own device:

```bash
# 1. a challenge bound to this action and this record
curl -s -X POST http://localhost:3000/api/auth/challenge \
  -H 'content-type: application/json' \
  -d '{"userId":"dr.hart","action":"DECRYPT","resource":"rec-03-generated-image-august-20-20"}'

# 2. the wallet signs once per attribute and aggregates to 48 bytes
curl -s -X POST http://localhost:3000/api/auth/sign \
  -H 'content-type: application/json' \
  -d '{"userId":"dr.hart","nonce":"<nonce>","attributes":["role:cardiologist@HOSP","dept:cardiology@HOSP"]}'

# 3. verify, then MA-ABE decrypt; returns a download handle
curl -s -X POST http://localhost:3000/api/records/rec-03-generated-image-august-20-20/decrypt \
  -H 'content-type: application/json' \
  -d '{"userId":"dr.hart","nonce":"<nonce>","aggregateSignature":"<sig>","attributes":["role:cardiologist@HOSP","dept:cardiology@HOSP"]}'
```

`scripts/demo.js` runs that whole flow, including the denied case.

## Running the API on the host instead

```bash
cd ehr-system
docker compose -f docker/compose.yaml up -d    # CouchDB only
npm install && npm run init && npm start
```












## User Interface

<table>
  <tr>
    <td><img src="images/ui-1.png" width="100%"></td>
    <td><img src="images/ui-2.PNG" width="100%"></td>
  </tr>
  <tr>
    <td><img src="images/ui-3.png" width="100%"></td>
    <td><img src="images/ui-4.PNG" width="100%"></td>
  </tr>
</table>

`test-network/` is taken from [hyperledger/fabric-samples](https://github.com/hyperledger/fabric-samples)
and remains under the Apache 2.0 licence in [LICENSE](LICENSE).
