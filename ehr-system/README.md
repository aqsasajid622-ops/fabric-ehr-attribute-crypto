# EHR system

Attribute-based encryption, off-chain storage and an on-chain audit trail for electronic
health records, built on Hyperledger Fabric.

- **MA-ABE** encrypts each record under an access policy, so decryption rights follow
  attributes rather than identities, and no single authority can issue every attribute.
- **IPFS** holds the encrypted envelopes. The ledger holds only the CID, the policy and a
  SHA-256 of the stored bytes.
- **ABSA** authenticates access requests. Any number of attribute signatures aggregate
  into one 48-byte group element that verifies with exactly two pairings.
- **Paillier** allows totals and averages to be computed over encrypted readings without
  decrypting them.
- **Hyperledger Fabric** records every authentication event and every access attempt,
  including the refusals.

## Contents

| Path | What it is |
| --- | --- |
| [chaincode/](chaincode/) | The Fabric contract: users, records, consent, access log |
| [crypto/](crypto/) | MA-ABE, ABSA, Paillier and the hybrid envelope, in pure JavaScript |
| [api/](api/) | Express REST API linking the frontend to Fabric, IPFS and CouchDB |
| [frontend/](frontend/) | Six-tab UI, plain HTML/CSS/JS, no build step |
| [scripts/](scripts/) | Network startup, contract deployment, benchmarks, end-to-end demo |
| [docker/](docker/) | The API image and the application CouchDB |

## A note on the cryptography

The design this implements uses OpenABE for MA-ABE and Hyperledger Ursa for ABSA. Neither
has a usable Node.js binding — OpenABE is C++, Ursa is Rust and archived — so for a
JavaScript project the schemes had to be **rebuilt rather than wrapped**. They are real
constructions over a real pairing-friendly curve, not stubs:

| Scheme | What is implemented | Built on |
| --- | --- | --- |
| MA-ABE | Lewko–Waters decentralised CP-ABE, LSSS over a monotone boolean formula, user keys bound to a global identity for collusion resistance | BLS12-381 pairings, `@noble/curves` |
| ABSA | Attribute signing keys derived by an authority PRF, certified at issuance; BLS multi-signature aggregation over a shared challenge | BLS12-381, `@noble/curves` |
| HE | Paillier, 2048-bit, additively homomorphic with fixed-point encoding | `paillier-bigint` |
| Bulk | AES-256-GCM, keyed by the MA-ABE encapsulated secret, header bound as AAD | Node `crypto` |

**Why ABSA verification is constant.** Every signer signs the *same* challenge, so
aggregation collapses to a single pairing equation:

```
e(SIG, g2) == e(H1(challenge), PK)      SIG = Σ sig_i    PK = Σ pk_i
```

Two pairings, whether one attribute was aggregated or fifty. Only the public-key summation
grows with the signer count, and a curve addition is around three orders of magnitude
cheaper than a pairing. Run the `absa` benchmark to see the verification line stay flat
while the signing line climbs — that trade is the point of aggregating.

The usual rogue-key caveat on same-message aggregation does not apply: attribute public
keys are not supplied by the requester. They are issued by an authority, certified with a
BLS signature over `(user, attribute, key)`, and written to the ledger at registration, so
the verifier reads them from the chain.

**What is simplified.** Key material is held server-side (a *custodial* deployment) so the
system is self-contained and demonstrable. `POST /api/auth/sign` stands in for the user's
wallet. In a fielded system the MA-ABE and ABSA secrets stay on the user's own device and
only signatures and ciphertexts cross the wire; the challenge/sign/verify split in the API
is where that boundary would fall. Everything else — the schemes, the pairings, the
policies, the ledger — is real.

## Requirements

| | | |
| --- | --- | --- |
| Docker Desktop | Linux containers | runs Fabric, the API image and the application CouchDB |
| jq | any | `winget install jqlang.jq` — `deployCC.sh` needs it |
| Node.js | 20 or newer | `winget install OpenJS.NodeJS.LTS` — only to run the API, tests or benchmarks on the host; not needed for the Docker path |
| IPFS Kubo | daemon on 127.0.0.1:5001 | IPFS Desktop, or `ipfs daemon` |
| Fabric binaries | `bin/` and `config/` in the parent directory | `install-fabric.sh docker binary` |

On Windows, run the shell scripts from **Git Bash** with `MSYS_NO_PATHCONV=1`;
`scripts/start-network.sh` sets it for you. If `network.sh` misbehaves under MINGW64, the
documented fallback is to run the whole project inside WSL2 Ubuntu, with
`IPFS_API_URL` pointed at the Windows host IP rather than `127.0.0.1`.

## Running it

```bash
# 1. Fabric binaries and images, once, from the repository root
curl -sSLO https://raw.githubusercontent.com/hyperledger/fabric/main/scripts/install-fabric.sh
bash install-fabric.sh docker binary

# 2. Network with CAs and CouchDB, the application CouchDB, and the contract
cd ehr-system
bash scripts/start-network.sh
```

That leaves the ledger running with the `ehr` contract committed. Then start the API
**either** in Docker **or** on the host — both serve the same UI on port 3000.

### Everything in Docker

```bash
# build the image and start the API container
docker compose -f docker/compose.yaml --profile api up -d --build

# follow the logs
docker compose -f docker/compose.yaml logs -f ehr-api

# stop and remove the containers
docker compose -f docker/compose.yaml --profile api down
```

The same three, wrapped as npm scripts:

```bash
npm run docker                 # build the image and start the API container
npm run docker:logs            # follow it
npm run docker:down            # stop it
npm run db                     # the application CouchDB on its own
```

**Building and running the image by hand**, without compose — useful for debugging, and it
shows exactly what compose is passing in. Run it from `ehr-system/`:

```bash
# build (the build context is ehr-system/, the Dockerfile lives in docker/)
docker build -f docker/Dockerfile -t ehr-system/api:1.0.0 .

# run
docker run -d --name ehr-api \
  --network fabric_test \
  -p 3000:3000 \
  -e COUCHDB_URL=http://admin:adminpw@ehr-couchdb:5984 \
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

# check it
docker logs -f ehr-api
curl http://localhost:3000/api/system/health
```

Started this way the container is on `fabric_test` only, so it also needs the application
CouchDB attached to that network, or point `COUCHDB_URL` at `host.docker.internal:6984`
instead. Compose handles both networks for you, which is why it is the shorter path.

The container joins `fabric_test`, the network `test-network` creates, and reaches the
peers and CAs by container name. Two details make that work, both set in
[docker/compose.yaml](docker/compose.yaml):

- The generated connection profile hard-codes `https://localhost:7054` for the CA, which
  inside a container points at the container itself, so `ORG1_CA_URL` / `ORG2_CA_URL`
  override it with `ca_org1` / `ca_org2`.
- IPFS stays on the host. The daemon is reached at `host.docker.internal:5001`, while the
  gateway link the UI renders stays `127.0.0.1:8080` — that link is opened by the browser
  on the host, not by anything inside the container.

Enrolled identities live in the `ehr_wallet` volume, so they survive a rebuild.

### On the host

```bash
npm run db                     # the application CouchDB only
npm install
npm run init                   # create the attribute authorities
npm start                      # http://localhost:3000
```

Either way, drive the whole flow from the command line to check it:

```bash
npm run demo                   # registers users, publishes, decrypts, denies, computes, audits
```

To tear everything down: `npm run network:down`.

### Redeploying the contract

After editing anything under `chaincode/`:

```bash
npm run deploy                 # reads the committed sequence and raises it automatically
npm run deploy 1.2 3           # or set version and sequence explicitly
```

Fabric refuses the same sequence number twice, so the script reads what is committed on
the channel and refuses to go backwards rather than failing halfway through.

### Ports

| Port | Service |
| --- | --- |
| 3000 | API and UI |
| 5001 / 8080 | IPFS Kubo RPC / gateway |
| 5984 / 7984 | Peer state CouchDB (org1 / org2), Fauxton at `/_utils` |
| 6984 | Application CouchDB |
| 7051 / 9051 | peer0.org1 / peer0.org2 |
| 7054 / 8054 | Fabric CA org1 / org2 |

## The interface

1. **Registration** — enrols an X.509 identity with the organisation's Fabric CA, issues
   MA-ABE and ABSA keys from each owning authority, and publishes attributes and ABSA
   public keys on the ledger.
2. **Encryption** — build a policy from attribute chips, seal the record, publish to IPFS,
   commit the CID on-chain. The patient's ownership attribute is always an alternative, so
   a policy can never lock a patient out of their own record.
3. **Decryption** — challenge, sign-and-aggregate, verify-and-decrypt, shown as three
   separate steps because they fail for different reasons. A granted request previews the
   record and offers it as a download; see below.
4. **HE Compute** — generate Paillier keys, encrypt readings, aggregate on ciphertext,
   reveal one value.
5. **Audit Log** — access attempts and authentication events read from the ledger through
   CouchDB rich queries in the chaincode.
6. **Results** — run a benchmark suite, or drop in a CSV. Either way the same analysis
   runs: summary statistics per series, a least-squares slope with R², and a verdict on
   whether each series is flat or tracks the independent variable. The chart is drawn from
   the loaded file, never from anything hard-coded.

### Datasets

`npm run dataset` writes tidy CSVs to [data/](data/) — one row per value of the independent
variable, first column that variable, every other numeric column a series. Load one from
the Results tab, or drop in your own file in the same shape.

`data/absa-verification.csv` is the one to look at first. On this machine it gives:

| Series | Mean | Slope | R² | Verdict |
| --- | --- | --- | --- | --- |
| `sign_ms` | 45.2 ms | +4.54 /signature | 0.96 | grows, +191% across 1–20 |
| `aggregate_ms` | 7.8 ms | +0.69 /signature | 0.97 | grows, +168% |
| `verify_ms` | 17.5 ms | −0.08 /signature | 0.06 | **constant** |
| `signature_bytes` | 48 | 0 | 1.00 | **constant** |

A near-zero slope with R² of 0.06 is the point: there is no trend to fit, because
verification is two pairings whether one signature was aggregated or twenty. See
[data/README.md](data/README.md) for what each file measures.

### The paper's figures

`npm run figures` writes all eleven figures from the source paper to `data/paper/`, and the
Results tab has a chip for each. They redraw through exactly the same code path as a file
you upload — categorical figures such as Fig 10 and Fig 15 come out as grouped bars, and
`Auto | Line | Bar` overrides the choice.

**None of these are measured here.** Every file says so in its own header, names the
citation, and marks which values are exact (quoted in the paper's prose) versus read off a
plot. They live under `data/paper/` rather than `data/` so a cited number can never end up
in the same column as a measured one.

### Loading real records

`dataset/images/` holds the source files; `dataset/dataset.csv` is the manifest built from
them, one row per record with the patient, the uploading clinician and the access policy.

```bash
npm run dataset:csv                       # rebuild the manifest from dataset/images
npm run dataset:load -- --dry-run         # show what would happen
npm run dataset:load                      # register the identities, publish the records
npm run dataset:load -- --max-mb 512      # include the files over the 64 MB default cap
```

The loader registers every distinct `patient_id` and `uploaded_by` in the manifest as a
real identity — Fabric CA enrolment, MA-ABE and ABSA key issuance, on-chain `RegisterUser` —
before publishing anything, and it goes through the same API the UI does rather than
writing to CouchDB behind its back. Re-running is safe: existing users and records are
skipped, so a partial run can just be repeated.

## Downloading a decrypted record

A successful decryption returns a short-lived handle rather than the bytes themselves:

```
POST /api/records/:id/decrypt   ->  { download: { url, filename, contentType, bytes, ttlMs } }
GET  /api/records/:id/download/:token          attachment, with the original filename
GET  /api/records/:id/download/:token?inline=1 inline, used by the preview
```

Base64 in the JSON body would inflate a 5 MB scan to nearly 7 MB and hold it twice in
memory for no benefit, so the plaintext stays server-side under a random token for five
minutes and the page fetches it as an ordinary binary response. Images and video preview
in place; everything else gets a download button.

The token *is* the authorisation. It is only ever issued after ABSA verification and MA-ABE
decryption have both passed, it is bound to the record it was minted for, and it expires on
its own. Responses are `no-store`, and the cache is in memory, so a restart drops every
decrypted byte. The access is already on the ledger from the decryption that minted the
token, so downloading does not write a second audit entry — one clinical action, one event.

This is the one-time URL from the architecture, with one honest difference: a token
survives repeated fetches inside its window rather than dying on first use, because the
page previews an image and then downloads it with the same handle. The window bounds it,
not the use count.

## Attributes and policies

Attributes are written `name@AUTHORITY`. The suffix decides which authority issues the key.

```
owner:patient.7f3a@PAT OR (role:cardiologist@HOSP AND dept:cardiology@HOSP)
```

Five authorities ship in the catalogue: `HOSP` (clinicians), `LAB` (laboratory), `GOV`
(emergency and regulatory), `INS` (insurers) and `PAT` (patients). `PAT` also mints an
`owner:<patientId>@PAT` attribute per patient at registration.

Policies accept `AND`, `OR`, `&&`, `||` and parentheses. `AND` binds tighter than `OR`.

## Chaincode

Deployed as `ehr` on `mychannel`. Every document carries a `docType`, so the channel must
run with CouchDB as the state database for the rich queries to work.

| Key | Holds |
| --- | --- |
| `user:<id>` | role, MSP, attributes, ABSA public keys, certificate id |
| `record:<id>` | patient, CID, policy, envelope hash, metadata |
| `access:<record>:<tx>` | requester, action, granted, reason, aggregate signature, verify time |
| `auth:<user>:<tx>` | authentication event, outcome, signer count |
| `consent:<record>:<grantee>` | the patient's explicit grant, separate from the policy |

Nothing confidential is on-chain: no plaintext, no AES key, no MA-ABE or Paillier secret.

Timestamps come from `getTxTimestamp()` and JSON is serialised with sorted keys, so every
endorsing peer produces identical bytes.

## Testing and benchmarks

```bash
npm test                       # crypto unit tests, no network needed
npm run dataset                # regenerate data/*.csv for the Results tab
npm run bench                  # ABSA, MA-ABE, envelope, Paillier -> results/*.csv
node scripts/benchmark.js --everything    # adds the Fabric and IPFS suites
node scripts/benchmark.js absa --max-signers 40 --iterations 10
```

The tests assert the properties that matter, not just round trips: a tampered aggregate
fails to verify, a certificate cannot be reused for another user, an unsatisfying
attribute set cannot decrypt, two users cannot pool attributes to satisfy a policy neither
satisfies alone, a swapped policy header is caught by the GCM tag, and
`D(E(a) ⊕ E(b)) = a + b`.

Run benchmarks **on the host**, not in the container. Docker Desktop's VM adds enough
overhead on Windows to change the absolute figures by several times — the shapes hold
either way, but the numbers going into a report should come from `npm run bench`.

## Troubleshooting

### Windows path translation

Git Bash translates POSIX paths to Windows form when calling native binaries, and Fabric
needs that setting *both ways* at different steps. `scripts/start-network.sh` handles it;
this is what it is working around if you run `network.sh` by hand:

| Step | Setting | What breaks otherwise |
| --- | --- | --- |
| CA enrolment, `configtxgen`, `peer` | translation **on** | `fabric-ca-client` joins `/e/...` onto its own home and reports certificates missing at paths that plainly exist |
| `docker compose up` | `MSYS_NO_PATHCONV=1` | the container-internal `/var/run/docker.sock` bind becomes `C:\Program Files\Git\var` and the peers never start |

A run that half-failed also leaves a CA certificate whose private key is gone; the CA then
exits at startup with *Failed to find private key for certificate* and the symptom you see
much later is a connection refused. `start-network.sh` clears that material before starting.

### Troubleshooting

| Symptom | Cause |
| --- | --- |
| `jq command not found` | `winget install jqlang.jq`, or drop `jq.exe` in `fabric-samples/bin` |
| `No connection profile at .../connection-org2.json` | the network is not up, or was started without `-ca` |
| `Identity 'x' is already registered` then auth failure | a lost enrolment; the API now resets the secret and enrolment count automatically |
| `no such file or directory: connection-org1.json` | network was started without `-ca` |
| `getQueryResult` fails | network was started without `-s couchdb` |
| API exits on startup | application CouchDB is down: `npm run db` |
| `network fabric_test not found` | start the Fabric network before the API container |
| API container cannot reach the CA | `ORG1_CA_URL` / `ORG2_CA_URL` are not set; the profile's `localhost` is wrong in a container |
| IPFS calls time out | the Kubo daemon is not running; check `POST http://127.0.0.1:5001/api/v0/version` |
| First `deployCC` is slow | the peer pulls `fabric-nodeenv` to build the chaincode |
| Paths mangled in `network.sh` | run from Git Bash with `MSYS_NO_PATHCONV=1` |
