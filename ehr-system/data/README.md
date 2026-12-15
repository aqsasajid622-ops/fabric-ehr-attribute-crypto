# Evaluation datasets

Tidy CSV: one row per value of the independent variable, the first column that variable,
every other numeric column a series. Load any of these in the **Results** tab, or drop in
your own file in the same shape.

Regenerate them with:

```bash
npm run dataset                                          # defaults
node scripts/make-dataset.js --max-signers 40 --iterations 10
```

Timings depend on the machine, so numbers will not match between runs on different
hardware. Take them on the host rather than inside the container: Docker Desktop's VM adds
enough overhead on Windows to change the absolute figures several times over, though the
shapes hold either way.

## Measured on this system

| File | What it varies | What it shows |
| --- | --- | --- |
| `absa-verification.csv` | signatures aggregated, 1–20 | `verify_ms` flat, `sign_ms` linear, signature constant at 48 bytes |
| `maabe-policy-cost.csv` | attributes in an all-AND policy | encryption and decryption both linear in policy size |
| `envelope-payload-cost.csv` | record size, 1 KB – 4 MB | seal/open near flat while the envelope grows: the case for KEM/DEM |
| `paillier-keygen.csv` | modulus bits, 256–3072 | steep growth in key generation cost |
| `paillier-operations.csv` | encrypted readings, 1–128 | per-operation cost flat, homomorphic sum cheap and linear |

`absa-verification.csv` is the headline. Verification is two pairings whatever the signer
count, so its slope should sit near zero while signing climbs linearly — the cost that
aggregation moves off the verifier. The Results tab calls a series *constant* when the
fitted line predicts under 15% change across the range, which is below the run-to-run noise
in these measurements.

## Not measured here

`paper-reference-verification.csv` transcribes published figures from Guo et al., *A Hybrid
Blockchain-Edge Architecture for Electronic Health Record Management with Attribute-based
Cryptographic Mechanisms*, Fig. 20, for shape comparison only. The non-ABSA series there
are read off a log-scale plot and are approximate. It is kept in a separate file so cited
numbers can never end up in the same column as measured ones by accident.
