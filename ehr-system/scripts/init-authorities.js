/*
 * Create the attribute authorities and print what they published.
 *
 * The server does this on startup too; running it separately is useful to confirm CouchDB
 * is reachable before starting anything else, and to see the key material that was
 * generated. Re-running is safe: existing authorities are loaded, not replaced, because
 * regenerating them would make every record already on IPFS undecryptable.
 */

import * as authorities from '../api/src/services/authorities.js';
import * as couch from '../api/src/storage/couch.js';
import { config } from '../api/src/config.js';

async function main() {
    const health = await couch.status();
    if (!health.online) {
        console.error(`CouchDB is not reachable at ${health.url}: ${health.error}`);
        console.error('Start it with:  docker compose -f docker/compose.yaml up -d');
        process.exit(1);
    }
    console.log(`CouchDB ${health.version} at ${health.url}`);

    const before = Date.now();
    await authorities.load();
    const described = await authorities.describe();

    console.log(`\nAttribute authorities (${Date.now() - before} ms):\n`);
    for (const authority of described) {
        console.log(`  ${authority.authority}  ${authority.label}`);
        console.log(`    ${authority.description}`);
        console.log(`    ABSA master public key  ${authority.absaPublicKey.slice(0, 32)}...`);
        console.log(`    MA-ABE attributes (${authority.attributes.length}):`);
        for (const attribute of authority.attributes) {
            console.log(`      ${attribute}`);
        }
        console.log('');
    }

    console.log(`Databases in use: ${Object.values(config.couch.databases).join(', ')}`);
    console.log('Ready. Start the API with:  npm start');
}

main().catch((error) => {
    console.error(error);
    process.exit(1);
});
