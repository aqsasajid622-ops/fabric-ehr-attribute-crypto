# EHR API image.
#
# Build context is ehr-system/ (see docker/compose.yaml), not this directory, because the
# image needs the workspace root package.json plus the crypto, api and frontend workspaces.
#
#   docker compose -f docker/compose.yaml --profile api up -d --build

FROM node:20-alpine AS deps

WORKDIR /app

# Manifests only, so a source edit does not invalidate the dependency layer.
COPY package.json ./
COPY crypto/package.json ./crypto/
COPY api/package.json ./api/

# No lockfile is committed, so this is `install` rather than `ci`. Dev dependencies are
# omitted: the image runs the server, it does not run the test suite.
RUN npm install --omit=dev --workspaces --include-workspace-root

# ---------------------------------------------------------------------------

FROM node:20-alpine

ENV NODE_ENV=production
WORKDIR /app

# curl for the compose healthcheck and for reaching the IPFS daemon during debugging.
RUN apk add --no-cache curl

# npm workspaces hoist every dependency to the root node_modules and leave a symlink at
# node_modules/@ehr/crypto pointing back at ./crypto, so this one directory is the lot.
# The symlink target is relative, and resolves once the crypto workspace is copied below.
COPY --from=deps /app/node_modules ./node_modules
COPY package.json ./
COPY crypto ./crypto
COPY api ./api
COPY frontend ./frontend
COPY scripts ./scripts
# The generated evaluation datasets, served read-only at /data for the Results tab.
COPY data ./data

# The wallet holds enrolled X.509 identities and results holds benchmark CSVs; both are
# mounted as volumes at run time so they survive a rebuild.
RUN mkdir -p /app/wallet /app/results && chown -R node:node /app/wallet /app/results

USER node

EXPOSE 3000

# Deliberately not /api/system/health: that reports 503 while the Fabric network is still
# starting, which is accurate but would make the container flap. This checks the process
# is serving, which is what a container healthcheck should mean.
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=4 \
    CMD curl -fsS http://127.0.0.1:3000/api/system/attributes > /dev/null || exit 1

CMD ["node", "api/src/server.js"]
