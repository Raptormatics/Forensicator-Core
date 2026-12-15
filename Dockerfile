# Forensicator Core — container image.
#
# Only needed for the Docker/docker-compose path (see README.md and
# docker-compose.yml) — a from-scratch Linux box should use
# deploy/provision.sh + deploy/first-boot.sh directly instead, which also
# sets up systemd units, the update mechanism's sudoers rule, etc. Docker
# is specifically for "I don't want to provision a whole machine" —
# Windows and macOS users via Docker Desktop, or anyone who'd rather run
# this alongside other containerized services.
#
# Multi-stage: deps are installed once and reused by the build stage.
# The runtime image does still carry devDependencies and the TypeScript
# source tree (unlike a typical Next.js image) — worker.ts and
# seed-org.ts run via `tsx` at container start rather than being compiled
# into .next, so they need the real source present at runtime, not just
# build time.

FROM node:26-slim AS deps
WORKDIR /app
# Refuse to build on a stale cached base image below the minimum Node.js
# security release (deploy/ensure-node.sh's MIN_NODE_VERSION — keep both
# in sync). `docker compose build --pull` fetches the current node:26-slim.
RUN node -e 'const [a,b,c]=process.versions.node.split(".").map(Number);if(a!==26||b<12||(b===12&&c<1)){console.error("Node.js "+process.version+" is below 26.12.1 (CVE-2026-111497) - rebuild with --pull");process.exit(1)}'
COPY package.json package-lock.json ./
RUN npm ci

FROM node:26-slim AS builder
WORKDIR /app
# node:26-slim ships OpenSSL 3.x but not the `openssl` CLI itself — Prisma's
# engine-selection heuristic at `prisma generate` time can't query it to
# detect the real version, so it silently guesses "openssl-1.1.x" and
# generates a client bound to the wrong engine binary. That mismatch is
# invisible here (generate succeeds regardless) and only surfaces later,
# at runtime, as an opaque "Schema engine error:" when migrate/the query
# engine actually tries to run — see the runner stage below for the half
# that matters more. Installed in both: generate needs to detect it
# correctly, and whatever generate picks has to actually be present at
# runtime too.
RUN apt-get update -y && apt-get install -y openssl && rm -rf /var/lib/apt/lists/*
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# NEXT_PUBLIC_* vars are inlined into the client bundle at build time, not
# read at runtime — same reasoning as deploy/provision.sh's own build step.
ENV NEXT_PUBLIC_DEPLOYMENT_MODE=appliance
# Lets the Settings -> Updates UI and its API routes tell "genuinely
# unconfigured" apart from "structurally impossible here" (no sudo/systemd
# in this container) and explain the difference instead of a misleading
# generic error — see src/lib/config/deployment.ts's isContainerized().
ENV NEXT_PUBLIC_DEPLOYMENT_CONTAINER=docker
# `prisma generate` parses the schema's datasource block, which requires
# DATABASE_URL to just be *present* — it never connects at generate time.
# The real one is supplied at container run time by docker-compose.yml;
# this placeholder only has to satisfy that parse step.
ENV DATABASE_URL="postgresql://user:pass@localhost:5432/db"
RUN npx prisma generate
RUN npm run build

FROM node:26-slim AS runner
WORKDIR /app
ENV NODE_ENV=production
# Server-side counterpart to the builder stage's NEXT_PUBLIC_ variant —
# this one's read at request time by the Updates API routes, not baked
# into the client bundle.
ENV DEPLOYMENT_CONTAINER=docker
# See the builder stage's comment — this is the half that actually bites:
# `prisma migrate deploy` (docker-entrypoint.sh, at container start) runs
# the schema engine for real here, not just generates types against it.
RUN apt-get update -y && apt-get install -y openssl && rm -rf /var/lib/apt/lists/*
RUN groupadd --system forensicator && useradd --system --gid forensicator --create-home forensicator

COPY --from=builder /app/public ./public
COPY --from=builder /app/.next ./.next
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/next.config.mjs ./next.config.mjs
COPY --from=builder /app/tsconfig.json ./tsconfig.json
# worker.ts and seed-org.ts run via `tsx` at container start, not compiled
# into .next — unlike the web app itself, they need the real source tree
# (and tsconfig.json above, for tsx to resolve @/* path aliases) present
# at runtime, not just build time.
COPY --from=builder /app/src ./src
COPY --from=builder /app/scripts ./scripts
COPY docker-entrypoint.sh ./docker-entrypoint.sh
RUN chmod +x ./docker-entrypoint.sh && mkdir -p reports-output && chown -R forensicator:forensicator /app \
    && mkdir -p /var/lib/forensicator/evidence-store && chown -R forensicator:forensicator /var/lib/forensicator

USER forensicator
EXPOSE 3000
ENTRYPOINT ["./docker-entrypoint.sh"]
# Overridden by docker-compose.yml's "workers" service to run the worker
# process instead — same split as the two systemd units
# (forensicator.service / forensicator-workers.service), for the same
# reason: one can restart without affecting the other.
CMD ["web"]
