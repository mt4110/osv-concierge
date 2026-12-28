# The local Node base is bound by image ID at build time.
FROM node:22-bookworm-slim AS dependencies
WORKDIR /build
COPY vendor/npm/ /cache/
COPY package.json package-lock.json ./
RUN for pkg in /cache/*.tgz; do npm cache add --offline --ignore-scripts "$pkg" || exit 1; done
RUN npm ci --offline --ignore-scripts --no-audit --no-fund

FROM node:22-bookworm-slim
WORKDIR /app
COPY --from=dependencies /build/node_modules ./node_modules
COPY package.json package-lock.json test.cjs ./
USER node
CMD ["npm", "start", "--offline", "--ignore-scripts"]
