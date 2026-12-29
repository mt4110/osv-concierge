# The local Node base is bound by image ID at build time.
FROM node:22-bookworm-slim AS dependencies
USER 1000:1000
WORKDIR /home/node
ENV HOME=/home/node
COPY vendor/npm/ /cache/
COPY package.json package-lock.json ./
RUN for pkg in /cache/*.tgz; do npm cache add --offline --ignore-scripts "$pkg" || exit 1; done
RUN npm ci --offline --ignore-scripts --no-audit --no-fund

FROM node:22-bookworm-slim
WORKDIR /app
COPY --from=dependencies /home/node/node_modules ./node_modules
COPY package.json package-lock.json test.cjs ./
USER node
# This fixture prints a version and exits. There is no service to poll.
HEALTHCHECK NONE
CMD ["npm", "start", "--offline", "--ignore-scripts"]
