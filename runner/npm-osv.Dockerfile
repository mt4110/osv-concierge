# The CLI uses the resulting local image ID. Build without a project context.
FROM ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde AS scanner
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
COPY --from=scanner /osv-scanner /usr/local/bin/osv-scanner
USER 10001:10001
# Short-lived offline test job. The runner checks exit status and enforces a timeout.
HEALTHCHECK NONE
RUN osv-scanner --version && node --version && npm --version && /usr/bin/timeout --version
