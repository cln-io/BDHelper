# Multi-stage Docker build for BitDefender Helper tool (bdhelper)
# Production-ready build with security hardening

# Build stage
FROM node:26-alpine AS builder

# Set working directory
WORKDIR /app

# Install build dependencies
RUN apk add --no-cache python3 make g++

# Copy package files
COPY package*.json ./

# Install all dependencies (including devDependencies for build)
RUN npm ci --verbose

# Copy source code
COPY . .

# Build provenance for the generated API spec (dist/openapi.json); declared after COPY so npm ci stays cached
ARG VERSION=
ARG GIT_SHA=
ARG BUILD_DATE=
ARG IMAGE_TAG=

# Build the application: tsc, then dist/openapi.json from the @swagger JSDoc blocks (stamped with the args above)
RUN npm run build

# Clean and install only production dependencies
RUN rm -rf node_modules && npm ci --omit=dev --verbose && npm cache clean --force

# Production stage
FROM node:26-alpine AS production

# Build provenance (set by the GitHub workflow; empty for local builds). VERSION = <major>.<minor>.<commit count>
ARG VERSION=
ARG GIT_SHA=
ARG BUILD_DATE=
ARG IMAGE_TAG=
ENV BDHELPER_VERSION=$VERSION \
    BDHELPER_GIT_SHA=$GIT_SHA \
    BDHELPER_BUILD_DATE=$BUILD_DATE \
    BDHELPER_IMAGE_TAG=$IMAGE_TAG

# Create non-root user for security
RUN addgroup -g 1001 -S nodejs && \
    adduser -S nodeuser -u 1001

# Set working directory
WORKDIR /app

# Copy built application from builder stage (dist/ also holds openapi.json and api-docs/assets: the
# Scalar / Swagger UI / Redoc bundles copied from devDependencies by npm run build)
COPY --from=builder --chown=nodeuser:nodejs /app/dist ./dist
# tsc does not copy the dashboard's static UI (index.html, app.js, style.css)
COPY --from=builder --chown=nodeuser:nodejs /app/src/dashboard/public ./dist/dashboard/public
COPY --from=builder --chown=nodeuser:nodejs /app/src/setup/public ./dist/setup/public
COPY --from=builder --chown=nodeuser:nodejs /app/node_modules ./node_modules
COPY --from=builder --chown=nodeuser:nodejs /app/package*.json ./

# curl for in-container checks (curl localhost:3000/api/health, /api/diagnose, ...), then tidy up
RUN apk add --no-cache curl \
    && rm -rf /var/cache/apk/* \
    && rm -rf /tmp/* \
    && rm -rf /var/tmp/* \
    && mkdir -p /app/logs /app/data \
    && chown -R nodeuser:nodejs /app

# Set security options
RUN chmod -R 755 /app

# Switch to non-root user
USER nodeuser

# Expose port
EXPOSE 3000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=90s --retries=3 \
    CMD node -e "const http = require('http'); \
        const options = { \
            hostname: 'localhost', \
            port: process.env.PORT || 3000, \
            path: '/api/health', \
            timeout: 5000 \
        }; \
        const req = http.request(options, (res) => { \
            if (res.statusCode === 200) { \
                process.exit(0); \
            } else { \
                process.exit(1); \
            } \
        }); \
        req.on('error', () => process.exit(1)); \
        req.on('timeout', () => process.exit(1)); \
        req.end();"

# Labels for metadata
LABEL maintainer="bdhelper maintainers" \
      version="${VERSION}" \
      org.opencontainers.image.version="${VERSION}" \
      description="BitDefender Helper tool: unofficial REST API and file request dashboard for Bitdefender GravityZone (not affiliated with Bitdefender)" \
      org.opencontainers.image.title="BitDefender Helper tool" \
      org.opencontainers.image.description="BitDefender Helper tool: unofficial REST API and file request dashboard for Bitdefender GravityZone EDR (not affiliated with Bitdefender)" \
      org.opencontainers.image.vendor="bdhelper" \
      org.opencontainers.image.licenses="MIT"

# Environment variables with defaults
ENV NODE_ENV=production \
    DATA_DIR=/app/data \
    PORT=3000 \
    LOG_LEVEL=info

# Start the application
CMD ["node", "dist/server/index.js"]