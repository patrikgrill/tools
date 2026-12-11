# syntax=docker/dockerfile:1

# ---------- Build: install, test, build ----------
FROM node:24-alpine AS build
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
# The image is only built if all tests pass.
RUN npm test && npm run build

# ---------- Runtime: static files served by unprivileged nginx ----------
FROM nginxinc/nginx-unprivileged:stable-alpine

LABEL org.opencontainers.image.title="Tools" \
      org.opencontainers.image.description="tools.patriks.cloud: Mail Header Analyzer and IP Subnet Calculator, client-side only" \
      org.opencontainers.image.licenses="MIT"

COPY docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY docker/security-headers.conf docker/security-headers-myip.conf docker/headers-common.conf \
     docker/real-ip.conf docker/ip-endpoint.conf /etc/nginx/snippets/
COPY --from=build /app/dist /usr/share/nginx/html

# Runs as user "nginx" (uid 101) on port 8080, no root needed.
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -q --spider http://127.0.0.1:8080/healthz || exit 1
