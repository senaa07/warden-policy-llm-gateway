# Static web gateway: the built React app served by unprivileged nginx, /api/ proxied to the api's
# core-only :8001 (spec §6). Both base images are pinned by digest.
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS build
WORKDIR /app
COPY package.json package-lock.json .npmrc ./
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6 AS run
COPY --from=build /app/dist /usr/share/nginx/html
# the base image's default server would answer on :8080 without the Host check
USER root
RUN rm -f /etc/nginx/conf.d/default.conf
# Rendered by the image's entrypoint (envsubst limited to WEB_HOST_PORT) into the tmpfs conf.d.
COPY nginx/templates/ /etc/nginx/templates/
COPY nginx/security-headers.conf nginx/proxy-api.conf /etc/nginx/
USER 101
