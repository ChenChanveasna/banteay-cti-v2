# The frontend: built once with Node, served by nginx (ADR 0048). nginx also forwards /api to the backend
# container, so the browser sees one origin and no CORS is involved.
FROM node:24-alpine AS build
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend ./
RUN npm run build

# nginx's stable series (1.30); the floating `nginx:alpine` is the mainline (1.31). 1.29 is no longer updated.
FROM nginx:1.30-alpine
COPY docker/ui/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD wget -qO- http://127.0.0.1/ >/dev/null || exit 1
