FROM docker.io/nginx/nginx-unprivileged:stable-alpine@sha256:b21a4fb0c5ab736b3f6f6f268d1b99880a1e5b3d45bab58791280ec317aaa25d

# The pinned base can be older than Alpine's latest fixes.
USER root
RUN apk upgrade --no-cache
USER 101

COPY apps/web/nginx.conf /etc/nginx/conf.d/default.conf
COPY apps/web/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --chmod=755 apps/web/config-check.sh /docker-entrypoint.d/30-config-check.sh
COPY --chmod=755 apps/web/profile-proxy.sh /docker-entrypoint.d/40-profile-proxy.sh
COPY apps/web/dist/ /usr/share/nginx/html/
COPY LICENSE THIRD_PARTY_LICENSES.txt /licenses/

EXPOSE 8080
