# Compilation sur la machine qui construit, pour tous les systèmes : aucune émulation n'est nécessaire.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# La clé de signature n'est donnée qu'à la publication ; elle ne reste dans aucune couche de l'image.
RUN --mount=type=secret,id=signing_key CERTMANAGER_SIGNING_KEY="$(cat /run/secrets/signing_key 2>/dev/null || true)" ./build.sh && ./licences.sh /out/licences && mkdir -p /out/data

# Alpine plutôt qu'une image vide : les scripts dns_hook et les sources « command » ont besoin d'un shell.
FROM alpine:3.24
ARG TARGETARCH
LABEL org.opencontainers.image.source=https://github.com/alexisltrn12/Certmanager-by-alcyber.fr \
      org.opencontainers.image.licenses=MIT
# Fuseaux horaires fournis avec Go, pour la variable TZ.
COPY --from=build /usr/local/go/lib/time/zoneinfo.zip /usr/share/zoneinfo.zip
ENV ZONEINFO=/usr/share/zoneinfo.zip
COPY --from=build /src/bin/linux-$TARGETARCH/certserver /usr/local/bin/certserver
# Ne sert pas dans le conteneur : il s'installe sur la machine, pour les mises à jour depuis l'interface.
COPY --from=build /src/bin/linux-$TARGETARCH/certupdater /usr/local/bin/certupdater
COPY --from=build --chown=10001:10001 /out/data /data
# Repris par install.sh, pour installer avec le fichier de la même version.
COPY compose.yaml /usr/share/certmanager/compose.yaml
COPY docker/server.json /etc/certmanager/server.json
COPY LICENSE /usr/share/licenses/certmanager/LICENSE
COPY --from=build /out/licences /usr/share/licenses/certmanager/bibliotheques
USER 10001:10001
VOLUME /data
EXPOSE 8443 8444
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
  CMD wget -q --no-check-certificate -O /dev/null https://127.0.0.1:8443/ || exit 1
ENTRYPOINT ["certserver"]
CMD ["run"]
