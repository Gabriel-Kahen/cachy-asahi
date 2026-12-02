FROM ghcr.io/menci/archlinuxarm@sha256:d2064fd353031cebad94bbc16dd3d5b30c77b8f68314d49b66d2784b7d65637b AS provision
ARG BUILD_UID
ARG BUILD_GID
ARG MEDIA_SHA256
COPY base-container.sh base.lock /
RUN --network=none --mount=type=bind,source=inputs,target=/inputs \
    --mount=type=tmpfs,target=/tmp /bin/bash /base-container.sh

FROM scratch
COPY --from=provision /target/ /
CMD ["/bin/bash"]
