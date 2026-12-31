FROM ghcr.io/menci/archlinuxarm@sha256:d2064fd353031cebad94bbc16dd3d5b30c77b8f68314d49b66d2784b7d65637b AS assemble
ARG BUILD_UID
ARG BUILD_GID
ARG TEST_SIGNER
COPY assemble.sh expected.lock /
RUN --network=none --mount=type=bind,source=media,target=/media \
    --mount=type=tmpfs,target=/tmp /bin/bash /assemble.sh

FROM scratch
COPY --from=assemble /target/ /
CMD ["/bin/bash"]
