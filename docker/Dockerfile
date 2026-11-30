# Local test image: builds lean-l2tpd from source and runs it together with
# strongSwan (IPsec) in one container. Build from the repository root:
#   docker build -f docker/Dockerfile -t lean-l2tpd .

FROM debian:bookworm AS build
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
      curl git gcc ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY lean-toolchain ./
RUN curl -sSfL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh \
      | sh -s -- -y --default-toolchain "$(cat lean-toolchain)"
ENV PATH=/root/.elan/bin:$PATH
COPY lakefile.lean L2TPD.lean Main.lean ./
COPY L2TPD ./L2TPD
COPY c ./c
RUN lake build

FROM debian:bookworm-slim
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
      strongswan-charon strongswan-swanctl iptables iproute2 procps \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/.lake/build/bin/lean-l2tpd /usr/local/bin/lean-l2tpd
COPY deploy /opt/lean-l2tpd/deploy
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh
EXPOSE 500/udp 4500/udp
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
