FROM docker.io/library/ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db

RUN DEBIAN_FRONTEND=noninteractive apt-get update && \
    apt-get install -y --no-install-recommends qemu-system-x86 && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY bzImage /app/bzImage
COPY rootfs.qcow2 /app/rootfs.qcow2
COPY run-qemu.sh /app/run.sh
COPY flag.txt /app/flag.txt

RUN chmod 755 /app/run.sh

ENV TMPDIR=/tmp

USER 1000

CMD ["/app/run.sh"]
