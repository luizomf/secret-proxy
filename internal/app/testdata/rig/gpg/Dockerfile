# GnuPG and git, nothing else: the rig's GPG relay host and sandboxes.
ARG BASE=alpine:3.25
FROM ${BASE}
RUN if command -v apk >/dev/null; then apk add --no-cache gnupg git; \
    else apt-get update && apt-get install -y --no-install-recommends gnupg git && rm -rf /var/lib/apt/lists/*; fi
