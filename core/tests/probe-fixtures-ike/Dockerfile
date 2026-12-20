# Real IKEv2 responder for `aegis-probe ike` (ADR 0001 Phase 2b): strongSwan 6.0.x (ML-KEM via the openssl plugin).
# Separate from ../probe-fixtures so the TLS/SSH cases keep their OpenSSL/OpenSSH versions.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache strongswan
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
