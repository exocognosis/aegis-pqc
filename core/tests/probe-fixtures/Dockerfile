# Real TLS 1.3 / SSH peers for aegis-probe (ADR 0001 Phase 2): OpenSSL 3.5 s_server and OpenSSH 10 sshd.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache openssl openssh-server \
 && ssh-keygen -A \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=probe.test \
      -days 1 -keyout /key.pem -out /cert.pem 2>/dev/null \
 && openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=probe.test \
      -days 1 -keyout /rsakey.pem -out /rsacert.pem 2>/dev/null
