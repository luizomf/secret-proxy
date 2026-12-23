# Dovecot as the mailbox imap-relay and pop3-relay read.
FROM alpine:3.25
RUN apk add --no-cache dovecot dovecot-pop3d
CMD ["dovecot", "-F"]
