Keys for the tests of audit log encryption only. The private keys are
public: never use them to encrypt a real audit log.

Made with OpenSSL 3.0.13:

    openssl genpkey -algorithm X25519 -out x25519-private.pem
    openssl pkey -in x25519-private.pem -pubout -out x25519-public.pem
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256-private.pem
    openssl pkey -in p256-private.pem -pubout -out p256-public.pem
    openssl genpkey -algorithm ED25519 | openssl pkey -pubout -out ed25519-public.pem

`ed25519-public.pem` is a key of a kind that `SecAuditLogEncryptionKey`
refuses.
