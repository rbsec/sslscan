# The releases that static builds use, for Makefile and Makefile.mingw.  tools/fetch_dep.sh checks the SHA-256, so to
# update one, check the signature of the new release and change both lines.
OPENSSL_VERSION = 3.5.10
OPENSSL_SHA256  = 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
OPENSSL_URL     = https://github.com/openssl/openssl/releases/download/openssl-$(OPENSSL_VERSION)/openssl-$(OPENSSL_VERSION).tar.gz

ZLIB_VERSION = 1.4
ZLIB_SHA256  = 02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584
ZLIB_URL     = https://github.com/madler/zlib/releases/download/v$(ZLIB_VERSION)/zlib-$(ZLIB_VERSION).tar.gz

# no-autoload-config and no-dso: the program must not read an openssl.cnf or load a provider or engine, because some users
# can create files where OpenSSL looks for them (C:\usr\local\ssl on Windows, /usr/local on a Mac with Homebrew).
OPENSSL_OPTIONS = no-shared no-dso no-autoload-config enable-weak-ssl-ciphers zlib
