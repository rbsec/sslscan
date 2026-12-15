/***************************************************************************
 *   sslscan - A SSL cipher scanning tool                                  *
 *   Copyright 2007-2009 by Ian Ventura-Whiting (Fizz)                     *
 *   fizz@titania.co.uk                                                    *
 *   Copyright 2010 by Michael Boman (michael@michaelboman.org)            *
 *   Copyleft 2010 by Jacob Appelbaum <jacob@appelbaum.net>                *
 *   Copyleft 2013 by rbsec <robin@rbsec.net>                              *
 *   Copyleft 2014 by Julian Kornberger <jk+github@digineo.de>             *
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by  *
 *   the Free Software Foundation; either version 3 of the License, or     *
 *   (at your option) any later version.                                   *
 *                                                                         *
 *   This program is distributed in the hope that it will be useful,       *
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of        *
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the         *
 *   GNU General Public License for more details.                          *
 *                                                                         *
 *   You should have received a copy of the GNU General Public License     *
 *   along with this program. If not, see <http://www.gnu.org/licenses/>.  *
 *                                                                         *
 *   In addition, as a special exception, the copyright holders give       *
 *   permission to link the code of portions of this program with the      *
 *   OpenSSL library under certain conditions as described in each         *
 *   individual source file, and distribute linked combinations            *
 *   including the two.                                                    *
 *   You must obey the GNU General Public License in all respects          *
 *   for all of the code used other than OpenSSL.  If you modify           *
 *   file(s) with this exception, you may extend this exception to your    *
 *   version of the file(s), but you are not obligated to do so.  If you   *
 *   do not wish to do so, delete this exception statement from your       *
 *   version.  If you delete this exception statement from all source      *
 *   files in the program, then also delete it here.                       *
 ***************************************************************************/

#define _GNU_SOURCE

// Includes...
#ifdef _WIN32
  #define WIN32_LEAN_AND_MEAN
  #define VC_EXTRALEAN
  #define _WIN32_WINNT 0x0501
  #include <windows.h>
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <stdint.h>
  #include <winbase.h>
  #ifdef _MSC_VER
    // For access().
    #include <io.h>

    // Flag for access() call.
    #define R_OK 4

    // access() happens to be deprecated, so use the secure version instead.
    #define access _access_s

    // There is no snprintf(), but _snprintf() instead.
    #define snprintf _snprintf
    #define strcasecmp _stricmp
    #define strncasecmp _strnicmp

    // Visual Studio doesn't have ssize_t...
    typedef int ssize_t;
  #else
    void *memmem(const void *haystack_start, size_t haystack_len, const void *needle, size_t needle_len);
    /* Taken from https://sourceforge.net/p/mingw/bugs/_discuss/thread/ec0291f1/93ae/attachment/patchset-wrapped.diff:*/
    #define timersub(a, b, result) \
    do { \
        (result)->tv_sec = (a)->tv_sec - (b)->tv_sec; \
        (result)->tv_usec = (a)->tv_usec - (b)->tv_usec; \
        if ((result)->tv_usec < 0) { \
            --(result)->tv_sec; \
            (result)->tv_usec += 1000000L; \
        } \
    } while (0)
 
    #ifdef BUILD_32BIT
      #include "win32bit-compat.h"
    #endif
  #endif

  #ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
    #define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
  #endif
#else
  #include <dirent.h>
  #include <netdb.h>
  #include <sys/socket.h>
  #include <sys/select.h>
  #include <fcntl.h>
  #include <signal.h>
#endif
#include <stdarg.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/ocsp.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#ifndef OPENSSL_NO_QUIC
#include <openssl/quic.h>
#endif
#include <time.h>
#ifdef __linux__
    #include <arpa/inet.h>
#endif
#ifndef OPENSSL_NO_COMP
  #include <openssl/comp.h>
#endif

// If we're not compiling with Visual Studio, include unistd.h.  VS
// doesn't have this header.
#ifndef _MSC_VER
  #include <unistd.h>
#endif

#if defined(__FreeBSD__) || defined(__OpenBSD__)
#include <netinet/in.h>
#endif

/* Format specifier for printing a size_t. */
#ifdef _WIN32
  #define SIZE_T_FMT PRIu64
#else
  #define SIZE_T_FMT "zu"
#endif

#include "json.h"
#include "sslscan.h"
#include "pqc.h"
#include "export.h"
#include "baseline.h"
#include "fixes.h"
#include "report.h"
#include "summary.h"
#include "targets.h"
#include "workers.h"

#ifdef _WIN32
  /* On Windows, close() doesn't close a socket: with MinGW it does nothing, and with Visual Studio it crashes.  This file
     only closes sockets there.  After the headers, which declare close(). */
  #undef close
  #define close closesocket
#endif

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL 3.5 or later is required!"
#endif


/** Does output xml to stdout? */
static int xml_to_stdout = 0; /* Also set for JSON: stdout must have nothing else on it. */

const char *inet_ntop(int af, const void *src, char *dst, socklen_t size);

const SSL_METHOD *TLSv1_3_client_method(void)
{
    return TLS_client_method();
}

const SSL_METHOD *TLSv1_3_method(void)
{
    return TLS_method();
}

/* Callback set through SSL_set_security_callback() and SSL_CTX_set_security_callback().  Allows all weak algorithms. */
static int security_callback_allow_all(const SSL *s, const SSL_CTX *ctx, int op, int bits, int nid, void *other, void *ex) {
  return 1;
}

/* Creates an SSL_CTX using SSL_CTX_new(), sets the security level to 0, and sets the permissive security callback on it.  Free with FREE_CTX(). */
SSL_CTX *new_CTX(const SSL_METHOD *method) {
  SSL_CTX *ret = SSL_CTX_new(method);
  SSL_CTX_set_security_level(ret, 0);
  SSL_CTX_set_security_callback(ret, security_callback_allow_all);
  SSL_CTX_set_quiet_shutdown(ret, 1);

  /* OpenSSL doesn't offer every post-quantum group by default, so servers that only accept one of the others would look broken. */
  if (!SSL_CTX_set1_groups_list(ret, "DEFAULT:?SecP256r1MLKEM768:?SecP384r1MLKEM1024:?MLKEM1024:?MLKEM768:?MLKEM512"))
    ERR_clear_error();
  return ret;
}

/* Creates an SSL object using SSL_new(), sets the security level to 0, and sets the permissive security callback on it.  Free with FREE_SSL(). */
SSL *new_SSL(SSL_CTX *ctx) {
  SSL *ret = SSL_new(ctx);
  SSL_set_security_level(ret, 0);
  SSL_set_security_callback(ret, security_callback_allow_all);
  return ret;
}

// Adds Ciphers to the Cipher List structure
int populateCipherList(struct sslCheckOptions *options, const SSL_METHOD *sslMethod)
{
    int returnCode = true;
    struct sslCipher *sslCipherPointer;
    int tempInt;
    int loop;
    // STACK_OF is a sign that you should be using C++ :)
    STACK_OF(SSL_CIPHER) *cipherList;
    SSL *ssl = NULL;
    options->ctx = new_CTX(sslMethod);
    if (options->ctx == NULL) {
        printf_error("Could not create CTX object.");
        return false;
    }
    SSL_CTX_set_cipher_list(options->ctx, CIPHERSUITE_LIST_ALL);
    ssl = new_SSL(options->ctx);
    if (ssl == NULL) {
        printf_error("Could not create SSL object.");
        FREE_CTX(options->ctx);
        return false;
    }
    cipherList = SSL_get_ciphers(ssl);
    // Create Cipher Struct Entries...
    for (loop = 0; loop < sk_SSL_CIPHER_num(cipherList); loop++)
    {
        if (options->ciphers == 0)
        {
            options->ciphers = malloc(sizeof(struct sslCipher));
            sslCipherPointer = options->ciphers;
        }
        else
        {
            sslCipherPointer = options->ciphers;
            while (sslCipherPointer->next != 0)
                sslCipherPointer = sslCipherPointer->next;
            sslCipherPointer->next = malloc(sizeof(struct sslCipher));
            sslCipherPointer = sslCipherPointer->next;
        }
        // Init
        memset(sslCipherPointer, 0, sizeof(struct sslCipher));
        // Add cipher information...
        sslCipherPointer->sslMethod = sslMethod;
        sslCipherPointer->name = SSL_CIPHER_get_name(sk_SSL_CIPHER_value(cipherList, loop));
        sslCipherPointer->version = SSL_CIPHER_get_version(sk_SSL_CIPHER_value(cipherList, loop));
        SSL_CIPHER_description(sk_SSL_CIPHER_value(cipherList, loop), sslCipherPointer->description, sizeof(sslCipherPointer->description) - 1);
        sslCipherPointer->bits = SSL_CIPHER_get_bits(sk_SSL_CIPHER_value(cipherList, loop), &tempInt);
    }
    FREE_SSL(ssl);
    FREE_CTX(options->ctx);
    return returnCode;
}

// File Exists
int fileExists(char *fileName)
{
    return access(fileName, R_OK) == 0;
}

int readOrLogAndClose(int fd, void* buffer, size_t len, const struct sslCheckOptions *options)
{
    ssize_t n;

    if (len < 2)
        return 1;

    n = recv(fd, buffer, len - 1, 0);

    if (n < 0 && errno != 11) {
        printf_error("Error reading from %s:%d: %s", options->host, options->port, strerror(errno));
        close(fd);
        return 0;
    } else if (n == 0) {
        printf_error("Unexpected EOF reading from %s:%d", options->host, options->port);
        close(fd);
        return 0;
    } else {
        ((unsigned char *)buffer)[n] = 0;
    }

    return 1;
}

// Write a null-terminated string to a socket
ssize_t sendString(int sockfd, const char str[])
{
    return send(sockfd, str, strlen(str), 0);
}

char *sock_strerror(int err)
{
#ifdef _WIN32
    static char msg[255];

    msg[0] = '\0';

    if (FormatMessage(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_MAX_WIDTH_MASK,
            NULL, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), msg, sizeof(msg), NULL) == 0 || msg[0] == '\0')
    {
        sprintf(msg, "Error code %d", err);
    }

    return msg;
#else
    return strerror(err);
#endif
}

int tcpConnectSocket(int socket, struct sslCheckOptions *options, char *error, int errlen)
{
    int status = -1, flags, errn = 0, len;
    fd_set rset, wset, eset;
    struct timeval tval;

#ifdef _WIN32
#define INPROGRESS  WSAEWOULDBLOCK
#define sock_errno WSAGetLastError()
    flags = 1;

    if ((status = ioctlsocket(socket, FIONBIO, (u_long *)&flags)) != 0)
    {
        snprintf(error, errlen, "ioctlsocket: %s", sock_strerror(sock_errno));
        return status;
    }
#else
#define INPROGRESS  EINPROGRESS
#define sock_errno errno
    if ((flags = fcntl(socket, F_GETFL, 0)) < 0)
    {
        snprintf(error, errlen, "fcntl getfl: %s", sock_strerror(sock_errno));
        return status;
    }

    if (fcntl(socket, F_SETFL, flags | O_NONBLOCK) < 0)
    {
        snprintf(error, errlen, "fcntl setfl: %s", sock_strerror(sock_errno));
        return status;
    }
#endif

    // Connect
    if (options->h_addrtype == AF_INET)
    {
        status = connect(socket, (struct sockaddr *)&options->serverAddress, sizeof(options->serverAddress));
    }
    else    // IPv6
    {
        status = connect(socket, (struct sockaddr *)&options->serverAddress6, sizeof(options->serverAddress6));
    }

    if (status < 0 && sock_errno != INPROGRESS)
    {
        snprintf(error, errlen, "connect: %s", sock_strerror(sock_errno));
        return status;
    }

    // connect() completed immediately
    if (status == 0)
        return status;

    FD_ZERO(&rset);
    FD_SET(socket, &rset);
    wset = eset = rset;
    tval.tv_sec = options->connect_timeout;
    tval.tv_usec = 0;

    if ((status = select(socket + 1, &rset, &wset, &eset, &tval)) == 0)
    {
        snprintf(error, errlen, "connect: Timed out");
        return -1;
    }
    else if (status < 0)
    {
        snprintf(error, errlen, "connect: select: %s", sock_strerror(sock_errno));
        return status;
    }

    if (FD_ISSET(socket, &rset) || FD_ISSET(socket, &wset) || FD_ISSET(socket, &eset))
    {
        len = sizeof(errn);
        if (getsockopt(socket, SOL_SOCKET, SO_ERROR, (void *)&errn, (socklen_t *)&len) < 0)
        {
            snprintf(error, errlen, "connect: getsockopt: %s", sock_strerror(errn));
            return -1;
        }
    }

    if (errn)
    {
        snprintf(error, errlen, "connect: %s", sock_strerror(errn));
        return -1;
    }

#ifdef _WIN32
    flags = 0;

    if ((status = ioctlsocket(socket, FIONBIO, (u_long *)&flags)) != NO_ERROR)
    {
        snprintf(error, errlen, "ioctlsocket: %s", sock_strerror(sock_errno));
        return -1;
    }
#else
    if (fcntl(socket, F_SETFL, flags) < 0)
    {
        snprintf(error, errlen, "fcntl setfl: %s", sock_strerror(sock_errno));
        return -1;
    }
#endif

    return status;
}

/* The socket's timeout starts again with each byte, so a server could keep a scan busy for ever with one byte at a time.
   These limit how long one connection, and all those to one host, may take. */
#ifndef CONNECTION_SECONDS
#define CONNECTION_SECONDS 60
#endif
#ifndef HOST_SECONDS
#define HOST_SECONDS 3600
#endif
static time_t connection_deadline = 0, host_deadline = 0; /* 0 if there is none. */
static const char *host_unfinished = NULL; /* Why the results of this host are not complete, or NULL. */

static void unfinished(const char *why) {
  if (host_unfinished == NULL)
    host_unfinished = why;
}

static long beforeRead(BIO *bio, int operation, const char *data, size_t len, int argi, long argl, int ret, size_t *processed) {
  (void)data; (void)len; (void)argi; (void)argl; (void)processed;
  if (operation != BIO_CB_READ || connection_deadline == 0 || time(NULL) <= connection_deadline)
    return ret;
  /* Like a server that doesn't answer. */
  BIO_clear_retry_flags(bio);
#ifdef _WIN32
  WSASetLastError(WSAETIMEDOUT);
#endif
  errno = ETIMEDOUT;
  return -1;
}

static void limitBio(BIO *bio) {
  if (bio != NULL)
    BIO_set_callback_ex(bio, beforeRead);
}

static BIO *newSocketBio(int socket) {
  BIO *bio = BIO_new_socket(socket, BIO_NOCLOSE);
  limitBio(bio);
  return bio;
}

// Create a TCP socket
int tcpConnect(struct sslCheckOptions *options)
{
    if (host_deadline != 0 && time(NULL) > host_deadline)
    {
        unfinished("took too long");
        return 0;
    }

    //Sleep if required
    if (options->sleep > 0)
    {
        SLEEPMS(options->sleep);
    }

    // Variables...
    int socketDescriptor;
    int tlsStarted = 0;
    char buffer[BUFFERSIZE], errmsg[BUFFERSIZE];
    int status;

    // Create Socket
    if (options->h_addrtype == AF_INET)
    {
        socketDescriptor = socket(AF_INET, SOCK_STREAM, 0);
    }
    else    // IPv6
    {
        socketDescriptor = socket(AF_INET6, SOCK_STREAM, 0);
    }

    if(socketDescriptor < 0)
    {
        printf_error("Could not open a socket.");
        return 0;
    }

    // Set socket timeout
#ifdef _WIN32
    // Windows isn't looking for a timeval struct like in UNIX; it wants a timeout in a DWORD represented in milliseconds...
    DWORD timeout = (options->timeout.tv_sec * 1000) + (options->timeout.tv_usec / 1000);
    setsockopt(socketDescriptor, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout));
    setsockopt(socketDescriptor, SOL_SOCKET, SO_SNDTIMEO, (char *)&timeout, sizeof(timeout));
#else
    setsockopt(socketDescriptor, SOL_SOCKET, SO_RCVTIMEO, (char *)&options->timeout, sizeof(struct timeval));
    setsockopt(socketDescriptor, SOL_SOCKET, SO_SNDTIMEO, (char *)&options->timeout, sizeof(struct timeval));
#endif

    status = tcpConnectSocket(socketDescriptor, options, errmsg, BUFFERSIZE);

    if(status < 0)
    {
        printf_error("Could not open a connection to host %s (%s) on port %d (%s).", options->host, options->addrstr,
                options->port, errmsg);
        close(socketDescriptor);
        return 0;
    }

    connection_deadline = time(NULL) + CONNECTION_SECONDS + 5 * options->timeout.tv_sec;

    // If STARTTLS is required...
    if (options->starttls_smtp == true && tlsStarted == false)
    {
        tlsStarted = 1;
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;

        if (strncmp(buffer, "220", 3) != 0)
        {
            close(socketDescriptor);
            printf_error("The host %s on port %d did not appear to be an SMTP service.", options->host, options->port);
            return 0;
        }
        sendString(socketDescriptor, "EHLO example.org\r\n");
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;
        if (strncmp(buffer, "250", 3) != 0)
        {
            close(socketDescriptor);
            printf_error("The SMTP service on %s port %d did not respond with status 250 to our HELO.", options->host, options->port);
            return 0;
        }
        sendString(socketDescriptor, "STARTTLS\r\n");
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;
        if (strncmp(buffer, "220", 3) != 0)
        {
            close(socketDescriptor);
            printf_error("The SMTP service on %s port %d did not appear to support STARTTLS.", options->host, options->port);
            return 0;
        }
    }

    if (options->starttls_mysql == true && tlsStarted == false)
    {
        tlsStarted = 1;
        // Taken from https://github.com/tetlowgm/sslscan/blob/master/sslscan.c

        const char mysqlssl[] = { 0x20, 0x00, 0x00, 0x01, 0x85, 0xae, 0x7f, 0x00,
            0x00, 0x00, 0x00, 0x01, 0x21, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00};

        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;
        send(socketDescriptor, mysqlssl, sizeof(mysqlssl), 0);
    }

    // We could use an XML parser but frankly it seems like a security disaster
    if (options->starttls_xmpp == true && tlsStarted == false)
    {
        /* This is so ghetto, you cannot release it! */
        char xmpp_setup[1024]; // options->host is 512 bytes long
        /* XXX: TODO - options->host isn't always the host you want to test
           eg:
           talk.google.com actually expects gmail.com, not talk.google.com
           jabber.ccc.de expects jabber.ccc.de

           It may be useful to provide a commandline switch to provide the
           expected hostname.
        */
        // Server to server handshake
        if (options->xmpp_server)
        {
            if (snprintf(xmpp_setup, sizeof(xmpp_setup), "<?xml version='1.0' ?>\r\n"
                        "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server' to='%s' version='1.0'>\r\n", options->host) >= sizeof(xmpp_setup)) {
                printf("(internal error: xmpp_setup buffer too small)\n");
                abort();
            }
        }
        // Client to server handshake (default)
        else
        {
            if (snprintf(xmpp_setup, sizeof(xmpp_setup), "<?xml version='1.0' ?>\r\n"
                        "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client' to='%s' version='1.0'>\r\n", options->host) >= sizeof(xmpp_setup)) {
                printf("(internal error: xmpp_setup buffer too small)\n");
                abort();
            }
        }
        tlsStarted = 1;
        sendString(socketDescriptor, xmpp_setup);
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;

        printf_verbose("Server reported: %s\nAttempting to STARTTLS\n", buffer);

        sendString(socketDescriptor, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>\r\n");
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;

        /* We're looking for something like:
        <starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'
        If we find the end of the stream features before we find tls, we may
        not have STARTTLS support. */
        if (strstr(buffer, "urn:ietf:params:xml:ns:xmpp-tls")) {
            printf_verbose("It appears that xmpp-tls was detected.\n");
        } else if (strstr(buffer, "/stream:features")) {
            printf_verbose("It appears that xmpp-tls was not detected.\n");
        }

        if (options->verbose)
            printf("Server reported: %s\n", buffer);

        if (strstr(buffer, "<proceed"))
        {
            printf_verbose("It appears that xmpp-tls is ready for TLS.\n");
        }
        else
        {
            if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
                return 0;
        }

        printf_verbose("Server reported: %s\n", buffer);

    }

    // Setup a POP3 STARTTLS socket
    if (options->starttls_pop3 == true && tlsStarted == false)
    {
        tlsStarted = 1;
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;
        printf_verbose("Server reported: %s\n", buffer);

        sendString(socketDescriptor, "STLS\r\n");
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;
        // We probably want to confirm that we see something like:
        // '+OK Begin SSL/TLS negotiation now.'
        // Or
        // '+OK Begin TLS negotiation, mate'
        if (strstr(buffer, "+OK Begin")) {
            printf_verbose("It appears that the POP3 server is ready for TLS.\n");
        }
        printf_verbose("Server reported: %s\n", buffer);
    }

    // Setup an IMAP STARTTLS socket
    if (options->starttls_imap == true && tlsStarted == false)
    {
        tlsStarted = 1;
        memset(buffer, 0, BUFFERSIZE);

        // Fetch the IMAP banner
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;
        printf_verbose("Server banner: %s\n", buffer);

        // Attempt to STARTTLS
        sendString(socketDescriptor, ". STARTTLS\r\n");
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;

        if (strstr(buffer, ". OK") || strstr(buffer, " . OK")){
            printf_verbose("STARTLS IMAP setup complete.\nServer reported: %s\n", buffer);
        } else{
            printf_verbose("STARTLS IMAP setup not complete.\nServer reported: %s\n", buffer);
        }
    }

    if (options->starttls_irc == true && tlsStarted == false)
    {
        tlsStarted = 1;
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;
        printf_verbose("Server reported: %s\n", buffer);

        // Attempt to STARTTLS
        sendString(socketDescriptor, "STARTTLS\r\n");
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;

        if (strstr(buffer, " 670 ") || strstr(buffer, ":STARTTLS successful")) {
            printf_verbose("STARTLS IRC setup complete.\nServer reported %s\n", buffer);
        } else {
            printf_verbose("STARTLS IRC setup not complete.\nServer reported %s\n", buffer);
        }
    }

    // Setup a LDAP STARTTLS socket
    if (options->starttls_ldap == true && tlsStarted == false)
    {
        tlsStarted = 1;
        memset(buffer, 0, BUFFERSIZE);
        char starttls[] = {'0', 0x1d, 0x02, 0x01, 0x01, 'w', 0x18, 0x80, 0x16,
            '1', '.', '3', '.', '6', '.', '1', '.', '4', '.', '1', '.',
            '1', '4', '6', '6', '.', '2', '0', '0', '3', '7'};
        char ok[] = "1.3.6.1.4.1.1466.20037";
        char unsupported[] = "unsupported extended operation";

        // Send TLS
        send(socketDescriptor, starttls, sizeof(starttls), 0);
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;

        if (memmem(buffer, BUFFERSIZE, ok, strlen(ok))) {
            printf_verbose("STARTLS LDAP setup complete.\n");
        }
        else if (strstr(buffer, unsupported)) {
            printf_error("STARTLS LDAP connection to %s:%d failed with '%s'.",
                         options->host, options->port, unsupported);
            return 0;
        } else {
            printf_error("STARTLS LDAP connection to %s:%d failed with unknown error.",
                         options->host, options->port);
            return 0;
        }
    }

    // Setup a FTP STARTTLS socket
    if (options->starttls_ftp == true && tlsStarted == false)
    {
        tlsStarted = 1;

        // Fetch the server banner
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;
        printf_verbose("Server banner: %s\n", buffer);

        // Send TLS request
        sendString(socketDescriptor, "AUTH TLS\r\n");
        if (!readOrLogAndClose(socketDescriptor, buffer, BUFFERSIZE, options))
            return 0;
        if (strstr(buffer, "234 AUTH TLS successful")) {
            printf_verbose("STARTLS FTP setup complete.\n");
        } else {
            printf_verbose("STARTLS FTP setup possibly not complete.\n");
        }
        printf_verbose("Server reported: %s\n", buffer);
    }

    if (options->starttls_psql == true && tlsStarted == false)
    {
        unsigned char buffer;

        tlsStarted = 1;

        // Send SSLRequest packet
        send(socketDescriptor, "\x00\x00\x00\x08\x04\xd2\x16\x2f", 8, 0);

        // Read reply byte
        if (1 != recv(socketDescriptor, &buffer, 1, 0)) {
            printf_error("Unexpected EOF reading from %s:%d", options->host, options->port);
            return 0;
        }

        if (buffer != 'S') {
            printf_error("Server at %s:%d rejected TLS startup", options->host, options->port);
            return 0;
        }
    }

    // Setup an RDP socket with preamble
    // Borrowed from https://labs.portcullis.co.uk/tools/ssl-cipher-suite-enum/
    if (options->rdp == true && tlsStarted == false)
    {
        unsigned char buffer[32768];
        size_t readlen;

        // Send RDP preamble
        send(socketDescriptor, "\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00", 19, 0);

        // Read reply header
        if (4 != recv(socketDescriptor, buffer, 4, 0)) {
            printf_error("Unexpected EOF reading from %s:%d", options->host, options->port);
            return 0;
        }

        // Calculate remaining bytes (and check for overflows)
        readlen = ((buffer[2] & 0x7f) << 8) + buffer[3] - 4;
        if (readlen > sizeof(buffer)) {
            printf_error("Unexpected data from %s:%d", options->host, options->port);
            return 0;

        }

        // Read reply data
        if (readlen != recv(socketDescriptor, buffer, readlen, 0)) {
            printf_error("Unexpected EOF reading from %s:%d", options->host, options->port);
            return 0;
        }
    }

    // Return
    return socketDescriptor;
}

// Private Key Password Callback...
static int password_callback(char *buf, int size, int rwflag, void *userdata)
{
    strncpy(buf, (char *)userdata, size);
    // I don't know the semantics of these arguments, but it looks like this
    // could go badly wrong if userdata is too long.
    buf[strlen(userdata)] = 0;
    return strlen(userdata);
}

// Load client certificates/private keys...
int loadCerts(struct sslCheckOptions *options)
{
    // Variables...
    int status = 1;
    PKCS12 *pk12 = NULL;
    FILE *pk12File = NULL;
    X509 *cert = NULL;
    EVP_PKEY *pkey = NULL;
    STACK_OF(X509) *ca = NULL;

    // Configure PKey password...
    if (options->privateKeyPassword != 0)
    {
        SSL_CTX_set_default_passwd_cb_userdata(options->ctx, (void *)options->privateKeyPassword);
        SSL_CTX_set_default_passwd_cb(options->ctx, password_callback);
    }

    // Separate Certs and PKey Files...
    if ((options->clientCertsFile != 0) && (options->privateKeyFile != 0))
    {
        // Load Cert...
        if (!SSL_CTX_use_certificate_file(options->ctx, options->clientCertsFile, SSL_FILETYPE_PEM))
        {
            if (!SSL_CTX_use_certificate_file(options->ctx, options->clientCertsFile, SSL_FILETYPE_ASN1))
            {
                if (!SSL_CTX_use_certificate_chain_file(options->ctx, options->clientCertsFile))
                {
                    printf("%s    Could not configure certificate(s).%s\n", COL_RED, RESET);
                    status = 0;
                }
            }
        }

        // Load PKey...
        if (status != 0)
        {
            if (!SSL_CTX_use_PrivateKey_file(options->ctx, options->privateKeyFile, SSL_FILETYPE_PEM))
            {
                if (!SSL_CTX_use_PrivateKey_file(options->ctx, options->privateKeyFile, SSL_FILETYPE_ASN1))
                {
                    printf("%s    Could not configure private key.%s\n", COL_RED, RESET);
                    status = 0;
                }
            }
        }
    }

    // PKCS Cert and PKey File...
    else if (options->privateKeyFile != 0)
    {
        pk12File = fopen(options->privateKeyFile, "rb");
        if (pk12File != NULL)
        {
            pk12 = d2i_PKCS12_fp(pk12File, NULL);
            if (!pk12)
            {
                status = 0;
                printf("%s    Could not read PKCS#12 file.%s\n", COL_RED, RESET);
            }
            else
            {
                if (!PKCS12_parse(pk12, options->privateKeyPassword, &pkey, &cert, &ca))
                {
                    status = 0;
                    printf("%s    Error parsing PKCS#12. Are you sure that password was correct?%s\n", COL_RED, RESET);
                }
                else
                {
                    if (!SSL_CTX_use_certificate(options->ctx, cert))
                    {
                        status = 0;
                        printf("%s    Could not configure certificate.%s\n", COL_RED, RESET);
                    }
                    if (!SSL_CTX_use_PrivateKey(options->ctx, pkey))
                    {
                        status = 0;
                        printf("%s    Could not configure private key.%s\n", COL_RED, RESET);
                    }
                }
                PKCS12_free(pk12);
            }
            fclose(pk12File);
        }
        else
        {
            printf("%s    Could not open PKCS#12 file.%s\n", COL_RED, RESET);
            status = 0;
        }
    }

    // Check Cert/Key...
    if (status != 0)
    {
        if (!SSL_CTX_check_private_key(options->ctx))
        {
            printf("%s    Private key does not match certificate.%s\n", COL_RED, RESET);
            return false;
        }
        else
            return true;
    }
    else
        return false;
}


/* Adds what was written to a memory BIO, and frees it. */
static void jsonAddBIO(struct json *parent, const char *key, BIO *bio) {
  char *text = NULL;
  long len = BIO_get_mem_data(bio, &text);
  json_add_text(parent, key, len > 0 ? text : "", len > 0 ? len : 0);
  BIO_free(bio);
}

static void jsonAddName(struct json *parent, const char *key, const X509_NAME *name) {
  if (parent == NULL)
    return;
  BIO *bio = BIO_new(BIO_s_mem());
  X509_NAME_print_ex(bio, name, 0, XN_FLAG_RFC2253 & ~ASN1_STRFLGS_ESC_MSB); /* json.c takes care of UTF-8. */
  jsonAddBIO(parent, key, bio);
}

static void jsonAddTime(struct json *parent, const char *key, const ASN1_TIME *t) {
  struct tm tm;
  if (ASN1_TIME_to_tm(t, &tm))
    json_add_format(parent, key, "%04d-%02d-%02dT%02d:%02d:%02dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
  else
    json_add_string(parent, key, NULL);
}

static void jsonAddAltNames(struct json *cert, X509 *x509) {
  struct json *list = json_add_array(cert, "alt_names");
  GENERAL_NAMES *names = X509_get_ext_d2i(x509, NID_subject_alt_name, NULL, NULL);
  for (int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
    GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
    BIO *bio = BIO_new(BIO_s_mem());
    char ip[64];
    int len = name->type == GEN_IPADD ? ASN1_STRING_length(name->d.iPAddress) : 0;
    if ((len == 4 || len == 16) && inet_ntop(len == 4 ? AF_INET : AF_INET6, ASN1_STRING_get0_data(name->d.iPAddress), ip, sizeof(ip)) != NULL)
      BIO_printf(bio, "IP:%s", ip);
    else if (name->type == GEN_DNS) {
      BIO_puts(bio, "DNS:");
      BIO_write(bio, ASN1_STRING_get0_data(name->d.dNSName), ASN1_STRING_length(name->d.dNSName));
    } else
      GENERAL_NAME_print(bio, name);
    jsonAddBIO(list, NULL, bio);
  }
  GENERAL_NAMES_free(names);
}

/* Adds a certificate.  If 'full' is set, that includes the certificate itself and all its extensions. */
static void jsonAddCertificate(struct sslCheckOptions *options, X509 *x509, int full) {
  struct json *cert = json_add_item(options->json, "certificates");
  if (cert == NULL)
    return;

  jsonAddName(cert, "subject", X509_get_subject_name(x509));
  int cn = X509_NAME_get_index_by_NID(X509_get_subject_name(x509), NID_commonName, -1);
  unsigned char *text = NULL;
  int len = cn < 0 ? -1 : ASN1_STRING_to_UTF8(&text, X509_NAME_ENTRY_get_data(X509_NAME_get_entry(X509_get_subject_name(x509), cn)));
  if (len >= 0)
    json_add_text(cert, "common_name", (char *)text, len);
  else
    json_add_string(cert, "common_name", NULL);
  OPENSSL_free(text);
  jsonAddAltNames(cert, x509);
  jsonAddName(cert, "issuer", X509_get_issuer_name(x509));
  json_add_bool(cert, "self_signed", X509_self_signed(x509, 1) == 1);

  const ASN1_INTEGER *serial = X509_get0_serialNumber(x509);
  BIO *bio = BIO_new(BIO_s_mem());
  if (ASN1_STRING_type(serial) == V_ASN1_NEG_INTEGER)
    BIO_puts(bio, "-");
  for (int i = 0; i < ASN1_STRING_length(serial); i++)
    BIO_printf(bio, "%02x", ASN1_STRING_get0_data(serial)[i]);
  jsonAddBIO(cert, "serial", bio);

  jsonAddTime(cert, "not_before", X509_get0_notBefore(x509));
  jsonAddTime(cert, "not_after", X509_get0_notAfter(x509));
  json_add_bool(cert, "not_yet_valid", X509_cmp_time(X509_get0_notBefore(x509), NULL) > 0);
  json_add_bool(cert, "expired", X509_cmp_time(X509_get0_notAfter(x509), NULL) < 0);

  const X509_ALGOR *algorithm = NULL;
  const ASN1_OBJECT *object = NULL;
  char name[128] = "";
  X509_get0_signature(NULL, &algorithm, x509);
  X509_ALGOR_get0(&object, NULL, NULL, algorithm);
  OBJ_obj2txt(name, sizeof(name), object, 0);
  json_add_string(cert, "signature_algorithm", name);

  EVP_PKEY *pkey = X509_get0_pubkey(x509);
  if (pkey != NULL) {
    struct json *key = json_add_object(cert, "key");
    int id = EVP_PKEY_base_id(pkey);
    json_add_string(key, "type", EVP_PKEY_get0_type_name(pkey));
    if (id == EVP_PKEY_RSA || id == EVP_PKEY_RSA_PSS || id == EVP_PKEY_DSA || id == EVP_PKEY_EC)
      json_add_int(key, "bits", EVP_PKEY_bits(pkey));
    if (id == EVP_PKEY_EC)
      json_add_string(key, "curve", EVP_PKEY_get_group_name(pkey, name, sizeof(name), NULL) ? name : NULL);
  } else
    json_add_string(cert, "key", NULL);

  if (!full)
    return;
  struct json *extensions = json_add_array(cert, "extensions");
  for (int i = 0; i < X509_get_ext_count(x509); i++) {
    X509_EXTENSION *ext = X509_get_ext(x509, i);
    struct json *extension = json_add_object(extensions, NULL);
    OBJ_obj2txt(name, sizeof(name), X509_EXTENSION_get_object(ext), 0);
    json_add_string(extension, "name", name);
    json_add_bool(extension, "critical", X509_EXTENSION_get_critical(ext));
    bio = BIO_new(BIO_s_mem());
    if (!X509V3_EXT_print(bio, ext, X509_FLAG_COMPAT, 0))
      ASN1_STRING_print(bio, X509_EXTENSION_get_data(ext));
    jsonAddBIO(extension, "value", bio);
  }
  bio = BIO_new(BIO_s_mem());
  PEM_write_bio_X509(bio, x509);
  jsonAddBIO(cert, "pem", bio);
}

static void jsonAddHeartbleed(struct sslCheckOptions *options, const SSL_METHOD *sslMethod, int vulnerable) {
  struct json *item = json_add_item(options->json, "heartbleed");
  json_add_string(item, "protocol", printableSslMethod(sslMethod));
  json_add_bool(item, "vulnerable", vulnerable);
}

static void jsonAddClientCipher(struct sslCheckOptions *options, const char *name, const char *provider) {
  struct json *item = json_add_item(options->json, "client_ciphers");
  json_add_string(item, "name", name);
  json_add_string(item, "provider", provider);
}

static void jsonAddSignatureAlgorithm(struct sslCheckOptions *options, int tls_version, const char *name, unsigned int id) {
  struct json *item = json_add_item(options->json, "signature_algorithms");
  json_add_string(item, "protocol", getPrintableTLSName(tls_version));
  json_add_string(item, "name", name);
  json_add_format(item, "id", "0x%04x", id);
}

// Test renegotiation
int outputRenegotiation( struct sslCheckOptions *options, struct renegotiationOutput *outputData)
{

    printf_xml("  <renegotiation supported=\"%d\" secure=\"%d\" />\n",
        outputData->supported, outputData->secure);
    struct json *renegotiation = json_add_object(options->json, "renegotiation");
    json_add_bool(renegotiation, "supported", outputData->supported);
    json_add_bool(renegotiation, "secure", outputData->secure);

    if (outputData->secure)
    {
        printf("%sSecure%s session renegotiation supported\n\n", COL_GREEN, RESET);
    }
    else if (outputData->supported)
    {
        printf("%sInsecure%s session renegotiation supported\n\n", COL_RED, RESET);
    }
    else
    {
       printf("Session renegotiation %snot supported%s\n\n", COL_GREEN, RESET);
    }

    return true;
}

struct renegotiationOutput * newRenegotiationOutput( void )
{
    struct renegotiationOutput *myRenOut;
    myRenOut = calloc(1,sizeof(struct renegotiationOutput));
    return( myRenOut );
}

int freeRenegotiationOutput( struct renegotiationOutput *myRenOut )
{
    if ( myRenOut != NULL) {
        free(myRenOut);
    }
    return true;
}

// Check if the server supports compression
int testCompression(struct sslCheckOptions *options, const SSL_METHOD *sslMethod)
{
    // Variables...
    int status = true;
    int socketDescriptor = 0;
    SSL *ssl = NULL;
    BIO *cipherConnectionBio;
    SSL_SESSION *session;

    // Connect to host
    socketDescriptor = tcpConnect(options);
    if (socketDescriptor != 0)
    {
        // Setup Context Object...
        options->ctx = new_CTX(sslMethod);
        if (options->ctx != NULL)
        {
            if (SSL_CTX_set_cipher_list(options->ctx, CIPHERSUITE_LIST_ALL) != 0)
            {

                // Load Certs if required...
                if ((options->clientCertsFile != 0) || (options->privateKeyFile != 0))
                    status = loadCerts(options);

                if (status == true)
                {
                    // Create SSL object...
                    ssl = new_SSL(options->ctx);

                    // Make sure we can connect to insecure servers
                    // OpenSSL is going to change the default at a later date
                    SSL_set_options(ssl, SSL_OP_LEGACY_SERVER_CONNECT);

#ifdef SSL_OP_NO_COMPRESSION
                    // Make sure to clear the no compression flag
                    SSL_clear_options(ssl, SSL_OP_NO_COMPRESSION);
#endif

                   if (ssl != NULL)
                    {
                        // Connect socket and BIO
                        cipherConnectionBio = newSocketBio(socketDescriptor);

                        // Connect SSL and BIO
                        SSL_set_bio(ssl, cipherConnectionBio, cipherConnectionBio);

                        // This enables TLS SNI
                        SSL_set_tlsext_host_name(ssl, options->sniname);

                        // Connect SSL over socket
                        SSL_connect(ssl);

                        session = SSL_get_session(ssl);

#ifndef OPENSSL_NO_COMP
                        // Make sure zlib is actually present
                        if (sk_SSL_COMP_num(SSL_COMP_get_compression_methods()) != 0)
                        {
                            printf_xml("  <compression supported=\"%d\" />\n",
                                SSL_SESSION_get_compress_id(session));
                            json_add_bool(options->json, "compression", SSL_SESSION_get_compress_id(session) != 0);

                            if (SSL_SESSION_get_compress_id(session) == 0)
                            {
                                printf("Compression %sdisabled%s\n\n", COL_GREEN, RESET);
                            }
                            else
                            {
                                printf("Compression %senabled%s (CRIME)\n\n", COL_RED, RESET);
                            }
                        }
                        else
#endif
                        {
                            printf("%sOpenSSL version does not support compression%s\n", COL_RED, RESET);
                            printf("%sRebuild with zlib1g-dev package for zlib support%s\n\n", COL_RED, RESET);
                        }

                        // Disconnect SSL over socket
                        SSL_shutdown(ssl);

                        // Free SSL object
                        FREE_SSL(ssl);
                    }
                    else
                    {
                        status = false;
                        printf_error("Could not create SSL object.");
                    }
                }
            }
            else
            {
                status = false;
                printf_error("Could not set cipher.");
            }
            // Free CTX Object
            FREE_CTX(options->ctx);
        }
        // Error Creating Context Object
        else
        {
            status = false;
            printf_error("Could not create CTX object.");
        }

        // Disconnect from host
        close(socketDescriptor);
    }
    else
    {
        unfinished("lost a connection");
        return false;
    }

    return status;
}

// Check for TLS_FALLBACK_SCSV
int testFallback(struct sslCheckOptions *options,  const SSL_METHOD *sslMethod)
{
    // Variables...
    int status = true;
    int downgraded = true;
    int connStatus = false;
    int socketDescriptor = 0;
    int sslversion;
    SSL *ssl = NULL;
    BIO *cipherConnectionBio;
    const SSL_METHOD *secondMethod;

    // Function gets called a second time with downgraded protocol
    if (!sslMethod)
    {
        sslMethod = SSLv23_method();
        downgraded = false;
    }

    // Connect to host
    socketDescriptor = tcpConnect(options);
    if (socketDescriptor != 0)
    {
        // Setup Context Object...
        options->ctx = new_CTX(sslMethod);
        if (options->ctx != NULL)
        {
            if (downgraded)
            {
                SSL_CTX_set_mode(options->ctx, SSL_MODE_SEND_FALLBACK_SCSV);
            }
            if (SSL_CTX_set_cipher_list(options->ctx, CIPHERSUITE_LIST_ALL) != 0)
            {

                // Load Certs if required...
                if ((options->clientCertsFile != 0) || (options->privateKeyFile != 0))
                    status = loadCerts(options);

                if (status == true)
                {
                    // Create SSL object...
                    ssl = new_SSL(options->ctx);

                    // Make sure we can connect to insecure servers
                    // OpenSSL is going to change the default at a later date
                    SSL_set_options(ssl, SSL_OP_LEGACY_SERVER_CONNECT);

#ifdef SSL_OP_NO_COMPRESSION
                    // Make sure to clear the no compression flag
                    SSL_clear_options(ssl, SSL_OP_NO_COMPRESSION);
#endif

                   if (ssl != NULL)
                    {
                        // Connect socket and BIO
                        cipherConnectionBio = newSocketBio(socketDescriptor);

                        // Connect SSL and BIO
                        SSL_set_bio(ssl, cipherConnectionBio, cipherConnectionBio);

                        // This enables TLS SNI
                        SSL_set_tlsext_host_name(ssl, options->sniname);

                        // Connect SSL over socket
                        connStatus = SSL_connect(ssl);
                        if (connStatus > 0)
                        {
                            if (!downgraded)
                            {
                                sslversion = SSL_version(ssl);
                                if (sslversion == TLS1_3_VERSION)
                                {
                                    secondMethod = TLSv1_2_client_method();
                                }
                                else if (sslversion == TLS1_2_VERSION)
                                {
				  secondMethod = TLSv1_1_client_method();
                                }
				else if (sslversion == TLS1_VERSION)
				{
				  secondMethod = TLSv1_client_method();
				}
				else if (sslversion == TLS1_VERSION)
				{
				  printf("Server only supports TLSv1.0");
				  status = false;
				}
				else
				{
				  printf("Server doesn't support TLS - skipping TLS Fallback SCSV check\n\n");
				  status = false;
				}
                            }
                            else
                            {
                                printf("Server %sdoes not%s support TLS Fallback SCSV\n\n", COL_RED, RESET);
                                printf_xml("  <fallback supported=\"0\" />\n");
                                json_add_bool(options->json, "fallback_scsv", false);
                            }
                        }
                        else
                        {
                            if (downgraded)
                            {
                                if (SSL_get_error(ssl, connStatus == 1))
                                {
                                    ERR_get_error();
                                    if (SSL_get_error(ssl, connStatus == 6))
                                    {
                                        printf("Server %ssupports%s TLS Fallback SCSV\n\n", COL_GREEN, RESET);
                                        printf_xml("  <fallback supported=\"1\" />\n");
                                        json_add_bool(options->json, "fallback_scsv", true);
                                        status = false;
                                    }
                                }
                            }
                            else
                            {
                                printf("%sConnection failed%s - unable to determine TLS Fallback SCSV support\n\n",
                                        COL_YELLOW, RESET);
                                status = false;
                            }
                        }

                        // Disconnect SSL over socket
                        SSL_shutdown(ssl);

                        // Free SSL object
                        FREE_SSL(ssl);
                    }
                    else
                    {
                        status = false;
                        printf_error("Could not create SSL object.");
                    }
                }
            }
            else
            {
                status = false;
                printf_error("Could not set cipher.");
            }
            // Free CTX Object
            FREE_CTX(options->ctx);
        }
        // Error Creating Context Object
        else
        {
            status = false;
            printf_error("Could not create CTX object.");
        }

        // Disconnect from host
        close(socketDescriptor);
    }
    else
    {
        unfinished("lost a connection");
        return false;
    }

    // Call function again with downgraded protocol
    if (status && !downgraded)
    {
        testFallback(options, secondMethod);
    }
    return status;
}


// Check if the server supports renegotiation
int testRenegotiation(struct sslCheckOptions *options, const SSL_METHOD *sslMethod)
{
    // Variables...
    int cipherStatus;
    int status = true;
    //int secure = false;
    int socketDescriptor = 0;
    int res;
    SSL *ssl = NULL;
    BIO *cipherConnectionBio;
    struct renegotiationOutput *renOut = newRenegotiationOutput();

    // Connect to host
    socketDescriptor = tcpConnect(options);
    if (socketDescriptor != 0)
    {

        // Setup Context Object...
        options->ctx = new_CTX(sslMethod);
        if (options->ctx != NULL)
        {
            if (SSL_CTX_set_cipher_list(options->ctx, CIPHERSUITE_LIST_ALL) != 0)
            {

                // Load Certs if required...
                if ((options->clientCertsFile != 0) || (options->privateKeyFile != 0))
                    status = loadCerts(options);

                if (status == true)
                {
                    // Create SSL object...
                    ssl = new_SSL(options->ctx);

                    // Make sure we can connect to insecure servers
                    // OpenSSL is going to change the default at a later date
                    SSL_set_options(ssl, SSL_OP_LEGACY_SERVER_CONNECT);

                   if (ssl != NULL)
                    {
                        // Connect socket and BIO
                        cipherConnectionBio = newSocketBio(socketDescriptor);

                        // Connect SSL and BIO
                        SSL_set_bio(ssl, cipherConnectionBio, cipherConnectionBio);

                        // This enables TLS SNI
                        // Based on http://does-not-exist.org/mail-archives/mutt-dev/msg13045.html
                        // TLS Virtual-hosting requires that the server present the correct
                        // certificate; to do this, the ServerNameIndication TLS extension is used.
                        // If TLS is negotiated, and OpenSSL is recent enough that it might have
                        // support, and support was enabled when OpenSSL was built, mutt supports
                        // sending the hostname we think we're connecting to, so a server can send
                        // back the correct certificate.
                        // NB: finding a server which uses this for IMAP is problematic, so this is
                        // untested.  Please report success or failure!  However, this code change
                        // has worked fine in other projects to which the contributor has added it,
                        // or HTTP usage.
                        SSL_set_tlsext_host_name(ssl, options->sniname);

                        // Connect SSL over socket
                        cipherStatus = SSL_connect(ssl);

                      /* Yes, we know what we are doing here.  No, we do not treat a renegotiation
                       * as authenticating any earlier-received data. */
                        SSL_set_options(ssl,
                                        SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION);

                        if (cipherStatus == 1)
                        {

                            // SSL_get_secure_renegotiation_support() appeared first in OpenSSL 0.9.8m
                            printf_verbose("Attempting secure_renegotiation_support()\n");
                            renOut->secure = SSL_get_secure_renegotiation_support(ssl);
                            if( renOut->secure )
                            {
                                // If it supports secure renegotiations,
                                // it should have renegotiation support in general
                                renOut->supported = true;
                                status = true;
                            }
                            else
                            {
                                // We can't assume that just because the secure renegotiation
                                // support failed the server doesn't support insecure renegotiations

                                // assume ssl is connected and error free up to here
                                //setBlocking(ssl); // this is unnecessary if it is already blocking
                                printf_verbose("Attempting SSL_renegotiate(ssl)\n");
                                SSL_renegotiate(ssl); // Ask to renegotiate the connection
                                // This hangs when an 'encrypted alert' is sent by the server
                                printf_verbose("Attempting SSL_do_handshake(ssl)\n");
                                SSL_do_handshake(ssl); // Send renegotiation request to server //TODO :: XXX hanging here

                                if (SSL_get_state(ssl) == TLS_ST_OK)
                                {
                                    res = SSL_do_handshake(ssl); // Send renegotiation request to server
                                    if( res != 1 )
                                    {
                                        printf_error("SSL_do_handshake() call failed");
                                    }
                                    if (SSL_get_state(ssl) == TLS_ST_OK)
                                    {
                                        /* our renegotiation is complete */
                                        renOut->supported = true;
                                        status = true;
                                    } else {
                                        renOut->supported = false;
                                        status = false;
                                        printf_error("Failed to complete renegotiation");
                                    }
                                } else {
                                    status = false;
                                    renOut->secure = false;
                                }
                            }
                            // Disconnect SSL over socket
                            SSL_shutdown(ssl);
                        }

                        // Free SSL object
                        FREE_SSL(ssl);
                    }
                    else
                    {
                        status = false;
                        renOut->supported = false;
                        printf_error("Could not create SSL object.");
                    }
                }
            }
            else
            {
                status = false;
                renOut->supported = false;
                printf_error("Could not set cipher.");
            }
            // Free CTX Object
            FREE_CTX(options->ctx);
        }
        // Error Creating Context Object
        else
        {
            status = false;
            renOut->supported = false;
            printf_error("Could not create CTX object.");
        }

        // Disconnect from host
        close(socketDescriptor);
    }
    else
    {
        unfinished("lost a connection");
        freeRenegotiationOutput( renOut );
        return false;
    }
    outputRenegotiation(options, renOut);
    freeRenegotiationOutput( renOut );

    return status;

}

const char* printableSslMethod(const SSL_METHOD *sslMethod)
{
    if (sslMethod == TLSv1_client_method())
        return "TLSv1.0";
    if (sslMethod == TLSv1_1_client_method())
        return "TLSv1.1";
    if (sslMethod == TLSv1_2_client_method())
        return "TLSv1.2";
    if (sslMethod == TLSv1_3_client_method())
        return "TLSv1.3";
    return "unknown SSL_METHOD";
}

// Test for Heartbleed
int testHeartbleed(struct sslCheckOptions *options, const SSL_METHOD *sslMethod)
{
    // Variables...
    int status = true;
    int socketDescriptor = 0;

    // Connect to host
    socketDescriptor = tcpConnect(options);


    if (socketDescriptor != 0)
    {

        // Credit to Jared Stafford (jspenguin@jspenguin.org)
        char hello[] = {0x16,0x03,0x01,0x00,0xdc,0x01,0x00,0x00,0xd8,0x03,0x00,0x53,0x43,0x5b,0x90,0x9d,0x9b,0x72,0x0b,0xbc,0x0c,0xbc,0x2b,0x92,0xa8,0x48,0x97,0xcf,0xbd,0x39,0x04,0xcc,0x16,0x0a,0x85,0x03,0x90,0x9f,0x77,0x04,0x33,0xd4,0xde,0x00,0x00,0x66,0xc0,0x14,0xc0,0x0a,0xc0,0x22,0xc0,0x21,0x00,0x39,0x00,0x38,0x00,0x88,0x00,0x87,0xc0,0x0f,0xc0,0x05,0x00,0x35,0x00,0x84,0xc0,0x12,0xc0,0x08,0xc0,0x1c,0xc0,0x1b,0x00,0x16,0x00,0x13,0xc0,0x0d,0xc0,0x03,0x00,0x0a,0xc0,0x13,0xc0,0x09,0xc0,0x1f,0xc0,0x1e,0x00,0x33,0x00,0x32,0x00,0x9a,0x00,0x99,0x00,0x45,0x00,0x44,0xc0,0x0e,0xc0,0x04,0x00,0x2f,0x00,0x96,0x00,0x41,0xc0,0x11,0xc0,0x07,0xc0,0x0c,0xc0,0x02,0x00,0x05,0x00,0x04,0x00,0x15,0x00,0x12,0x00,0x09,0x00,0x14,0x00,0x11,0x00,0x08,0x00,0x06,0x00,0x03,0x00,0xff,0x01,0x00,0x00,0x49,0x00,0x0b,0x00,0x04,0x03,0x00,0x01,0x02,0x00,0x0a,0x00,0x34,0x00,0x32,0x00,0x0e,0x00,0x0d,0x00,0x19,0x00,0x0b,0x00,0x0c,0x00,0x18,0x00,0x09,0x00,0x0a,0x00,0x16,0x00,0x17,0x00,0x08,0x00,0x06,0x00,0x07,0x00,0x14,0x00,0x15,0x00,0x04,0x00,0x05,0x00,0x12,0x00,0x13,0x00,0x01,0x00,0x02,0x00,0x03,0x00,0x0f,0x00,0x10,0x00,0x11,0x00,0x23,0x00,0x00,0x00,0x0f,0x00,0x01,0x01};

        if (sslMethod == TLSv1_client_method())
        {
            hello[10] = 0x01;
        }
        else if (sslMethod == TLSv1_1_client_method())
        {
            hello[10] = 0x02;
        }
        else if (sslMethod == TLSv1_2_client_method())
        {
            hello[10] = 0x03;
        }
        else if (sslMethod == TLSv1_3_client_method())
        {
            hello[10] = 0x03;
        }
        if (send(socketDescriptor, hello, sizeof(hello), 0) <= 0) {
            printf_error("send() failed: %s", strerror(errno));
            unfinished("lost a connection");
            close(socketDescriptor);
            return status;
        }

        // Send the heartbeat
        char hb[8] = {0x18,0x03,0x00,0x00,0x03,0x01,0x40,0x00};
        if (sslMethod == TLSv1_client_method())
        {
            hb[2] = 0x01;
        }
        else if (sslMethod == TLSv1_1_client_method())
        {
            hb[2] = 0x02;
        }
        else if (sslMethod == TLSv1_2_client_method())
        {
            hb[2] = 0x03;
        }
        else if (sslMethod == TLSv1_3_client_method())
        {
            hb[2] = 0x03;
        }
        if (send(socketDescriptor, hb, sizeof(hb), 0) <= 0) {
            printf_error("send() failed: %s", strerror(errno));
            unfinished("lost a connection");
            close(socketDescriptor);
            return status;
        }

        char hbbuf[65536];

        while(1)
        {
            if (time(NULL) > connection_deadline)
            {
                unfinished("took too long");
                close(socketDescriptor);
                return status;
            }
            memset(hbbuf, 0, sizeof(hbbuf));

            // Read 5 byte header
            int readResult = recv(socketDescriptor, hbbuf, 5, 0);
            if (readResult <= 0)
            {
                break;
            }

            char typ = hbbuf[0];

            // Combine 2 bytes to get payload length
            uint16_t ln = hbbuf[4] | hbbuf[3] << 8;

            // Debugging
/*
            uint16_t ver = hbbuf[2] | hbbuf[1] << 8;
            printf("%hhX %hhX %hhX %hhX %hhX - %d %d %d\n", hbbuf[0], hbbuf[1], hbbuf[2], hbbuf[3], hbbuf[4], typ, ver, ln);
*/
            memset(hbbuf, 0, sizeof(hbbuf));

            // Read rest of record
            readResult = recv(socketDescriptor, hbbuf, ln, 0);
            if (readResult <= 0)
            {
                break;
            }

            // Server returned error
            if (typ == 21)
            {
                break;
            }
            // Successful response
            else if (typ == 24 && ln > 3)
            {
                printf("%svulnerable%s to heartbleed\n", COL_RED, RESET);
                printf_xml("  <heartbleed sslversion=\"%s\" vulnerable=\"1\" />\n", printableSslMethod(sslMethod));
                jsonAddHeartbleed(options, sslMethod, true);
                close(socketDescriptor);
                return status;
            }
        }
        printf("%snot vulnerable%s to heartbleed\n", COL_GREEN, RESET);
        printf_xml("  <heartbleed sslversion=\"%s\" vulnerable=\"0\" />\n", printableSslMethod(sslMethod));
        jsonAddHeartbleed(options, sslMethod, false);

        // Disconnect from host
        close(socketDescriptor);
    }
    else
    {
        unfinished("lost a connection");
    }

    return status;
}


int ssl_print_tmp_key(struct sslCheckOptions *options, SSL *s, struct json *cipher)
{
    const char *groupname;
#ifndef LIBRESSL_VERSION_NUMBER
    EVP_PKEY *key;
    if (!SSL_get_server_tmp_key(s, &key))
    {
        if (SSL_version(s) == TLS1_3_VERSION)
        {
            groupname = SSL_group_to_name(s, SSL_get_negotiated_group(s));
            if (strstr(groupname, "25519")) {
                printf(" Group %s%s%s", COL_GREEN, groupname, RESET);
            } else {
                printf(" Group %s", groupname);
            }
        }
        return 1;
    }
    switch (EVP_PKEY_id(key)) {
    case EVP_PKEY_RSA:
        if (EVP_PKEY_bits(key) <= 1024)
        {
            printf(" RSA %s%d%s bits", COL_RED, EVP_PKEY_bits(key), RESET);
        }
        else if (EVP_PKEY_bits(key) <= 2048)
        {
            printf(" RSA %s%d%s bits", COL_YELLOW, EVP_PKEY_bits(key), RESET);
        }
        else
        {
            printf(" RSA %d bits", EVP_PKEY_bits(key));
        }
        break;

    case EVP_PKEY_DH:
        if (EVP_PKEY_bits(key) <= 1024)
        {
            printf(" DHE %s%d%s bits", COL_RED, EVP_PKEY_bits(key), RESET);
        }
        else if (EVP_PKEY_bits(key) < 2048)
        {
            printf(" DHE %s%d%s bits", COL_YELLOW, EVP_PKEY_bits(key), RESET);
        }
        else
        {
            printf(" DHE %d bits", EVP_PKEY_bits(key));
        }
        printf_xml(" dhebits=\"%d\"", EVP_PKEY_bits(key));
        json_add_int(cipher, "key_exchange_bits", EVP_PKEY_bits(key));
        break;
    case EVP_PKEY_EC:
        {
            EC_KEY *ec = EVP_PKEY_get1_EC_KEY(key);
            int nid;
            const char *cname;
            nid = EC_GROUP_get_curve_name(EC_KEY_get0_group(ec));
            EC_KEY_free(ec);
            cname = EC_curve_nid2nist(nid);
            if (!cname)
                cname = OBJ_nid2sn(nid);
            printf(" Curve %s DHE %d", cname, EVP_PKEY_bits(key));
            printf_xml(" curve=\"%s\" ecdhebits=\"%d\"", cname, EVP_PKEY_bits(key));
            json_add_string(cipher, "curve", cname);
            json_add_int(cipher, "key_exchange_bits", EVP_PKEY_bits(key));
        }
	break;
    case EVP_PKEY_X25519:
      printf(" Curve %s25519%s DHE %d", COL_GREEN, RESET, EVP_PKEY_bits(key));
      printf_xml(" curve=\"25519\" ecdhebits=\"%d\"", EVP_PKEY_bits(key));
      json_add_string(cipher, "curve", "25519");
      json_add_int(cipher, "key_exchange_bits", EVP_PKEY_bits(key));
      break;
    case EVP_PKEY_X448:
      printf(" Curve %s448%s DHE %d", COL_GREEN, RESET, EVP_PKEY_bits(key));
      printf_xml(" curve=\"448\" ecdhebits=\"%d\"", EVP_PKEY_bits(key));
      json_add_string(cipher, "curve", "448");
      json_add_int(cipher, "key_exchange_bits", EVP_PKEY_bits(key));
      break;
    default:
      printf(" %sUnknown ID (%d)%s", COL_YELLOW, EVP_PKEY_id(key), RESET);
    }
    EVP_PKEY_free(key);
    return 1;
#else
    return 0;
#endif
}

int setCipherSuite(struct sslCheckOptions *options, const SSL_METHOD *sslMethod, const char *str)
{
  if(strlen(str)>0)
  {
    if(sslMethod==TLSv1_3_client_method())
    {
      return(SSL_CTX_set_ciphersuites(options->ctx,str));
    }
    else
    {
      return(SSL_CTX_set_cipher_list(options->ctx,str));
    }
  }
  return 0;
}

char *cipherRemove(char *str, const char *sub) {
    char *p, *q, *r;
    if ((q = r = strstr(str, sub)) != NULL) {
        size_t len = strlen(sub)+1;
        if(q != str)
        {
          q--;
          r--;
        }
        while ((r = strstr(p = r + len, sub)) != NULL) {
            while (p < r)
                *q++ = *p++;
        }
        while ((*q++ = *p++) != '\0')
            continue;
    }
    return str;
}

/* Outputs an accepted cipher to the console, and the XML and JSON files. */
void outputCipher(struct sslCheckOptions *options, SSL *ssl, const char *cleanSslMethod, uint32_t cipherid, const char *ciphername, int cipherbits, int cipher_accepted, unsigned int milliseconds_elapsed) {
  char hexCipherId[8] = {0};
  char *strength;
  unsigned int tempInt = 0;


  printf_xml("  <cipher status=\"");
  if (cipher_accepted) {
    struct json *cipher = json_add_item(options->json, "ciphers");
    json_add_string(cipher, "protocol", cleanSslMethod);
    if (strcmp(options->cipherstring, CIPHERSUITE_LIST_ALL) && strcmp(options->cipherstring, TLSV13_CIPHERSUITES)) {
      json_add_string(cipher, "status", "accepted");
      printf_xml("accepted\"");
      printf("Accepted  ");
    }
    else {
      json_add_string(cipher, "status", "preferred");
      printf_xml("preferred\"");
      printf("%sPreferred%s ", COL_GREEN, RESET);
    }

    printf_xml(" sslversion=\"%s\"", cleanSslMethod);
    if (strcmp(cleanSslMethod, "TLSv1.3") == 0) {
      printf("%sTLSv1.3%s  ", COL_GREEN, RESET);
    }
    else if (strcmp(cleanSslMethod, "TLSv1.1") == 0) {
      printf("%sTLSv1.1%s  ", COL_YELLOW, RESET);
    }
    else if (strcmp(cleanSslMethod, "TLSv1.0") == 0) {
      printf("%sTLSv1.0%s  ", COL_YELLOW, RESET);
    } else
      printf("%s  ", cleanSslMethod);

    // Short authentication tag length
    // These are flagged as 64 bit strength in newer versions of OpenSSL
    // But in older versions they'll still show as 256 bits, so override that here

    if (cipherbits < 10)
      tempInt = 2;
    else if (cipherbits < 100)
      tempInt = 1;

    if (cipherbits == -1) { /* When missing ciphers are tested, and we don't have a reasonable guess. */
      printf("%s??%s bits  ", COL_YELLOW, RESET);
    } else if (cipherbits == 0) {
      printf("%s%d%s bits  ", COL_RED_BG, cipherbits, RESET);
    } else if (cipherbits == 112) {
      printf("%s%d%s bits  ", COL_YELLOW, cipherbits, RESET);
    } else if (cipherbits >= 112) {
      printf("%s%d%s bits  ", COL_GREEN, cipherbits, RESET);
    } else
      printf("%s%d%s bits  ", COL_RED, cipherbits, RESET);

    while (tempInt != 0) {
      tempInt--;
      printf(" ");
    }

    snprintf(hexCipherId, sizeof(hexCipherId) - 1, "0x%04X", cipherid);
    if (options->showCipherIds == true)
      printf("%8s ", hexCipherId);

    printf_xml(" bits=\"%d\" cipher=\"%s\" id=\"%s\"", cipherbits, ciphername, hexCipherId);
    if (strstr(ciphername, "NULL")) {
        if (options->ianaNames) {
            printf("%s%-45s%s", COL_RED_BG, ciphername, RESET);
        }
        else {
            printf("%s%-29s%s", COL_RED_BG, ciphername, RESET);
        }
        strength = "null";
    } else if (strstr(ciphername, "ADH") || strstr(ciphername, "AECDH") || strstr(ciphername, "_anon_")) {
        if (options->ianaNames) {
            printf("%s%-45s%s", COL_RED_BG, ciphername, RESET);
        }
        else {
            printf("%s%-29s%s", COL_RED_BG, ciphername, RESET);
        }
        strength = "anonymous";
    } else if (strstr(ciphername, "EXP")) {
        if (options->ianaNames) {
            printf("%s%-45s%s", COL_RED, ciphername, RESET);
        }
        else {
            printf("%s%-29s%s", COL_RED, ciphername, RESET);
        }
        strength = "weak";
    } else if (strstr(ciphername, "MD5")) {
        /* SHA-1 isn't really exploitable in the contxt of TLS, but there's no reason to be using it any more */
        if (options->ianaNames) {
            printf("%s%-45s%s", COL_RED, ciphername, RESET);
        }
        else {
            printf("%s%-29s%s", COL_RED, ciphername, RESET);
        }
        strength = "medium";
    } else if (strstr(ciphername, "RC4") || strstr(ciphername, "DES")) {
        if (options->ianaNames) {
            printf("%s%-45s%s", COL_YELLOW, ciphername, RESET);
        }
        else {
            printf("%s%-29s%s", COL_YELLOW, ciphername, RESET);
        }
        strength = "medium";
    } else if (strstr(ciphername, "CCM8") || strstr(ciphername, "CCM_8")) {
        // Short authentication tag length
        // These are flagged as 64 bit strength in newer versions of OpenSSL
        // But in older versions they'll still show as 256 bits, so manually flag them here
        // See https://github.com/openssl/openssl/pull/16652
        if (options->ianaNames) {
            printf("%s%-45s%s", COL_RED, ciphername, RESET);
        }
        else {
            printf("%s%-29s%s", COL_RED, ciphername, RESET);
        }
        strength = "medium";
    } else if (strstr(ciphername, "_SM4_")) { /* Developed by Chinese government */
        if (options->ianaNames) {
            printf("%s%-45s%s", COL_RED, ciphername, RESET);
        }
        else {
            printf("%s%-29s%s", COL_RED, ciphername, RESET);
        }
        strength = "medium";
    } else if (strstr(ciphername, "_GOSTR341112_")) { /* Developed by Russian government */
        if (options->ianaNames) {
            printf("%s%-45s%s", COL_RED, ciphername, RESET);
        }
        else {
            printf("%s%-29s%s", COL_RED, ciphername, RESET);
        }
        strength = "medium";
    } else if ((strstr(ciphername, "CHACHA20") || (strstr(ciphername, "GCM"))) && (strstr(ciphername, "DHE") || (strcmp(cleanSslMethod, "TLSv1.3") == 0))) {
        if (options->ianaNames) {
            printf("%s%-45s%s", COL_GREEN, ciphername, RESET);
        }
        else {
            printf("%s%-29s%s", COL_GREEN, ciphername, RESET);
        }
        strength = "strong";
    } else if (strstr(ciphername, "SHA") && !(strstr(ciphername, "SHA256") || strstr(ciphername, "SHA384"))) {
        /* SHA-1 isn't really exploitable in the contxt of TLS, but there's no reason to be using it any more */
        if (options->ianaNames) {
            printf("%s%-45s%s", COL_YELLOW, ciphername, RESET);
        }
        else {
            printf("%s%-29s%s", COL_YELLOW, ciphername, RESET);
        }
        strength = "medium";
    } else {
        if (options->ianaNames) {
            printf("%-45s", ciphername);
        }
        else {
            printf("%-29s", ciphername);
        }
        strength = "acceptable";
    }
    printf_xml(" strength=\"%s\"", strength);
    json_add_string(cipher, "name", ciphername);
    json_add_string(cipher, "id", hexCipherId);
    if (cipherbits >= 0)
      json_add_int(cipher, "bits", cipherbits);
    else
      json_add_string(cipher, "bits", NULL);
    json_add_string(cipher, "strength", strength);

    if ((options->cipher_details == true) && (ssl != NULL))
      ssl_print_tmp_key(options, ssl, cipher);

    // Timing
    if (options->showTimes) {
      printf(" %s%ums%s", COL_GREY, milliseconds_elapsed, RESET);
      printf_xml(" time=\"%u\"", milliseconds_elapsed);
      json_add_int(cipher, "time_ms", milliseconds_elapsed);
    }

    printf("\n");
  }

  printf_xml(" />\n");
}

// Test a cipher...
int testCipher(struct sslCheckOptions *options, const SSL_METHOD *sslMethod)
{
    // Variables...
    int cipherStatus = 0;
    int status = true;
    int socketDescriptor = 0;
    SSL *ssl = NULL;
    BIO *cipherConnectionBio = NULL;
    int cipherbits = -1;
    uint32_t cipherid = 0;
    const SSL_CIPHER *sslCipherPointer = NULL;
    const char *cleanSslMethod = printableSslMethod(sslMethod);
    const char *ciphername = NULL;
    struct timeval tval_start = {0};
    unsigned int milliseconds_elapsed = 0;


    if (options->showTimes)
    {
        gettimeofday(&tval_start, NULL);
    }

    // Connect to host
    socketDescriptor = tcpConnect(options);
    if (socketDescriptor != 0)
    {
        if (setCipherSuite(options, sslMethod, options->cipherstring))
        {
            // Create SSL object...
            ssl = new_SSL(options->ctx);
            if (ssl != NULL)
            {
                // Connect socket and BIO
                cipherConnectionBio = newSocketBio(socketDescriptor);

                // Connect SSL and BIO
                SSL_set_bio(ssl, cipherConnectionBio, cipherConnectionBio);

                // This enables TLS SNI
                SSL_set_tlsext_host_name (ssl, options->sniname);

                // Against some servers, this is required for a successful SSL_connect(), below.
                SSL_set_options(ssl, SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION);

                // Connect SSL over socket
                cipherStatus = SSL_connect(ssl);
                printf_verbose("SSL_connect() returned: %d\n", cipherStatus);

                sslCipherPointer = SSL_get_current_cipher(ssl);
                if (sslCipherPointer == NULL) {
                  printf_verbose("SSL_get_current_cipher() returned NULL; this indicates that the server did not choose a cipher from our list (%s)\n", options->cipherstring);
                  SSL_shutdown(ssl);
                  FREE_SSL(ssl);
                  CLOSE(socketDescriptor);
                  return false;
                }

                cipherbits = SSL_CIPHER_get_bits(sslCipherPointer, NULL);
                cipherid = SSL_CIPHER_get_id(sslCipherPointer);
                cipherid = cipherid & 0x00ffffff;  // remove first byte which is the version (0x03 for TLSv1/SSLv3)

                if (options->ianaNames)
                {
                    ciphername = SSL_CIPHER_standard_name(sslCipherPointer);
                }
                else
                {
                    ciphername = SSL_CIPHER_get_name(sslCipherPointer);
                }
                

		// Timing
		if (options->showTimes) {
		  struct timeval tval_end = {0}, tval_elapsed = {0};

		  gettimeofday(&tval_end, NULL);
		  timersub(&tval_end, &tval_start, &tval_elapsed);
		  milliseconds_elapsed = tval_elapsed.tv_sec * 1000 + (int)tval_elapsed.tv_usec / 1000;
		}

                outputCipher(options, ssl, cleanSslMethod, cipherid, ciphername, cipherbits, 1, milliseconds_elapsed);

                // Disconnect SSL over socket
                const char *usedcipher = SSL_get_cipher_name(ssl);
                if(sslMethod == TLSv1_3_client_method())
                  cipherRemove(options->cipherstring, usedcipher);  // Remove cipher from TLSv1.3 list
                else {
                  // Using strcat rather than strncat to avoid a warning from GCC
                  strcat(options->cipherstring, ":!");
                  strncat(options->cipherstring, usedcipher, strlen(usedcipher));
                }
                SSL_shutdown(ssl);

                // Free SSL object
                FREE_SSL(ssl);
            }
            else
            {
                status = false;
                printf_error("Could not create SSL object.");
            }
        }
        else
        {
            status = false;
        }

        // Disconnect from host
        CLOSE(socketDescriptor);
    }

    // Could not connect
    else
        status = false;


    return status;
}

int checkCertificateProtocol(struct sslCheckOptions *options, const SSL_METHOD *sslMethod)
{
    int status = true;
    // Setup Context Object...
    options->ctx = new_CTX(sslMethod);
    if (options->ctx != NULL)
    {
        // SSL implementation bugs/workaround
        if (options->sslbugs)
            SSL_CTX_set_options(options->ctx, SSL_OP_ALL | 0);
        else
            SSL_CTX_set_options(options->ctx, 0);

        // Load Certs if required...
        if ((options->clientCertsFile != 0) || (options->privateKeyFile != 0))
            status = loadCerts(options);

        // Check the certificate, unless the client certificate couldn't be loaded
        if (status == true)
            status = checkCertificate(options, sslMethod);
    }

    // Error Creating Context Object
    else
    {
        printf_error("Could not create CTX object.");
        status = false;
    }
    return status;
}

// Report certificate weaknesses (key length and signing algorithm)
int checkCertificate(struct sslCheckOptions *options, const SSL_METHOD *sslMethod)
{
    int status = true;
    int socketDescriptor = 0;
    int keyBits;
    SSL *ssl = NULL;
    BIO *cipherConnectionBio = NULL;
    BIO *stdoutBIO = NULL;
    BIO *fileBIO = NULL;
    X509 *x509Cert = NULL;
    EVP_PKEY *publicKey = NULL;
    char certAlgorithm[80];
    X509_EXTENSION *extension = NULL;
    const X509_ALGOR *palg = NULL;
    const ASN1_OBJECT *paobj = NULL;

    // Connect to host
    socketDescriptor = tcpConnect(options);
    if (socketDescriptor != 0)
    {
        // Setup Context Object...
        options->ctx = new_CTX(sslMethod);
        if (options->ctx != NULL)
        {

            if (SSL_CTX_set_cipher_list(options->ctx, CIPHERSUITE_LIST_ALL) != 0)
            {
                // Load Certs if required...
                if ((options->clientCertsFile != 0) || (options->privateKeyFile != 0))
                    status = loadCerts(options);

                if (status == true)
                {
                    // Create SSL object...
                    ssl = new_SSL(options->ctx);
                    if (ssl != NULL)
                    {
                        // Connect socket and BIO
                        cipherConnectionBio = newSocketBio(socketDescriptor);

                        // Connect SSL and BIO
                        SSL_set_bio(ssl, cipherConnectionBio, cipherConnectionBio);

                        // Based on http://does-not-exist.org/mail-archives/mutt-dev/msg13045.html
                        // TLS Virtual-hosting requires that the server present the correct
                        // certificate; to do this, the ServerNameIndication TLS extension is used.
                        // If TLS is negotiated, and OpenSSL is recent enough that it might have
                        // support, and support was enabled when OpenSSL was built, mutt supports
                        // sending the hostname we think we're connecting to, so a server can send
                        // back the correct certificate.
                        // NB: finding a server which uses this for IMAP is problematic, so this is
                        // untested.  Please report success or failure!  However, this code change
                        // has worked fine in other projects to which the contributor has added it,
                        // or HTTP usage.
                        SSL_set_tlsext_host_name (ssl, options->sniname);

                        // Against some servers, this is required for a successful SSL_connect(), below.
                        SSL_set_options(ssl, SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION);

                        // Connect SSL over socket
                        SSL_connect(ssl);
                        // Setup BIO's
                        if (!xml_to_stdout) {
                            stdoutBIO = BIO_new(BIO_s_file());
                            BIO_set_fp(stdoutBIO, stdout, BIO_NOCLOSE);
                        }
                        if (options->xmlOutput)
                        {
                            fileBIO = BIO_new(BIO_s_file());
                            BIO_set_fp(fileBIO, options->xmlOutput, BIO_NOCLOSE);
                        }

                        // Get Certificate...
                        x509Cert = SSL_get1_peer_certificate(ssl);
                        if (x509Cert != NULL)
                        {
                            printf("\n  %sSSL Certificate:%s\n", COL_BLUE, RESET);
                            printf_xml("  <certificate type=\"short\">\n");
                            if (json_is_empty(json_get_array(options->json, "certificates"))) // Not if showCertificate() added it.
                                jsonAddCertificate(options, x509Cert, false);
                            // Cert Serial No. - Code adapted from OpenSSL's crypto/asn1/t_x509.c
                            if (!(X509_FLAG_COMPAT & X509_FLAG_NO_SERIAL))
                            {
                                BIO *bp;
                                bp = BIO_new_fp(stdout, BIO_NOCLOSE);
                                if (options->xmlOutput)

                                    if(NULL != bp)
                                        BIO_free(bp);
                                // We don't free the xml_bp because it will be used in the future
                            }

                            // Signature Algo...
                            if (!(X509_FLAG_COMPAT & X509_FLAG_NO_SIGNAME))
                            {
                                printf("Signature Algorithm: ");
                                X509_get0_signature(NULL, &palg, x509Cert);
                                X509_ALGOR_get0(&paobj, NULL, NULL, palg);
                                OBJ_obj2txt(certAlgorithm, sizeof(certAlgorithm), paobj, 0);
                                strtok(certAlgorithm, "\n");
                                if (strstr(certAlgorithm, "md5") || strstr(certAlgorithm, "sha1"))
                                {
                                    printf("%s%s%s\n", COL_RED, certAlgorithm, RESET);
                                }
                                else if (strstr(certAlgorithm, "sha512") || strstr(certAlgorithm, "sha256"))
                                {
                                    printf("%s%s%s\n", COL_GREEN, certAlgorithm, RESET);
                                }
                                else
                                {
                                    printf("%s\n", certAlgorithm);
                                }

                                if (options->xmlOutput)
                                {
                                    printf_xml("   <signature-algorithm>%s</signature-algorithm>\n", certAlgorithm);
                                }
                            }

                            // Public Key...
                            if (!(X509_FLAG_COMPAT & X509_FLAG_NO_PUBKEY))
                            {
                                publicKey = X509_get_pubkey(x509Cert);
                                if (publicKey == NULL)
                                {
                                    printf("Public Key: Could not load\n");
                                    printf_xml("   <pk error=\"true\" />\n");
                                }
                                else
                                {
                                    keyBits=EVP_PKEY_bits(publicKey);
                                    switch (EVP_PKEY_id(publicKey))
                                    {
                                        case EVP_PKEY_RSA:
                                            if (EVP_PKEY_get1_RSA(publicKey)!=NULL)
                                            {
                                                if (keyBits < 2048 )
                                                {
                                                    printf("RSA Key Strength:    %s%d%s\n", COL_RED, keyBits, RESET);
                                                }
                                                else if (keyBits >= 3072 )
                                                {
                                                    printf("RSA Key Strength:    %s%d%s\n", COL_GREEN, keyBits, RESET);
                                                }
                                                else
                                                {
                                                    printf("RSA Key Strength:    %d\n", keyBits);
                                                }

                                                printf_xml("   <pk error=\"false\" type=\"RSA\" bits=\"%d\" />\n", keyBits);
                                            }
                                            else
                                            {
                                                printf("    RSA Public Key: NULL\n");
                                            }
                                            printf("\n");
                                            break;
                                        case EVP_PKEY_DSA:
                                            if (EVP_PKEY_get1_DSA(publicKey)!=NULL)
                                            {
                                                // TODO - display key strength
                                                printf_xml("   <pk error=\"false\" type=\"DSA\" />\n");
                                                /* DSA_print(stdoutBIO, publicKey->pkey.dsa, 6); */
                                            }
                                            else
                                            {
                                                printf("    DSA Public Key: NULL\n");
                                            }
                                            break;
                                        case EVP_PKEY_EC:
                                            {
                                                EC_KEY *ec_key = EVP_PKEY_get1_EC_KEY(publicKey);
                                                if (ec_key != NULL)
                                                {
                                                    // We divide by two to get the symmetric key strength equivalent; this
                                                    // ensures consistency with the Server Key Exchange Group section.
                                                    int keyBits = EVP_PKEY_bits(publicKey) / 2;
                                                    const char *ec_group_name = OBJ_nid2sn(EC_GROUP_get_curve_name(EC_KEY_get0_group(ec_key)));
                                                    char *color = "";


                                                    if (keyBits < 112)
                                                        color = COL_RED;
                                                    else if (keyBits < 128)
                                                        color = COL_YELLOW;

                                                    printf("ECC Curve Name:      %s\n", ec_group_name);
                                                    printf("ECC Key Strength:    %s%d%s\n\n", color, keyBits, RESET);
                                                    printf_xml("   <pk error=\"false\" type=\"EC\" curve_name=\"%s\" bits=\"%d\" />\n", ec_group_name, keyBits);
                                                    EC_KEY_free(ec_key); ec_key = NULL;
                                                }
                                                else
                                                    printf("    EC Public Key: NULL\n");
                                            }
                                            break;
                                        default:
                                            {
                                                const char *type = EVP_PKEY_get0_type_name(publicKey);
                                                if (type != NULL && (strncmp(type, "ML-DSA-", 7) == 0 || strncmp(type, "SLH-DSA-", 8) == 0))
                                                {
                                                    printf("Post-Quantum Key:    %s%s%s\n\n", COL_GREEN, type, RESET);
                                                    printf_xml("   <pk error=\"false\" type=\"%s\" />\n", type);
                                                    break;
                                                }
                                            }
                                            printf("    Public Key: Unknown\n");
                                            printf_xml("   <pk error=\"true\" type=\"unknown\" />\n");
                                            break;
                                    }

                                    EVP_PKEY_free(publicKey);
                                }
                            }

                            // SSL Certificate Issuer...
                            if (!(X509_FLAG_COMPAT & X509_FLAG_NO_ISSUER))
                            {
                                int cnindex;
                                X509_NAME *subj;
                                X509_NAME_ENTRY *e;
                                ASN1_STRING *d;
                                const char *subject;
                                const char *issuer;
                                char *subject_name = NULL;

                                // Get SSL cert CN
                                cnindex = -1;
                                subj = X509_get_subject_name(x509Cert);
                                cnindex = X509_NAME_get_index_by_NID(subj, NID_commonName, cnindex);

                                // Use the full name if there is no CN or more than one CN.
                                if (cnindex == -1 || X509_NAME_get_index_by_NID(subj, NID_commonName, cnindex) != -1)
                                {
                                    subject_name = X509_NAME_oneline(subj, NULL, 0);
                                    subject = subject_name;
                                    printf("Subject:  %s\n", subject);
                                    printf_xml("   <subject><![CDATA[%s]]></subject>\n", subject);

                                }
                                else
                                {
                                    e = X509_NAME_get_entry(subj, cnindex);
                                    d = X509_NAME_ENTRY_get_data(e);
                                    subject = (const char *) ASN1_STRING_get0_data(d);
                                    printf("Subject:  %s\n", subject);
                                    printf_xml("   <subject><![CDATA[%s]]></subject>\n", subject);
                                }

                                // Get certificate altnames if supported
                                if (!(X509_FLAG_COMPAT & X509_FLAG_NO_EXTENSIONS))
                                {
                                    if (sk_X509_EXTENSION_num(X509_get0_extensions(x509Cert)) > 0)
                                    {
                                        cnindex = X509_get_ext_by_NID (x509Cert, NID_subject_alt_name, -1);
                                        if (cnindex != -1)
                                        {
                                            extension = X509v3_get_ext(X509_get0_extensions(x509Cert),cnindex);

                                            printf("Altnames: ");
                                            if (!X509V3_EXT_print(stdoutBIO, extension, X509_FLAG_COMPAT, 0))
                                            {
                                                ASN1_STRING_print(stdoutBIO, X509_EXTENSION_get_data(extension));
                                            }
                                            if (options->xmlOutput)
                                            {
                                                printf_xml("   <altnames><![CDATA[");
                                                if (!X509V3_EXT_print(fileBIO, extension, X509_FLAG_COMPAT, 0))
                                                    ASN1_STRING_print(fileBIO, X509_EXTENSION_get_data(extension));
                                            }
                                            printf_xml("]]></altnames>\n");
                                            printf("\n");
                                        }
                                    }
                                }

                                // Get SSL cert issuer
                                cnindex = -1;
                                subj = X509_get_issuer_name(x509Cert);
                                cnindex = X509_NAME_get_index_by_NID(subj, NID_commonName, cnindex);

                                // Keep all issuer CNs too, using the same format as the subject.
                                if (cnindex == -1 || X509_NAME_get_index_by_NID(subj, NID_commonName, cnindex) != -1)
                                {
                                    char *issuer = X509_NAME_oneline(X509_get_issuer_name(x509Cert), NULL, 0);
                                    char *color = "";
                                    int self_signed = 0;

                                    if ((subject != NULL) && (strcmp(subject, issuer) == 0)) {
                                        color = COL_RED;
                                        self_signed = 1;
                                    }
                                    printf("%sIssuer:   %s%s\n", color, issuer, RESET);
                                    printf_xml("   <issuer><![CDATA[%s]]></issuer>\n", issuer);

                                    if (self_signed) {
                                        printf_xml("   <self-signed>true</self-signed>\n");
                                    }
                                    else {
                                        printf_xml("   <self-signed>false</self-signed>\n");
                                    }
                                    OPENSSL_free(issuer);
                                }
                                else
                                {
                                    e = X509_NAME_get_entry(subj, cnindex);
                                    d = X509_NAME_ENTRY_get_data(e);
                                    issuer = (const char *) ASN1_STRING_get0_data(d);

                                    // If issuer is same as hostname we scanned or is *, flag as self-signed
                                    if (
                                            strcmp(issuer, options->host) == 0
                                            || strcmp(issuer, subject) == 0
                                            || strcmp(issuer, "*") == 0
                                       )
                                    {
                                        printf("Issuer:   %s%s%s\n", COL_RED, issuer, RESET);
                                        printf_xml("   <issuer><![CDATA[%s]]></issuer>\n", issuer);
                                        printf_xml("   <self-signed>true</self-signed>\n");

                                    }
                                    else
                                    {
                                        printf("Issuer:   %s\n", issuer);
                                        printf_xml("   <issuer><![CDATA[%s]]></issuer>\n", issuer);
                                        printf_xml("   <self-signed>false</self-signed>\n");
                                    }
                                }
                                OPENSSL_free(subject_name);
                            }

                            // Check for certificate expiration
                            time_t *ptime;
                            int timediff;
                            ptime = NULL;

                            printf("\nNot valid before: ");
                            timediff = X509_cmp_time(X509_get0_notBefore(x509Cert), ptime);
                            // Certificate isn't valid yet
                            if (timediff > 0)
                            {
                                printf("%s", COL_RED);
                            }
                            else
                            {
                                printf("%s", COL_GREEN);
                            }
                            ASN1_TIME_print(stdoutBIO, X509_get0_notBefore(x509Cert));
                            printf("%s", RESET);

                            if (options->xmlOutput) {
                                printf_xml("   <not-valid-before>");
                                ASN1_TIME_print(fileBIO, X509_get0_notBefore(x509Cert));
                                printf_xml("</not-valid-before>\n");
                                if (timediff > 0)
                                {
                                    printf_xml("   <not-yet-valid>true</not-yet-valid>\n");
                                }
                                else
                                {
                                    printf_xml("   <not-yet-valid>false</not-yet-valid>\n");
                                }
                            }

                            printf("\nNot valid after:  ");
                            timediff = X509_cmp_time(X509_get0_notAfter(x509Cert), ptime);
                            // Certificate has expired
                            if (timediff < 0)
                            {
                                printf("%s", COL_RED);
                            }
                            else
                            {
                                printf("%s", COL_GREEN);
                            }
                            ASN1_TIME_print(stdoutBIO, X509_get0_notAfter(x509Cert));
                            printf("%s", RESET);
                            if (options->xmlOutput) {
                                printf_xml("   <not-valid-after>");
                                ASN1_TIME_print(fileBIO, X509_get0_notAfter(x509Cert));
                                printf_xml("</not-valid-after>\n");
                                if (timediff < 0)
                                {
                                    printf_xml("   <expired>true</expired>\n");
                                }
                                else
                                {
                                    printf_xml("   <expired>false</expired>\n");
                                }
                            }
                            printf("\n");

                            // Free X509 Certificate...
                            X509_free(x509Cert);
                            // This is abusing status a bit, but means that we'll only get the cert once
                            status = false;

                            printf_xml("  </certificate>\n");
                        }

                        else {
                            printf("    Unable to parse certificate\n");
                        }

                        // Free BIO
                        BIO_free(stdoutBIO);
                        if (options->xmlOutput)
                            BIO_free(fileBIO);

                        // Disconnect SSL over socket
                        SSL_shutdown(ssl);
                        // Free SSL object
                        FREE_SSL(ssl);
                    }
                    else
                    {
                        status = false;
                        printf_error("Could not create SSL object.");
                    }
                }
            }
            else
            {
                status = false;
                printf_error("Could not set cipher.");
            }

            // Free CTX Object
            FREE_CTX(options->ctx);
        }
        // Error Creating Context Object
        else
        {
            status = false;
            printf_error("Could not create CTX object.");
        }

        // Disconnect from host
        close(socketDescriptor);
    }

    // Could not connect
    else
        status = false;

    return status;
}

// Request a stapled OCSP request from the server.
int ocspRequest(struct sslCheckOptions *options)
{
    int cipherStatus = 0;
    int status = true;
    int socketDescriptor = 0;
    SSL *ssl = NULL;
    BIO *cipherConnectionBio = NULL;
    BIO *stdoutBIO = NULL;
    BIO *fileBIO = NULL;
    const SSL_METHOD *sslMethod = NULL;

    // Connect to host
    socketDescriptor = tcpConnect(options);
    if (socketDescriptor != 0)
    {
        // Setup Context Object...
        if( options->sslVersion == ssl_v2 || options->sslVersion == ssl_v3) {
            printf_verbose("sslMethod = SSLv23_method()");
            sslMethod = SSLv23_method();
        }
        else if( options->sslVersion == tls_v11) {
            printf_verbose("sslMethod = TLSv1_1_method()");
            sslMethod = TLSv1_1_method();
        }
        else if( options->sslVersion == tls_v12) {
            printf_verbose("sslMethod = TLSv1_2_method()");
            sslMethod = TLSv1_2_method();
        }
        else if( options->sslVersion == tls_v13) {
            printf_verbose("sslMethod = TLSv1_3_method()");
            sslMethod = TLSv1_3_method();
        }
        else {
            printf_verbose("sslMethod = TLS_method()\n");
            sslMethod = TLS_method();
        }
        options->ctx = new_CTX(sslMethod);
        if (options->ctx != NULL)
        {

            if (SSL_CTX_set_cipher_list(options->ctx, CIPHERSUITE_LIST_ALL) != 0)
            {
                // Load Certs if required...
                if ((options->clientCertsFile != 0) || (options->privateKeyFile != 0))
                    status = loadCerts(options);

                if (status == true)
                {
                    // Create SSL object...
                    ssl = new_SSL(options->ctx);
                    if (ssl != NULL)
                    {
                        // Connect socket and BIO
                        cipherConnectionBio = newSocketBio(socketDescriptor);

                        // Connect SSL and BIO
                        SSL_set_bio(ssl, cipherConnectionBio, cipherConnectionBio);

                        // Based on http://does-not-exist.org/mail-archives/mutt-dev/msg13045.html
                        // TLS Virtual-hosting requires that the server present the correct
                        // certificate; to do this, the ServerNameIndication TLS extension is used.
                        // If TLS is negotiated, and OpenSSL is recent enough that it might have
                        // support, and support was enabled when OpenSSL was built, mutt supports
                        // sending the hostname we think we're connecting to, so a server can send
                        // back the correct certificate.
                        // NB: finding a server which uses this for IMAP is problematic, so this is
                        // untested.  Please report success or failure!  However, this code change
                        // has worked fine in other projects to which the contributor has added it,
                        // or HTTP usage.
                        SSL_set_tlsext_host_name (ssl, options->sniname);
			SSL_set_tlsext_status_type(ssl, TLSEXT_STATUSTYPE_ocsp);
			SSL_CTX_set_tlsext_status_cb(options->ctx, ocsp_resp_cb);
			SSL_CTX_set_tlsext_status_arg(options->ctx, options);
                        
			// Connect SSL over socket
                        cipherStatus = SSL_connect(ssl);
                        if (cipherStatus == 1)
                        {
                            // Setup BIO's
                            if (!xml_to_stdout) {
                                stdoutBIO = BIO_new(BIO_s_file());
                                BIO_set_fp(stdoutBIO, stdout, BIO_NOCLOSE);
                            }
                            if (options->xmlOutput)
                            {
                                fileBIO = BIO_new(BIO_s_file());
                                BIO_set_fp(fileBIO, options->xmlOutput, BIO_NOCLOSE);
                            }

                            // Free BIO
                            BIO_free(stdoutBIO);
                            if (options->xmlOutput)
                                BIO_free(fileBIO);

                            // Disconnect SSL over socket
                            SSL_shutdown(ssl);
                        }
                        else
                        {
                            printf("\n%sFailed to connect to get OCSP status.%s\n", COL_RED, RESET);
                            if (options->json)
                                json_add_string(json_get_array(options->json, "errors"), NULL, "Failed to connect to get OCSP status.");
                            printf("Most likely cause is server not supporting %s, try manually specifying version\n", printableSslMethod(sslMethod));
                        }
                        // Free SSL object
                        FREE_SSL(ssl);
                    }
                    else
                    {
                        status = false;
                        printf_error("Could not create SSL object.");
                    }
                }
            }
            else
            {
                status = false;
                printf_error("Could not set cipher.");
            }

            // Free CTX Object
            FREE_CTX(options->ctx);
        }
        // Error Creating Context Object
        else
        {
            status = false;
            printf_error("Could not create CTX object.");
        }

        // Disconnect from host
        close(socketDescriptor);
    }

    // Could not connect
    else
        status = false;

    return status;
}

static int ocsp_resp_cb(SSL *s, void *arg) {
    struct sslCheckOptions *options = arg;
    const unsigned char *p = NULL;
    int len = 0;
    OCSP_RESPONSE *o = NULL;
    BIO *bp = xml_to_stdout ? BIO_new(BIO_s_null()) : BIO_new_fp(stdout, BIO_NOCLOSE);
    int i = 0;
    long l = 0;
    OCSP_CERTID *cid = NULL;
    OCSP_BASICRESP *br = NULL;
    OCSP_RESPID *rid = NULL;
    OCSP_RESPDATA *rd = NULL;
    OCSP_CERTSTATUS *cst = NULL;
    OCSP_REVOKEDINFO *rev = NULL;
    OCSP_SINGLERESP *single = NULL;
    OCSP_RESPBYTES *rb = NULL;


    len = SSL_get_tlsext_status_ocsp_resp(s, &p);
    struct json *ocsp = json_add_object(options->json, "ocsp");
    json_add_bool(ocsp, "stapled", p != NULL);
    json_add_array(ocsp, "responses");
    if (p == NULL) {
        BIO_puts(bp, "No OCSP response received.\n\n");
        goto err;
    }

    o = d2i_OCSP_RESPONSE(NULL, &p, len);
    if (o == NULL) {
        BIO_puts(bp, "OCSP response parse error\n");
        BIO_dump_indent(bp, (char *)p, len, 4);
        goto err;
    }

    rb = o->responseBytes;
    l = ASN1_ENUMERATED_get(o->responseStatus);
    if (BIO_printf(bp, "OCSP Response Status: %s (0x%lx)\n",
                   OCSP_response_status_str(l), l) <= 0)
        goto err;
    if (rb == NULL)
        return 1;
    if (BIO_puts(bp, "Response Type: ") <= 0)
        goto err;
    if (i2a_ASN1_OBJECT(bp, rb->responseType) <= 0)
        goto err;
    if (OBJ_obj2nid(rb->responseType) != NID_id_pkix_OCSP_basic) {
        BIO_puts(bp, " (unknown response type)\n");
        return 1;
    }

    if ((br = OCSP_response_get1_basic(o)) == NULL)
        goto err;
    rd = &br->tbsResponseData;
    l = ASN1_INTEGER_get(rd->version);
    if (BIO_printf(bp, "\nVersion: %lu (0x%lx)\n", l + 1, l) <= 0)
        goto err;
    if (BIO_puts(bp, "Responder Id: ") <= 0)
        goto err;

    rid = &rd->responderId;
    switch (rid->type) {
    case V_OCSP_RESPID_NAME:
        X509_NAME_print_ex(bp, rid->value.byName, 0, XN_FLAG_ONELINE);
        break;
    case V_OCSP_RESPID_KEY:
        i2a_ASN1_STRING(bp, rid->value.byKey, 0);
        break;
    }

    if (BIO_printf(bp, "\nProduced At: ") <= 0)
        goto err;
    if (!ASN1_GENERALIZEDTIME_print(bp, rd->producedAt))
        goto err;
    if (BIO_printf(bp, "\nResponses:\n") <= 0)
        goto err;
    for (i = 0; i < sk_OCSP_SINGLERESP_num(rd->responses); i++) {
        if (!sk_OCSP_SINGLERESP_value(rd->responses, i))
            continue;
        single = sk_OCSP_SINGLERESP_value(rd->responses, i);
        cid = single->certId;
        if (ocsp_certid_print(bp, cid, 4) <= 0)
            goto err;
        cst = single->certStatus;
        struct json *response = json_add_item(ocsp, "responses");
        json_add_string(response, "status", OCSP_cert_status_str(cst->type));
        json_add_bool(response, "verified", false); // As stapled by the server: its signature is not checked.
        if (cst->type == V_OCSP_CERTSTATUS_REVOKED)
            jsonAddTime(response, "revoked", cst->value.revoked->revocationTime);
        jsonAddTime(response, "this_update", single->thisUpdate);
        if (single->nextUpdate) // Without this, ASN1_TIME_to_tm() would give the current time.
            jsonAddTime(response, "next_update", single->nextUpdate);
        if (BIO_puts(bp, "    Cert Status: ") <= 0)
            goto err;
        if (cst->type == V_OCSP_CERTSTATUS_GOOD) {
          if (BIO_printf(bp, "%s%s%s", COL_GREEN, OCSP_cert_status_str(cst->type), RESET) <= 0)
                goto err;
	} else if (cst->type == V_OCSP_CERTSTATUS_REVOKED) {
            if (BIO_printf(bp, "%s%s%s", COL_RED, OCSP_cert_status_str(cst->type), RESET) <= 0)
                goto err;
            rev = cst->value.revoked;
            if (BIO_printf(bp, "\n    Revocation Time: ") <= 0)
                goto err;
            if (!ASN1_GENERALIZEDTIME_print(bp, rev->revocationTime))
                goto err;
            if (rev->revocationReason) {
                l = ASN1_ENUMERATED_get(rev->revocationReason);
                if (BIO_printf(bp,
                               "\n    Revocation Reason: %s (0x%lx)",
                               OCSP_crl_reason_str(l), l) <= 0)
                    goto err;
            }
        } else {
	  if (BIO_printf(bp, "%s%s%s", COL_YELLOW, OCSP_cert_status_str(cst->type), RESET) <= 0)
	    goto err;
	}
        if (BIO_printf(bp, "\n    This Update: ") <= 0)
            goto err;
        if (!ASN1_GENERALIZEDTIME_print(bp, single->thisUpdate))
            goto err;
        if (single->nextUpdate) {
            if (BIO_printf(bp, "\n    Next Update: ") <= 0)
                goto err;
            if (!ASN1_GENERALIZEDTIME_print(bp, single->nextUpdate))
                goto err;
        }
        if (BIO_write(bp, "\n", 1) <= 0)
            goto err;

        if (!X509V3_extensions_print(bp,
                                     "Response Single Extensions",
                                     single->singleExtensions, 0, 4))
            goto err;
        if (BIO_write(bp, "\n", 1) <= 0)
            goto err;
    }
    /*
    if (!X509V3_extensions_print(bp, "Response Extensions",
                                 rd->responseExtensions, 0, 4))
        goto err;
    if (X509_signature_print(bp, &br->signatureAlgorithm, br->signature) <= 0)
        goto err;

    for (i = 0; i < sk_X509_num(br->certs); i++) {
        X509_print(bp, sk_X509_value(br->certs, i));
        PEM_write_bio_X509(bp, sk_X509_value(br->certs, i));
    }
    */
 err:
  if (o != NULL) { OCSP_RESPONSE_free(o); o = NULL; }
  BIO_free(bp);
  return 1;
}

int ocsp_certid_print(BIO *bp, OCSP_CERTID *a, int indent)
{
    BIO_printf(bp, "%*sCertificate ID:\n", indent, "");
    indent += 2;
    BIO_printf(bp, "%*sHash Algorithm: ", indent, "");
    i2a_ASN1_OBJECT(bp, a->hashAlgorithm.algorithm);
    BIO_printf(bp, "\n%*sIssuer Name Hash: ", indent, "");
    i2a_ASN1_STRING(bp, &a->issuerNameHash, 0);
    BIO_printf(bp, "\n%*sIssuer Key Hash: ", indent, "");
    i2a_ASN1_STRING(bp, &a->issuerKeyHash, 0);
    BIO_printf(bp, "\n%*sSerial Number: ", indent, "");
    i2a_ASN1_INTEGER(bp, &a->serialNumber);
    BIO_printf(bp, "\n");
    return 1;
}

// Print out the full certificate
int showCertificate(struct sslCheckOptions *options)
{
    // Variables...
    int cipherStatus = 0;
    int status = true;
    int socketDescriptor = 0;
    SSL *ssl = NULL;
    BIO *cipherConnectionBio = NULL;
    BIO *stdoutBIO = NULL;
    BIO *fileBIO = NULL;
    X509 *x509Cert = NULL;
    EVP_PKEY *publicKey = NULL;
    const SSL_METHOD *sslMethod = NULL;
    ASN1_OBJECT *asn1Object = NULL;
    X509_EXTENSION *extension = NULL;
    char buffer[1024];
    long tempLong = 0;
    int tempInt = 0;
    int tempInt2 = 0;
    long verifyError = 0;

    // Connect to host
    socketDescriptor = tcpConnect(options);
    if (socketDescriptor != 0)
    {

        // Setup Context Object...
        if( options->sslVersion == ssl_v2 || options->sslVersion == ssl_v3) {
            printf_verbose("sslMethod = SSLv23_method()");
            sslMethod = SSLv23_method();
        }
        else if( options->sslVersion == tls_v11) {
            printf_verbose("sslMethod = TLSv1_1_method()");
            sslMethod = TLSv1_1_method();
        }
        else if( options->sslVersion == tls_v12) {
            printf_verbose("sslMethod = TLSv1_2_method()");
            sslMethod = TLSv1_2_method();
        }
        else if( options->sslVersion == tls_v13) {
            printf_verbose("sslMethod = TLSv1_3_method()");
            sslMethod = TLSv1_3_method();
        }
        else {
            printf_verbose("sslMethod = TLS_method()\n");
            sslMethod = TLS_method();
        }
        options->ctx = new_CTX(sslMethod);
        if (options->ctx != NULL)
        {
            if (SSL_CTX_set_cipher_list(options->ctx, CIPHERSUITE_LIST_ALL) != 0)
            {
                // Load Certs if required...
                if ((options->clientCertsFile != 0) || (options->privateKeyFile != 0))
                    status = loadCerts(options);

                if (status == true)
                {
                    // Create SSL object...
                    ssl = new_SSL(options->ctx);
                    if (ssl != NULL)
                    {
                        // Connect socket and BIO
                        cipherConnectionBio = newSocketBio(socketDescriptor);

                        // Connect SSL and BIO
                        SSL_set_bio(ssl, cipherConnectionBio, cipherConnectionBio);

                        // Based on http://does-not-exist.org/mail-archives/mutt-dev/msg13045.html
                        // TLS Virtual-hosting requires that the server present the correct
                        // certificate; to do this, the ServerNameIndication TLS extension is used.
                        // If TLS is negotiated, and OpenSSL is recent enough that it might have
                        // support, and support was enabled when OpenSSL was built, mutt supports
                        // sending the hostname we think we're connecting to, so a server can send
                        // back the correct certificate.
                        // NB: finding a server which uses this for IMAP is problematic, so this is
                        // untested.  Please report success or failure!  However, this code change
                        // has worked fine in other projects to which the contributor has added it,
                        // or HTTP usage.
                        SSL_set_tlsext_host_name (ssl, options->sniname);

                        // Connect SSL over socket
                        cipherStatus = SSL_connect(ssl);
                        if (cipherStatus == 1)
                        {
                            // Setup BIO's
                            if (!xml_to_stdout) {
                                stdoutBIO = BIO_new(BIO_s_file());
                                BIO_set_fp(stdoutBIO, stdout, BIO_NOCLOSE);
                            }
                            if (options->xmlOutput)
                            {
                                fileBIO = BIO_new(BIO_s_file());
                                BIO_set_fp(fileBIO, options->xmlOutput, BIO_NOCLOSE);
                            }

                            // Get certificate(s) chain
                            STACK_OF(X509) *certificatesChain;

                            if (options->showCertificates == true)
                            {
                                certificatesChain = SSL_get_peer_cert_chain(ssl);   
                            }
                            else
                            {                                
                                X509 *peerCertificate = SSL_get1_peer_certificate(ssl);
                                certificatesChain = sk_X509_new_null();
                                sk_X509_push(certificatesChain, peerCertificate);
                            }

                            for (int cert_index = 0; cert_index < sk_X509_num(certificatesChain); cert_index++)
                            {
                                // Get Certificate...
                                printf("\n  %sSSL Certificate: %s\n", COL_BLUE, RESET);
                                printf_xml("  <certificate type=\"full\">\n");

                                x509Cert = sk_X509_value(certificatesChain, cert_index);

                                if (x509Cert != NULL)
                                {

                                    jsonAddCertificate(options, x509Cert, true);

                                    // Print a base64 blob version of the cert
                                    printf("    Certificate blob:\n");
                                    PEM_write_bio_X509(stdoutBIO,x509Cert);
                                    if (options->xmlOutput)
                                    {
                                        printf_xml("   <certificate-blob>\n");
                                        PEM_write_bio_X509(fileBIO,x509Cert);
                                        printf_xml("   </certificate-blob>\n");
                                    }

                                    // SSL_set_verify(ssl, SSL_VERIFY_NONE|SSL_VERIFY_CLIENT_ONCE, NULL);

                                    // X509_print_ex(bp, x509Cert, 0, 0);

                                    // Cert Version
                                    if (!(X509_FLAG_COMPAT & X509_FLAG_NO_VERSION))
                                    {
                                        tempLong = X509_get_version(x509Cert);
                                        printf("    Version: %lu\n", tempLong);
                                        printf_xml("   <version>%lu</version>\n", tempLong);
                                    }

                                    // Cert Serial No. - Code adapted from OpenSSL's crypto/asn1/t_x509.c
                                    if (!(X509_FLAG_COMPAT & X509_FLAG_NO_SERIAL))
                                    {
                                        ASN1_INTEGER *bs;
                                        BIO *bp;
                                        BIO *xml_bp;
                                        bp = xml_to_stdout ? BIO_new(BIO_s_null()) : BIO_new_fp(stdout, BIO_NOCLOSE);
                                        if (options->xmlOutput)
                                            xml_bp = BIO_new_fp(options->xmlOutput, BIO_NOCLOSE);
                                        long l;
                                        int i;
                                        const char *neg;
                                        bs=X509_get_serialNumber(x509Cert);

                                        if (BIO_write(bp,"    Serial Number:",18) <= 0)
                                            return(1);

                                        if (bs->length <= 4)
                                        {
                                            l=ASN1_INTEGER_get(bs);
                                            if (l < 0)
                                            {
                                                l= -l;
                                                neg="-";
                                            }
                                            else
                                                neg="";
                                            if (BIO_printf(bp," %s%lu (%s0x%lx)\n",neg,l,neg,l) <= 0)
                                                return(1);
                                            if (options->xmlOutput)
                                                if (BIO_printf(xml_bp,"   <serial>%s%lu (%s0x%lx)</serial>\n",neg,l,neg,l) <= 0)
                                                    return(1);
                                        }
                                        else
                                        {
                                            neg=(bs->type == V_ASN1_NEG_INTEGER)?" (Negative)":"";
                                            if (BIO_printf(bp,"%1s%s","",neg) <= 0)
                                                return(1);

                                            if (options->xmlOutput)
                                                if (BIO_printf(xml_bp,"   <serial>") <= 0)
                                                    return(1);

                                            for (i=0; i<bs->length; i++)
                                            {
                                                if (BIO_printf(bp,"%02x%c",bs->data[i],
                                                               ((i+1 == bs->length)?'\n':':')) <= 0)
                                                    return(1);
                                                if (options->xmlOutput) {
                                                    if (i+1 == bs->length)
                                                    {
                                                        if (BIO_printf(xml_bp,"%02x",bs->data[i]) <= 0)
                                                            return(1);
                                                    }
                                                    else
                                                    {
                                                        if (BIO_printf(xml_bp,"%02x%c",bs->data[i], ':') <= 0)
                                                            return(1);
                                                    }
                                                }
                                            }

                                            if (options->xmlOutput)
                                                if (BIO_printf(xml_bp,"</serial>\n") <= 0)
                                                    return(1);

                                        }
                                        if(NULL != bp)
                                            BIO_free(bp);
                                        // We don't free the xml_bp because it will be used in the future
                                    }

                                    // Signature Algo...
                                    if (!(X509_FLAG_COMPAT & X509_FLAG_NO_SIGNAME))
                                    {
                                        X509_signature_print(stdoutBIO, X509_get0_tbs_sigalg(x509Cert), NULL);
                                        /*                                    printf("    Signature Algorithm: ");
                                                                            i2a_ASN1_OBJECT(stdoutBIO, X509_get0_tbs_sigalg(x509Cert));
                                                                            printf("\n");
                                        */
                                        if (options->xmlOutput)
                                        {
                                            printf_xml("   <signature-algorithm>");
                                            X509_signature_print(fileBIO, X509_get0_tbs_sigalg(x509Cert), NULL);
                                            printf_xml("</signature-algorithm>\n");
                                        }
                                    }

                                    // SSL Certificate Issuer...
                                    if (!(X509_FLAG_COMPAT & X509_FLAG_NO_ISSUER))
                                    {
                                        X509_NAME_oneline(X509_get_issuer_name(x509Cert), buffer, sizeof(buffer) - 1);
                                        printf("    Issuer: %s\n", buffer);
                                        printf_xml("   <issuer><![CDATA[%s]]></issuer>\n", buffer);
                                    }

                                    // Validity...
                                    if (!(X509_FLAG_COMPAT & X509_FLAG_NO_VALIDITY))
                                    {
                                        printf("    Not valid before: ");
                                        ASN1_TIME_print(stdoutBIO, X509_get0_notBefore(x509Cert));
                                        if (options->xmlOutput)
                                        {
                                            printf_xml("   <not-valid-before>");
                                            ASN1_TIME_print(fileBIO, X509_get0_notBefore(x509Cert));
                                            printf_xml("</not-valid-before>\n");
                                        }
                                        printf("\n    Not valid after: ");
                                        ASN1_TIME_print(stdoutBIO, X509_get0_notAfter(x509Cert));
                                        printf("\n");
                                        if (options->xmlOutput)
                                        {
                                            printf_xml("   <not-valid-after>");
                                            ASN1_TIME_print(fileBIO, X509_get0_notAfter(x509Cert));
                                            printf_xml("</not-valid-after>\n");
                                        }
                                    }

                                    // SSL Certificate Subject...
                                    if (!(X509_FLAG_COMPAT & X509_FLAG_NO_SUBJECT))
                                    {
                                        X509_NAME_oneline(X509_get_subject_name(x509Cert), buffer, sizeof(buffer) - 1);
                                        printf("    Subject: %s\n", buffer);
                                        printf_xml("   <subject><![CDATA[%s]]></subject>\n", buffer);
                                    }

                                    // Public Key Algo...
                                    if (!(X509_FLAG_COMPAT & X509_FLAG_NO_PUBKEY))
                                    {
                                        printf("    Public Key Algorithm: ");
                                        ASN1_OBJECT *xpoid = NULL;
                                        i2a_ASN1_OBJECT(stdoutBIO, xpoid);
                                        printf("\n");
                                        if (options->xmlOutput)
                                        {
                                            printf_xml("   <pk-algorithm>");
                                            i2a_ASN1_OBJECT(fileBIO, xpoid);
                                            printf_xml("</pk-algorithm>\n");
                                        }

                                        // Public Key...
                                        publicKey = X509_get_pubkey(x509Cert);
                                        if (publicKey == NULL)
                                        {
                                            printf("    Public Key: Could not load\n");
                                            printf_xml("   <pk error=\"true\" />\n");
                                        }
                                        else
                                        {
                                            switch (EVP_PKEY_id(publicKey))
                                            {
                                            case EVP_PKEY_RSA:
                                                if (EVP_PKEY_get1_RSA(publicKey)!=NULL)
                                                {
                                                    printf("    RSA Public Key: (%d bit)\n", EVP_PKEY_bits(publicKey));
                                                    printf_xml("   <pk error=\"false\" type=\"RSA\" bits=\"%d\">\n", EVP_PKEY_bits(publicKey));
                                                    RSA_print(stdoutBIO, EVP_PKEY_get1_RSA(publicKey), 6);
                                                    if (options->xmlOutput)
                                                    {
                                                        RSA_print(fileBIO, EVP_PKEY_get1_RSA(publicKey), 4);
                                                        printf_xml("   </pk>\n");
                                                    }
                                                }
                                                else
                                                {
                                                    printf("    RSA Public Key: NULL\n");
                                                }
                                                break;
                                            case EVP_PKEY_DSA:
                                                if (EVP_PKEY_get1_DSA(publicKey)!=NULL)
                                                {
                                                    printf("    DSA Public Key:\n");
                                                    printf_xml("   <pk error=\"false\" type=\"DSA\">\n");
                                                    DSA_print(stdoutBIO, EVP_PKEY_get1_DSA(publicKey), 6);
                                                    if (options->xmlOutput)
                                                    {
                                                        DSA_print(fileBIO, EVP_PKEY_get1_DSA(publicKey), 4);
                                                        printf_xml("   </pk>\n");
                                                    }
                                                }
                                                else
                                                {
                                                    printf("    DSA Public Key: NULL\n");
                                                }
                                                break;
                                            case EVP_PKEY_EC:
                                                if (EVP_PKEY_get1_EC_KEY(publicKey)!=NULL)
                                                {
                                                    printf("    EC Public Key:\n");
                                                    printf_xml("   <pk error=\"false\" type=\"EC\">\n");
                                                    EC_KEY_print(stdoutBIO, EVP_PKEY_get1_EC_KEY(publicKey), 6);
                                                    if (options->xmlOutput)
                                                    {
                                                        EC_KEY_print(fileBIO, EVP_PKEY_get1_EC_KEY(publicKey), 4);
                                                        printf_xml("   </pk>\n");
                                                    }
                                                }
                                                else
                                                {
                                                    printf("    EC Public Key: NULL\n");
                                                }
                                                break;
                                            default:
                                                printf("    Public Key: Unknown\n");
                                                printf_xml("   <pk error=\"true\" type=\"unknown\" />\n");
                                                break;
                                            }

                                            EVP_PKEY_free(publicKey);
                                        }
                                    }

                                    // X509 v3...
                                    if (!(X509_FLAG_COMPAT & X509_FLAG_NO_EXTENSIONS))
                                    {
                                        if (sk_X509_EXTENSION_num(X509_get0_extensions(x509Cert)) > 0)
                                        {
                                            printf("    X509v3 Extensions:\n");
                                            printf_xml("   <X509v3-Extensions>\n");
                                            for (tempInt = 0; tempInt < sk_X509_EXTENSION_num(X509_get0_extensions(x509Cert)); tempInt++)
                                            {
                                                // Get Extension...
                                                extension = sk_X509_EXTENSION_value(X509_get0_extensions(x509Cert), tempInt);

                                                // Print Extension name...
                                                printf("      ");
                                                asn1Object = X509_EXTENSION_get_object(extension);
                                                i2a_ASN1_OBJECT(stdoutBIO, asn1Object);
                                                tempInt2 = X509_EXTENSION_get_critical(extension);
                                                BIO_printf(stdoutBIO, ": %s\n", tempInt2 ? "critical" : "");
                                                if (options->xmlOutput)
                                                {
                                                    printf_xml("    <extension name=\"");
                                                    i2a_ASN1_OBJECT(fileBIO, asn1Object);
                                                    BIO_printf(fileBIO, "\"%s><![CDATA[", tempInt2 ? " level=\"critical\"" : "");
                                                }

                                                // Print Extension value...
                                                if (!X509V3_EXT_print(stdoutBIO, extension, X509_FLAG_COMPAT, 8))
                                                {
                                                    printf("        ");
                                                    ASN1_STRING_print(stdoutBIO, X509_EXTENSION_get_data(extension));
                                                }
                                                if (options->xmlOutput)
                                                {
                                                    if (!X509V3_EXT_print(fileBIO, extension, X509_FLAG_COMPAT, 0))
                                                        ASN1_STRING_print(stdoutBIO, X509_EXTENSION_get_data(extension));
                                                    printf_xml("]]></extension>\n");
                                                }
                                                printf("\n");
                                            }
                                            printf_xml("   </X509v3-Extensions>\n");
                                        }
                                    }

                                    // Verify Certificate...
                                    printf("  Verify m:\n");
                                    verifyError = SSL_get_verify_result(ssl);
                                    if (verifyError == X509_V_OK)
                                    {
                                        printf("    Certificate passed verification\n");
                                    }
                                    else
                                    {
                                        printf("    %s\n", X509_verify_cert_error_string(verifyError));
                                    }

                                    // Free X509 Certificate...
                                    X509_free(x509Cert);
                                }

                                else
                                {
                                    printf("    Unable to parse certificate\n");
                                }

                                printf_xml("  </certificate>\n");
                            }

                            // Free BIO
                            BIO_free(stdoutBIO);
                            if (options->xmlOutput)
                                BIO_free(fileBIO);

                            // Disconnect SSL over socket
                            SSL_shutdown(ssl);
                        }

                        // Free SSL object
                        FREE_SSL(ssl);
                    }
                    else
                    {
                        status = false;
                        printf_error("Could not create SSL object.");
                    }
                }
            }
            else
            {
                status = false;
                printf_error("Could not set cipher.");
            }

            // Free CTX Object
            FREE_CTX(options->ctx);
        }

        // Error Creating Context Object
        else
        {
            status = false;
            printf_error("Could not create CTX object.");
        }

        // Disconnect from host
        close(socketDescriptor);
    }

    // Could not connect
    else
        status = false;

    return status;
}


// Print out the list of trusted CAs
int showTrustedCAs(struct sslCheckOptions *options)
{
    // Variables...
    int cipherStatus = 0;
    int status = true;
    int socketDescriptor = 0;
    SSL *ssl = NULL;
    BIO *cipherConnectionBio = NULL;
    BIO *stdoutBIO = NULL;
    BIO *fileBIO = NULL;
    const SSL_METHOD *sslMethod = NULL;
    char buffer[1024];
    int tempInt = 0;
    STACK_OF(X509_NAME) *sk2;
    X509_NAME *xn;

    // Connect to host
    socketDescriptor = tcpConnect(options);
    if (socketDescriptor != 0)
    {

        // Setup Context Object...
        if( options->sslVersion == ssl_v2 || options->sslVersion == ssl_v3) {
            printf_verbose("sslMethod = SSLv23_method()");
            sslMethod = SSLv23_method();
        }
        else if( options->sslVersion == tls_v11) {
            printf_verbose("sslMethod = TLSv1_1_method()");
            sslMethod = TLSv1_1_method();
        }
        else if( options->sslVersion == tls_v12) {
            printf_verbose("sslMethod = TLSv1_2_method()");
            sslMethod = TLSv1_2_method();
        }
        else if( options->sslVersion == tls_v13) {
            printf_verbose("sslMethod = TLSv1_3_method()");
            sslMethod = TLSv1_3_method();
        }
        else {
            printf_verbose("sslMethod = TLS_method()\n");
            sslMethod = TLS_method();
        }
        options->ctx = new_CTX(sslMethod);
        if (options->ctx != NULL)
        {
            if (SSL_CTX_set_cipher_list(options->ctx, CIPHERSUITE_LIST_ALL) != 0)
            {
                // Load Certs if required...
                if ((options->clientCertsFile != 0) || (options->privateKeyFile != 0))
                    status = loadCerts(options);

                if (status == true)
                {
                    // Create SSL object...
                    ssl = new_SSL(options->ctx);
                    if (ssl != NULL)
                    {
                        // Connect socket and BIO
                        cipherConnectionBio = newSocketBio(socketDescriptor);

                        // Connect SSL and BIO
                        SSL_set_bio(ssl, cipherConnectionBio, cipherConnectionBio);

                        // Based on http://does-not-exist.org/mail-archives/mutt-dev/msg13045.html
                        // TLS Virtual-hosting requires that the server present the correct
                        // certificate; to do this, the ServerNameIndication TLS extension is used.
                        // If TLS is negotiated, and OpenSSL is recent enough that it might have
                        // support, and support was enabled when OpenSSL was built, mutt supports
                        // sending the hostname we think we're connecting to, so a server can send
                        // back the correct certificate.
                        // NB: finding a server which uses this for IMAP is problematic, so this is
                        // untested.  Please report success or failure!  However, this code change
                        // has worked fine in other projects to which the contributor has added it,
                        // or HTTP usage.
                        SSL_set_tlsext_host_name (ssl, options->sniname);

                        // Connect SSL over socket
                        cipherStatus = SSL_connect(ssl);
                        if (cipherStatus >= 0)
                        {
                            // Setup BIO's
                            if (!xml_to_stdout) {
                                stdoutBIO = BIO_new(BIO_s_file());
                                BIO_set_fp(stdoutBIO, stdout, BIO_NOCLOSE);
                            }
                            if (options->xmlOutput)
                            {
                                fileBIO = BIO_new(BIO_s_file());
                                BIO_set_fp(fileBIO, options->xmlOutput, BIO_NOCLOSE);
                            }

                            printf("\n  %sAcceptable client certificate CA names:%s\n", COL_BLUE, RESET);
                            sk2=SSL_get_client_CA_list(ssl);
                            if ((sk2 != NULL) && (sk_X509_NAME_num(sk2) > 0))
                            {
                                for (tempInt=0; tempInt<sk_X509_NAME_num(sk2); tempInt++)
                                {
                                    xn=sk_X509_NAME_value(sk2,tempInt);
                                    X509_NAME_oneline(xn,buffer,sizeof(buffer));
                                    jsonAddName(json_get_array(options->json, "client_cas"), NULL, xn);
                                    if (options->xmlOutput)
                                    {
                                        printf_xml("  <ca>\n");
                                        BIO_printf(fileBIO, "%s", buffer);
                                        BIO_printf(fileBIO, "\n");
                                        printf_xml("  </ca>\n");
                                    }
                                    printf("%s", buffer);
                                    printf("\n");
                                }
                            }
                            else
                            {
                                printf("%sNone defined (any)%s\n", COL_YELLOW, RESET);
                            }

                            // Free BIO
                            BIO_free(stdoutBIO);
                            if (options->xmlOutput)
                                BIO_free(fileBIO);

                            // Disconnect SSL over socket
                            SSL_shutdown(ssl);
                        }

                        // Free SSL object
                        FREE_SSL(ssl);
                    }
                    else
                    {
                        status = false;
                        printf_error("Could not create SSL object.");
                    }
                }
            }
            else
            {
                status = false;
                printf_error("Could not set cipher.");
            }

            // Free CTX Object
            FREE_CTX(options->ctx);
        }

        // Error Creating Context Object
        else
        {
            status = false;
            printf_error("Could not create CTX object.");
        }

        // Disconnect from host
        close(socketDescriptor);
    }

    // Could not connect
    else
        status = false;

    return status;
}

int testConnection(struct sslCheckOptions *options)
{
    // Variables...
    int socketDescriptor = 0;
    struct addrinfo *ai;
    struct addrinfo *addrinfoResult = NULL;
    struct addrinfo hints;

    memset(&hints, 0, sizeof(struct addrinfo));
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;

    // Resolve Host Name
    if (options->ipv4 && options->ipv6)
    {
       // If both IPv4 and IPv6 are enabled, we restrict nothing in the
       // results (i.e.: we'll accept either type of address).
    }
    else if (options->ipv4)  // Only IPv4 is acceptable...
    {
        hints.ai_family = AF_INET;
    }
    else if (options->ipv6)  // Only IPv6 is acceptable...
    {
        hints.ai_family = AF_INET6;
        printf("Trying %sIPv6%s lookup\n\n", COL_GREEN, RESET);
    }

    // Perform the actual lookup.
    if (getaddrinfo(options->host, NULL, &hints, &addrinfoResult) != 0)
    {
        printf_error("Could not resolve hostname %s.", options->host);
        return false;
    }

    // Configure Server Address and Port
    for (ai = addrinfoResult; ai != NULL; ai = ai->ai_next)
    {
        if (ai->ai_family == AF_INET6)
        {
            options->serverAddress6.sin6_family = ai->ai_family;
            memcpy((char *) &options->serverAddress6, ai->ai_addr, ai->ai_addrlen);
            options->serverAddress6.sin6_port = htons(options->port);
            inet_ntop(ai->ai_family, &options->serverAddress6.sin6_addr, options->addrstr, sizeof(options->addrstr));
        }
        else
        {
            options->serverAddress.sin_family = ai->ai_family;
            memcpy((char *) &options->serverAddress, ai->ai_addr, ai->ai_addrlen);
            options->serverAddress.sin_port = htons(options->port);
            inet_ntop(ai->ai_family, &options->serverAddress.sin_addr, options->addrstr, sizeof(options->addrstr));
        }
        options->h_addrtype = ai->ai_family;

        socketDescriptor = tcpConnect(options);
        if (socketDescriptor != 0)
        {
            close(socketDescriptor);
            freeaddrinfo(addrinfoResult); addrinfoResult = NULL;
            printf("%sConnected to %s%s\n\n", COL_GREEN, options->addrstr, RESET);
            return true;
        }
    }
    freeaddrinfo(addrinfoResult); addrinfoResult = NULL;
    return false;
}

int testProtocolCiphers(struct sslCheckOptions *options, const SSL_METHOD *sslMethod)
{
    int status;
    status = true;

    if (sslMethod == TLSv1_3_client_method())
      strncpy(options->cipherstring, TLSV13_CIPHERSUITES, sizeof(options->cipherstring));
    else
      strncpy(options->cipherstring, CIPHERSUITE_LIST_ALL, sizeof(options->cipherstring));

    // Loop until the server won't accept any more ciphers
    while (status == true)
    {
        // Setup Context Object...
        options->ctx = new_CTX(sslMethod);
        if (options->ctx != NULL)
        {
            // SSL implementation bugs/workaround
            if (options->sslbugs)
                SSL_CTX_set_options(options->ctx, SSL_OP_ALL | 0);
            else
                SSL_CTX_set_options(options->ctx, 0);

            // minimal protocol version 
            if (sslMethod == TLSv1_3_client_method())
                SSL_CTX_set_min_proto_version(options->ctx, TLS1_3_VERSION);

            // Load Certs if required...
            if ((options->clientCertsFile != 0) || (options->privateKeyFile != 0))
                status = loadCerts(options);

            // Test the cipher
            if (status == true)
                status = testCipher(options, sslMethod);

            // Free CTX Object
            FREE_CTX(options->ctx);
        }

        // Error Creating Context Object
        else
        {
            printf_error("Could not create CTX object.");
            return false;
        }
    }

    /* Test the missing ciphersuites. */
    if (sslMethod != TLSv1_3_client_method()) {
      int tls_version = TLSv1_0;
      if (sslMethod == TLSv1_1_client_method())
	tls_version = TLSv1_1;
      else if (sslMethod == TLSv1_2_client_method())
	tls_version = TLSv1_2;

      testMissingCiphers(options, tls_version);
    }
    return true;
}

// Test a single host and port for ciphers...
int testHost(struct sslCheckOptions *options)
{
    // Variables...
    struct sslCipher *sslCipherPointer = NULL;
    int status = true;
    
    // XML Output...
    printf_xml(" <ssltest host=\"%s\" sniname=\"%s\" port=\"%d\">\n", options->host, options->sniname, options->port);

    // Verbose warning about STARTTLS and SSLv3
    if (options->sslVersion == ssl_v3 || options->sslVersion == ssl_all)
    {
        printf_verbose("Some servers will fail to response to SSLv3 ciphers over STARTTLS\nIf your scan hangs, try using the --tlsall option\n\n");
    }

    printf("Testing SSL server %s%s%s on port %s%d%s using SNI name %s%s%s\n\n", COL_GREEN, options->host, RESET,
            COL_GREEN, options->port, RESET, COL_GREEN, options->sniname, RESET);

    printf("  %sSSL/TLS Protocols:%s\n", COL_BLUE, RESET);
    options->ssl_legacy_supported = false;
    struct json *protocols = json_add_object(options->json, "protocols");

    // Check if SSLv2 is enabled.
    if ((options->sslVersion == ssl_all) || (options->sslVersion == ssl_v2)) {
      if (runSSLv2Test(options)) {
        options->ssl_legacy_supported = true;
        printf("SSLv2     %senabled%s\n", COL_RED, RESET);
        printf_xml("  <protocol type=\"ssl\" version=\"2\" enabled=\"1\" />\n");
        json_add_bool(protocols, "SSLv2", true);
      } else {
        printf("SSLv2     %sdisabled%s\n", COL_GREEN, RESET);
        printf_xml("  <protocol type=\"ssl\" version=\"2\" enabled=\"0\" />\n");
        json_add_bool(protocols, "SSLv2", false);
      }
    }

    // Check if SSLv3 is enabled.
    if ((options->sslVersion == ssl_all) || (options->sslVersion == ssl_v3)) {
      if (runSSLv3Test(options)) {
        options->ssl_legacy_supported = true;
	printf("SSLv3     %senabled%s\n", COL_RED, RESET);
	printf_xml("  <protocol type=\"ssl\" version=\"3\" enabled=\"1\" />\n");
	json_add_bool(protocols, "SSLv3", true);
      } else {
	printf("SSLv3     %sdisabled%s\n", COL_GREEN, RESET);
	printf_xml("  <protocol type=\"ssl\" version=\"3\" enabled=\"0\" />\n");
	json_add_bool(protocols, "SSLv3", false);
      }
    }

    /* Test if TLSv1.0 through TLSv1.3 is supported.  This allows us to skip unnecessary tests later.  Print status of each protocol when verbose flag is set. */
    if ((options->sslVersion == ssl_all) || (options->sslVersion == tls_all) || (options->sslVersion == tls_v10)) {
      if ((options->tls10_supported = checkIfTLSVersionIsSupported(options, TLSv1_0))) {
	printf("TLSv1.0   %senabled%s\n", COL_YELLOW, RESET);
	printf_xml("  <protocol type=\"tls\" version=\"1.0\" enabled=\"1\" />\n");
	json_add_bool(protocols, "TLSv1.0", true);
      } else {
	printf("TLSv1.0   %sdisabled%s\n", COL_GREEN, RESET);
	printf_xml("  <protocol type=\"tls\" version=\"1.0\" enabled=\"0\" />\n");
	json_add_bool(protocols, "TLSv1.0", false);
      }
    }

    if ((options->sslVersion == ssl_all) || (options->sslVersion == tls_all) || (options->sslVersion == tls_v11)) {
      if ((options->tls11_supported = checkIfTLSVersionIsSupported(options, TLSv1_1))) {
	printf("TLSv1.1   %senabled%s\n", COL_YELLOW, RESET);
	printf_xml("  <protocol type=\"tls\" version=\"1.1\" enabled=\"1\" />\n");
	json_add_bool(protocols, "TLSv1.1", true);
      } else {
	printf("TLSv1.1   %sdisabled%s\n", COL_GREEN, RESET);
	printf_xml("  <protocol type=\"tls\" version=\"1.1\" enabled=\"0\" />\n");
	json_add_bool(protocols, "TLSv1.1", false);
      }
    }

    if ((options->sslVersion == ssl_all) || (options->sslVersion == tls_all) || (options->sslVersion == tls_v12)) {
      if ((options->tls12_supported = checkIfTLSVersionIsSupported(options, TLSv1_2))) {
	printf("TLSv1.2   enabled\n");
	printf_xml("  <protocol type=\"tls\" version=\"1.2\" enabled=\"1\" />\n");
	json_add_bool(protocols, "TLSv1.2", true);
      } else {
	printf("TLSv1.2   disabled\n");
	printf_xml("  <protocol type=\"tls\" version=\"1.2\" enabled=\"0\" />\n");
	json_add_bool(protocols, "TLSv1.2", false);
      }
    }

    if ((options->sslVersion == ssl_all) || (options->sslVersion == tls_all) || (options->sslVersion == tls_v13)) {
      if ((options->tls13_supported = checkIfTLSVersionIsSupported(options, TLSv1_3))) {
	printf("TLSv1.3   %senabled%s\n", COL_GREEN, RESET);
	printf_xml("  <protocol type=\"tls\" version=\"1.3\" enabled=\"1\" />\n");
	json_add_bool(protocols, "TLSv1.3", true);
      } else {
	printf("TLSv1.3   %sdisabled%s\n", COL_YELLOW, RESET);
	printf_xml("  <protocol type=\"tls\" version=\"1.3\" enabled=\"0\" />\n");
	json_add_bool(protocols, "TLSv1.3", false);
      }
    }
    printf("\n");

    if (options->showClientCiphers == true)
    {
        // Build a list of ciphers...
        switch (options->sslVersion)
        {
            case ssl_all:
            case tls_all:
                populateCipherList(options, TLSv1_3_client_method());
                populateCipherList(options, TLSv1_2_client_method());
                populateCipherList(options, TLSv1_1_client_method());
                populateCipherList(options, TLSv1_client_method());
                break;
            case tls_v13:
                populateCipherList(options, TLSv1_3_client_method());
                break;
            case tls_v12:
                populateCipherList(options, TLSv1_2_client_method());
                break;
            case tls_v11:
                populateCipherList(options, TLSv1_1_client_method());
                break;
            case tls_v10:
                populateCipherList(options, TLSv1_client_method());
                break;
        }
        printf("\n  %sOpenSSL-Supported Client Cipher(s):%s\n", COL_BLUE, RESET);
        sslCipherPointer = options->ciphers;
        while ((sslCipherPointer != 0) && (status == true))
        {
            printf("    %s\n",sslCipherPointer->name);
            printf_xml("  <client-cipher cipher=\"%s\" provider=\"openssl\" />\n", sslCipherPointer->name);
            jsonAddClientCipher(options, sslCipherPointer->name, "openssl");

            sslCipherPointer = sslCipherPointer->next;
        }
        printf("\n  %sDirectly-Supported Client Cipher(s):%s\n", COL_BLUE, RESET);
        for (int i = 0; i < (sizeof(missing_ciphersuites) / sizeof(struct missing_ciphersuite)); i++) {
            printf("    %s\n", missing_ciphersuites[i].protocol_name);
            printf_xml("  <client-cipher cipher=\"%s\" provider=\"sslscan\" />\n", missing_ciphersuites[i].protocol_name);
            jsonAddClientCipher(options, missing_ciphersuites[i].protocol_name, "sslscan");
        }
        printf("\n");
    }
    if (status == true && options->fallback )
    {
        printf("  %sTLS Fallback SCSV:%s\n", COL_BLUE, RESET);
        testFallback(options, NULL);
    }
    if (status == true && options->reneg )
    {
        printf("  %sTLS renegotiation:%s\n", COL_BLUE, RESET);
        testRenegotiation(options, TLSv1_client_method());
    }

    if (status == true && options->compression )
    {
        printf("  %sTLS Compression:%s\n", COL_BLUE, RESET);
        testCompression(options, TLSv1_client_method());
    }

    if (status == true && options->heartbleed )
    {
        printf("  %sHeartbleed:%s\n", COL_BLUE, RESET);
        if ((options->sslVersion == ssl_all || options->sslVersion == tls_all || options->sslVersion == tls_v13) && options->tls13_supported)
        {
            printf("TLSv1.3 ");
            status = testHeartbleed(options, TLSv1_3_client_method());
        }
        if ((options->sslVersion == ssl_all || options->sslVersion == tls_all || options->sslVersion == tls_v12) && options->tls12_supported)
        {
            printf("TLSv1.2 ");
            status = testHeartbleed(options, TLSv1_2_client_method());
        }
        if ((options->sslVersion == ssl_all || options->sslVersion == tls_all || options->sslVersion == tls_v11) && options->tls11_supported)
        {
            printf("TLSv1.1 ");
            status = testHeartbleed(options, TLSv1_1_client_method());
        }
        if ((options->sslVersion == ssl_all || options->sslVersion == tls_all || options->sslVersion == tls_v10) && options->tls10_supported)
        {
            printf("TLSv1.0 ");
            status = testHeartbleed(options, TLSv1_client_method());
        }
        if( options->sslVersion == ssl_v2 || options->sslVersion == ssl_v3)
        {
            printf("%sAll TLS protocols disabled, cannot check for heartbleed.\n%s", COL_RED, RESET);
        }
            printf("\n");
    }

	// Print OCSP response
	if (status == true && options->ocspStatus == true)
	{
		printf("  %sOCSP Stapling Request:%s\n", COL_BLUE, RESET);
		status = ocspRequest(options);
	}

    if (options->ciphersuites)
    {
        json_add_array(options->json, "ciphers");
        // Test supported ciphers...
        printf("  %sSupported Server Cipher(s):%s\n", COL_BLUE, RESET);
        switch (options->sslVersion)
        {
            case ssl_all:
            case tls_all:
                if ((status != false) && options->tls13_supported)
                    status = testProtocolCiphers(options, TLSv1_3_client_method());
                if ((status != false) && options->tls12_supported)
                    status = testProtocolCiphers(options, TLSv1_2_client_method());
                if ((status != false) && options->tls11_supported)
                    status = testProtocolCiphers(options, TLSv1_1_client_method());
                if ((status != false) && options->tls10_supported)
                    status = testProtocolCiphers(options, TLSv1_client_method());
                break;
            case tls_v10:
                if ((status != false) && options->tls10_supported)
                    status = testProtocolCiphers(options, TLSv1_client_method());
                break;
            case tls_v11:
                if ((status != false) && options->tls11_supported)
                    status = testProtocolCiphers(options, TLSv1_1_client_method());
                break;
            case tls_v12:
                if ((status != false) && options->tls12_supported)
                    status = testProtocolCiphers(options, TLSv1_2_client_method());
                break;
            case tls_v13:
                if ((status != false) && options->tls13_supported)
                    status = testProtocolCiphers(options, TLSv1_3_client_method());
                break;
        }
    }

    // Enumerate key exchange groups.
    if (options->groups)
    {
        json_add_array(options->json, "groups");
        testSupportedGroups(options);
    }

    // Enumerate signature algorithms.
    if (options->signature_algorithms)
    {
        json_add_array(options->json, "signature_algorithms");
        testSignatureAlgorithms(options);
    }

    // Certificate checks
    if (status == true && (options->showCertificate == true || options->checkCertificate == true))
    {
        printf_xml(" <certificates>\n");
        json_add_array(options->json, "certificates");

        // Full certificate details
        if (status == true && (options->showCertificate == true || options->showCertificates == true))
        {
            status = showCertificate(options);
        }

        // Default certificate details
        if (status == true && options->checkCertificate == true)
        {
            if (status != false)
                status = checkCertificateProtocol(options, TLSv1_3_client_method());
            if (status != false)
                status = checkCertificateProtocol(options, TLSv1_2_client_method());
            if (status != false)
                status = checkCertificateProtocol(options, TLSv1_1_client_method());
            if (status != false)
                status = checkCertificateProtocol(options, TLSv1_client_method());
            if (status != false)
                printf("Certificate information cannot be retrieved.\n\n");
        }
        printf_xml(" </certificates>\n");
    }

    // Print client auth trusted CAs
    if (options->showTrustedCAs == true)
    {
        json_add_array(options->json, "client_cas");
        status = showTrustedCAs(options);
    }

    // Post-quantum readiness.  This needs to know about every TLS version, so it can't run on a restricted scan.
    if (options->pqc)
    {
        if (options->sslVersion == ssl_all || options->sslVersion == tls_all)
            testPQC(options);
        else
        {
            printf_error("--pqc can't be combined with options that limit the scan to one protocol version.");
            if (options->gate != NULL)
                gateFailed(options, "the post-quantum assessment did not run");
        }
    }

    // XML Output...
    printf_xml(" </ssltest>\n");

    // Return status...
    return status;
}


/* Records that the current host met a --fail-on condition. */
void gateFailed(struct sslCheckOptions *options, const char *why) {
  options->gate_failed = true;
  fprintf(stderr, "--fail-on: %s:%d: %s\n", options->host, options->port, why);
}

/* Set while there is a JSON file to complete. */
static struct sslCheckOptions *json_unfinished = NULL;

/* What needs the results of all hosts together: the summary, --baseline and --html. */
static struct {
  const char *html_path;
  struct json *baseline;   /* The earlier results, or NULL. */
  struct json *results;    /* An array with every host so far, or NULL if nothing needs them. */
  struct json *summary, *comparison; /* Made when all hosts have been scanned. */
} fleet;

static void jsonWriteHost(struct sslCheckOptions *options) {
  if (options->json == NULL)
    return;
  export_host(options->exporter, options->json);
  if (options->jsonOutput != NULL) {
    fputs(options->jsonResults++ ? ",\n    " : "\n    ", options->jsonOutput);
    json_write(options->jsonOutput, options->json, 2);
    fflush(options->jsonOutput);
  }
  if (fleet.results != NULL) {
    if (fleet.html_path != NULL && !options->fix)
      fixes_add(options->json); /* The report always has them; the JSON only with --fix. */
    json_append(fleet.results, options->json);
  } else
    json_free(options->json);
  options->json = NULL;
}

/* With --json and --baseline on the same file: that file, and the new one that replaces it once every host was scanned.
   An interrupted scan must not cost the results to compare with. */
static const char *json_replaces = NULL;
static char *json_new_path = NULL;
static int scan_complete = 0;
static const char *json_keep = "Not every host was scanned"; /* Why the earlier results must stay, or NULL. */
static int list_incomplete = 0; /* The nmap file ends early, so hosts may be missing. */
static int output_failed = 0; /* An output file is missing or incomplete, so the run must not pass. */

/* Completes the JSON file.  This also runs on exit(), so that the file is valid even then. */
static void jsonFinish(void) {
  struct sslCheckOptions *options = json_unfinished;
  if (options == NULL)
    return;
  json_unfinished = NULL;
  if (options->json != NULL)
    json_add_string(json_get_array(options->json, "errors"), NULL, "The scan stopped early.");
  jsonWriteHost(options);
  fprintf(options->jsonOutput, "%s],\n", options->jsonResults ? "\n  " : "");
  if (fleet.summary != NULL) {
    fputs("  \"summary\": ", options->jsonOutput);
    json_write(options->jsonOutput, fleet.summary, 1);
    fputs(",\n", options->jsonOutput);
  }
  if (fleet.comparison != NULL) {
    fputs("  \"comparison\": ", options->jsonOutput);
    json_write(options->jsonOutput, fleet.comparison, 1);
    fputs(",\n", options->jsonOutput);
  }
  fputs("  \"errors\": ", options->jsonOutput);
  json_write(options->jsonOutput, options->jsonErrors, 1);
  fputs("\n}\n", options->jsonOutput);
  json_free(options->jsonErrors);
  options->jsonErrors = NULL;
  int failed = ferror(options->jsonOutput);
  if (fclose(options->jsonOutput) != 0 || failed) {
    fprintf(stderr, "ERROR: Could not write all of the JSON output.\n");
    output_failed = failed = 1;
  }
  if (json_replaces != NULL) {
#ifdef _WIN32
    if (json_keep == NULL && !failed)
      remove(json_replaces); /* rename() doesn't replace files there. */
#endif
    if (json_keep != NULL || failed) {
      fprintf(stderr, "%s, so %s keeps the earlier results. The new ones are in %s.\n", json_keep ? json_keep : "The results could not be written", json_replaces,
              json_new_path);
    } else if (rename(json_new_path, json_replaces) != 0) {
      fprintf(stderr, "ERROR: Could not replace %s. The new results are in %s.\n", json_replaces, json_new_path);
      output_failed = 1;
    }
    free(json_new_path);
    json_new_path = NULL;
  }
}

/* Whether two paths name the same file, such as a.json and ./a.json.  "-" is STDOUT. */
static int sameFile(const char *a, const char *b) {
  if (strcmp(a, b) == 0)
    return 1;
  if (strcmp(a, "-") == 0 || strcmp(b, "-") == 0)
    return 0;
#ifdef _WIN32
  char full_a[_MAX_PATH], full_b[_MAX_PATH];
  return _fullpath(full_a, a, sizeof(full_a)) != NULL && _fullpath(full_b, b, sizeof(full_b)) != NULL && _stricmp(full_a, full_b) == 0;
#else
  struct stat stat_a, stat_b;
  return stat(a, &stat_a) == 0 && stat(b, &stat_b) == 0 && S_ISREG(stat_a.st_mode) && stat_a.st_dev == stat_b.st_dev && stat_a.st_ino == stat_b.st_ino;
#endif
}

static void jsonStart(struct sslCheckOptions *options, const char *path, int replaces_baseline) {
  if (replaces_baseline) {
    size_t size = strlen(path) + sizeof(".new");
    if ((json_new_path = malloc(size)) == NULL) {
      printf_error("Out of memory.");
      exit(1);
    }
    snprintf(json_new_path, size, "%s.new", path);
    json_replaces = path;
    path = json_new_path;
  }
  if (strcmp(path, "-") == 0) {
    options->jsonOutput = stdout;
    xml_to_stdout = 1;
  } else if ((options->jsonOutput = fopen(path, "w")) == NULL) {
    printf_error("Could not open JSON output file %s.", path);
    exit(1);
  }
  options->jsonErrors = json_new_array();
  fprintf(options->jsonOutput, "{\n  \"format\": 1,\n  \"version\": \"%s\",\n  \"openssl\": \"%s\",\n  \"results\": [", VERSION, OpenSSL_version(OPENSSL_VERSION));
  json_unfinished = options;
  atexit(jsonFinish);
}

/* --cbom and --sarif: where to write them, and the options holding the hosts.  Set until they are written. */
static const char *cbom_path, *sarif_path;
static char cbom_serial[48], cbom_timestamp[24]; /* Set when the scan starts, while OpenSSL is still there. */

static void cbomIdentify(void) {
  unsigned char r[16];
  time_t now = time(NULL);
  struct tm utc;
  if (RAND_bytes(r, sizeof(r)) != 1) {
    fprintf(stderr, "ERROR: No random numbers for the CBOM serial number.\n");
    exit(1);
  }
  r[6] = (r[6] & 0x0f) | 0x40; /* A version 4 UUID (RFC 9562). */
  r[8] = (r[8] & 0x3f) | 0x80;
  snprintf(cbom_serial, sizeof(cbom_serial), "urn:uuid:%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
           r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]);
#ifdef _WIN32
  gmtime_s(&utc, &now);
#else
  gmtime_r(&now, &utc);
#endif
  strftime(cbom_timestamp, sizeof(cbom_timestamp), "%Y-%m-%dT%H:%M:%SZ", &utc);
}
static struct sslCheckOptions *export_unfinished = NULL;

/* Writes one document to a path, "-" being STDOUT. */
static void exportWrite(const char *what, const char *path, const struct exporter *e) {
  FILE *f = strcmp(path, "-") == 0 ? stdout : fopen(path, "w");
  if (f == NULL) {
    fprintf(stderr, "ERROR: Could not open %s output file %s.\n", what, path);
    output_failed = 1;
    return;
  }
  if (strcmp(what, "CBOM") == 0) {
    export_write_cbom(f, e, VERSION, cbom_serial, cbom_timestamp);
  } else
    export_write_sarif(f, e, VERSION);
  int failed = ferror(f);
  if ((f == stdout ? fflush(f) : fclose(f)) != 0 || failed) {
    fprintf(stderr, "ERROR: Could not write all of the %s output.\n", what);
    output_failed = 1;
  }
}

/* Writes --cbom and --sarif.  Called at the end of main, and on exit(), when it runs after jsonFinish because it was registered first. */
static void exportFinish(void) {
  struct sslCheckOptions *options = export_unfinished;
  if (options == NULL)
    return;
  export_unfinished = NULL;
  jsonWriteHost(options); /* A host still being scanned, when there is no JSON output to finish it. */
  if (cbom_path)
    exportWrite("CBOM", cbom_path, options->exporter);
  if (sarif_path)
    exportWrite("SARIF", sarif_path, options->exporter);
  export_free(options->exporter);
  options->exporter = NULL;
}

static int targets_tested = 0; /* For --fail-on: a run that tested nothing must not pass. */

static int scans_failed = 0; /* Hosts that took too long, or whose process crashed or exited.  The run must not pass. */

/* Whether anything needs the results of each host as JSON. */
static int jsonWanted(const struct sslCheckOptions *options) {
  return options->jsonOutput != NULL || options->exporter != NULL || options->fix || fleet.results != NULL;
}

/* What TLS is started from: STARTTLS in one of these protocols, or RDP.  NULL if TLS comes first. */
static const char *starttlsName(const struct sslCheckOptions *options) {
  if (options->ssh || options->ike)
    return NULL;
  return options->starttls_ftp ? "ftp" : options->starttls_imap ? "imap" : options->starttls_irc ? "irc" : options->starttls_ldap ? "ldap" :
         options->starttls_pop3 ? "pop3" : options->starttls_smtp ? "smtp" : options->starttls_mysql ? "mysql" :
         options->starttls_xmpp ? "xmpp" : options->starttls_psql ? "postgresql" : options->rdp ? "rdp" : NULL;
}

/* Sets options->json to the results of the current host, which are still empty. */
static void jsonNewHost(struct sslCheckOptions *options, time_t started) {
  ASN1_TIME *t;
  if (!jsonWanted(options))
    return;
  t = ASN1_TIME_set(NULL, started);
  options->json = json_new_object();
  json_add_string(options->json, "host", options->host);
  json_add_int(options->json, "port", options->port);
  json_add_string(options->json, "sni", options->sniname);
  json_add_string(options->json, "protocol", options->ssh ? "ssh" : options->ike ? "ike" : "tls");
  if (starttlsName(options) != NULL)
    json_add_string(options->json, "starttls", starttlsName(options));
  jsonAddTime(options->json, "started", t);
  json_add_bool(options->json, "connected", false);
  json_add_array(options->json, "errors");
  ASN1_TIME_free(t);
}

static void freeCiphers(struct sslCheckOptions *options) {
  while (options->ciphers != NULL) {
    struct sslCipher *next = options->ciphers->next;
    free(options->ciphers);
    options->ciphers = next;
  }
}

/* Connects to the current host and tests it.  Leaves the results in options->json. */
static void scanTarget(struct sslCheckOptions *options) {
  /* Forget what the host before this one had, or its ciphers would not be tested here. */
  freeCiphers(options);
  for (size_t i = 0; i < sizeof(missing_ciphersuites) / sizeof(*missing_ciphersuites); i++)
    missing_ciphersuites[i].accepted_tls_versions = 0;
  host_unfinished = NULL;
  host_deadline = time(NULL) + HOST_SECONDS + options->sleep; /* --sleep is in milliseconds, and a scan makes less than 1000 connections. */

  jsonNewHost(options, time(NULL));
  if (options->ike) /* UDP: there is no connection to test first. */
    testIKE(options);
  else if (testConnection(options)) {
    json_add_bool(options->json, "connected", true);
    if (options->ssh)
      testSSH(options);
    else
      testHost(options);
  } else if (options->gate != NULL && (options->gate->unreachable || (options->gate->verdicts & (1u << PQC_INCONCLUSIVE))))
    gateFailed(options, "could not connect");

  if (host_unfinished != NULL) {
    scans_failed++;
    printf_error("The scan of %s:%d %s, so its results are not complete.", options->host, options->port, host_unfinished);
    if (xml_to_stdout)
      fprintf(stderr, "ERROR: The scan of %s:%d %s, so its results are not complete.\n", options->host, options->port, host_unfinished);
    if (options->gate != NULL)
      gateFailed(options, "the scan did not finish");
  }

  if (options->fix) {
    fixes_add(options->json);
    if (!xml_to_stdout)
      fixes_print(stdout, options->json, RESET[0] != '\0');
  }
}

static void testTarget(struct sslCheckOptions *options) {
  targets_tested++;
  scanTarget(options);
  jsonWriteHost(options);
}

/* Like printf_error, but goes to STDERR even when STDOUT is a document, which other errors don't. */
static void seriousError(struct sslCheckOptions *options, const char *format, ...) JSON_PRINTF(2, 3);
static void seriousError(struct sslCheckOptions *options, const char *format, ...) {
  char text[1024];
  va_list args;
  va_start(args, format);
  vsnprintf(text, sizeof(text), format, args);
  va_end(args);
  printf_error("%s", text);
  if (xml_to_stdout)
    fprintf(stderr, "ERROR: %s\n", text);
}

/* Makes this the current host. */
static void setTarget(struct sslCheckOptions *options, const struct target *target) {
  options->ssh = target->protocol == TARGET_SSH;
  options->ike = target->protocol == TARGET_IKE;
  options->port = target->port;
  snprintf(options->host, sizeof(options->host), "%s", target->host);
  if (!options->sni_set)
    snprintf(options->sniname, sizeof(options->sniname), "%s", options->host);
}

/* Reports a target that can't be scanned. */
static void targetProblem(struct sslCheckOptions *options, const struct target *target) {
  printf_error("%s", target->problem);
  if (target->fatal)
    exit(1);
  if (options->gate != NULL) {
    fprintf(stderr, "--fail-on: a line of the list of targets was skipped\n");
    options->gate_failed = true;
  }
}


#ifndef _WIN32
/* What the processes of --parallel work on. */
struct parallelScan {
  struct sslCheckOptions *options;
  const struct target_list *targets;
};

static int parallelNeeded(void *context, size_t job) {
  const struct parallelScan *scan = context;
  return scan->targets->items[job].problem == NULL;
}

/* Scans one host, in its own process.  Returns what the parent must know. */
enum { PARALLEL_GATE = 1, PARALLEL_UNFINISHED = 2 };
static int parallelScanHost(void *context, size_t job, FILE *xml, FILE *json) {
  const struct parallelScan *scan = context;
  struct sslCheckOptions *options = scan->options;

  if (options->xmlOutput != NULL)
    options->xmlOutput = xml;
  options->gate_failed = false;
  setTarget(options, &scan->targets->items[job]);
  scanTarget(options);
  if (options->json != NULL)
    json_write(json, options->json, 0);
  return (options->gate_failed ? PARALLEL_GATE : 0) | (host_unfinished != NULL ? PARALLEL_UNFINISHED : 0);
}

/* Adds the results of a host to the output.  This is called in the order of the targets. */
static void parallelHostDone(void *context, size_t job, const struct worker_result *result) {
  const struct parallelScan *scan = context;
  struct sslCheckOptions *options = scan->options;
  const char *problem;
  char err[128], why[192];

  if (result == NULL) {
    targetProblem(options, &scan->targets->items[job]);
    return;
  }
  targets_tested++;
  setTarget(options, &scan->targets->items[job]);
  problem = result->problem;
  if (problem == NULL && jsonWanted(options)) {
    size_t len;
    char *text = worker_text(result->output, WORKER_JSON, JSON_MAX_FILE, &len);
    if (text == NULL)
      problem = "its results could not be read";
    else if ((options->json = json_parse(text, len, err, sizeof(err))) == NULL) {
      snprintf(why, sizeof(why), "its results are not valid: %s", err);
      problem = why;
    } else if (json_string(json_member(options->json, "host")) == NULL) {
      json_free(options->json);
      options->json = NULL;
      problem = "its results are not valid";
    }
    free(text);
  }
  if (!worker_copy(result->output, WORKER_STDOUT, stdout))
    output_failed = 1;
  fflush(stdout);
  if (!worker_copy(result->output, WORKER_STDERR, stderr))
    output_failed = 1;
  if (problem != NULL) {
    /* Its XML may end anywhere, so only the error goes there. */
    scans_failed++;
    jsonNewHost(options, result->started);
    seriousError(options, "The scan of %s:%d did not finish: %s.", options->host, options->port, problem);
    if (options->gate != NULL)
      gateFailed(options, "the scan did not finish");
  } else {
    if (options->xmlOutput != NULL && !worker_copy(result->output, WORKER_XML, options->xmlOutput))
      output_failed = 1;
    /* Its process said why. */
    if (result->value & PARALLEL_GATE)
      options->gate_failed = true;
    if (result->value & PARALLEL_UNFINISHED)
      scans_failed++;
  }
  jsonWriteHost(options);
  printf("\n\n");
  fflush(stdout);
}
#endif

/* Scans all targets.  Returns the number of the signal that stopped it, or 0. */
static int testTargets(struct sslCheckOptions *options, const struct target_list *targets, int parallel) {
#ifndef _WIN32
  if (parallel > 1) {
    struct parallelScan scan = {options, targets};
    struct worker_jobs jobs = {targets->count, parallel, &scan, parallelNeeded, parallelScanHost, parallelHostDone,
                               HOST_SECONDS + options->sleep + 600}; /* In case it doesn't notice host_deadline. */
    size_t unfinished;
    int stopped = workers_run(&jobs, &unfinished);
    if (stopped)
      seriousError(options, "Stopped by signal %d; %lu of %lu targets were not scanned.", stopped, (unsigned long)unfinished, (unsigned long)targets->count);
    return stopped;
  }
#endif
  for (size_t i = 0; i < targets->count; i++) {
    if (targets->items[i].problem != NULL) {
      targetProblem(options, &targets->items[i]);
      continue;
    }
    setTarget(options, &targets->items[i]);
    testTarget(options);
    printf("\n\n");
  }
  return 0;
}

/* Sums up all hosts, compares them with --baseline and writes --html. */
static void fleetFinish(struct sslCheckOptions *options, int several) {
  const int colour = RESET[0] != '\0';
  if (fleet.results == NULL)
    return;

  fleet.summary = summary_build(fleet.results);
  if (several && !xml_to_stdout && json_int(json_member(fleet.summary, "assessed"), 0) > 0)
    summary_print(stdout, fleet.summary, colour);

  if (fleet.baseline != NULL && !scan_complete) {
    /* Every host that wasn't scanned would show as removed. */
    seriousError(options, "No comparison with the --baseline file, as not every host was scanned.");
    if (options->gate != NULL && (options->gate->regressed || options->gate->removed))
      options->gate_failed = true;
  } else if (fleet.baseline != NULL) {
    fleet.comparison = baseline_compare(json_member(fleet.baseline, "results"), fleet.results);
    if (!xml_to_stdout) {
      putchar('\n');
      baseline_print(stdout, fleet.comparison, colour);
    }
    long regressions = json_int(json_member(fleet.comparison, "regressions"), -1), removed = 0;
    for (const struct json *h = json_first(json_member(fleet.comparison, "hosts")); h != NULL; h = json_next(h)) {
      const char *change = json_string(json_member(h, "change"));
      removed += change != NULL && strcmp(change, "removed") == 0;
    }
    /* The earlier results stay, so that running the scan again doesn't pass just because it compares with the bad ones. */
    if (options->gate != NULL && options->gate->regressed && regressions != 0) {
      options->gate_failed = true;
      json_keep = "A host regressed";
      fprintf(stderr, "--fail-on: %ld host%s regressed since the --baseline scan\n", regressions, regressions == 1 ? "" : "s");
    }
    if (options->gate != NULL && options->gate->removed && removed != 0) {
      options->gate_failed = true;
      json_keep = "A host is missing";
      fprintf(stderr, "--fail-on: %ld host%s of the --baseline scan %s not scanned this time\n", removed, removed == 1 ? "" : "s", removed == 1 ? "was" : "were");
    }
  }

  if (fleet.html_path != NULL) {
    FILE *f = strcmp(fleet.html_path, "-") == 0 ? stdout : fopen(fleet.html_path, "w");
    if (f == NULL) {
      fprintf(stderr, "ERROR: Could not open HTML output file %s.\n", fleet.html_path);
      output_failed = 1;
    } else {
      report_write_html(f, fleet.results, fleet.summary, fleet.comparison, VERSION, cbom_timestamp);
      int failed = ferror(f);
      if ((f == stdout ? fflush(f) : fclose(f)) != 0 || failed) {
        fprintf(stderr, "ERROR: Could not write all of the HTML output.\n");
        output_failed = 1;
      }
    }
  }
}

static void fleetFree(void) {
  json_free(fleet.baseline);
  json_free(fleet.results);
  json_free(fleet.summary);
  json_free(fleet.comparison);
  memset(&fleet, 0, sizeof(fleet));
}

/* Reads the targets of --targets or --nmap.  Returns 0 if the result of nmap can't be used. */
static int readTargets(struct sslCheckOptions *options, const char *path, int nmap, struct target_list *targets) {
  const struct target_options how = {
    options->ssh_all ? TARGET_SSH : options->ike_all ? TARGET_IKE : TARGET_TLS,
    options->ssh_all || options->ike_all,
    options->starttls_ftp || options->starttls_imap || options->starttls_irc || options->starttls_ldap || options->starttls_pop3 ||
      options->starttls_smtp || options->starttls_mysql || options->starttls_xmpp || options->starttls_psql || options->rdp,
  };
  char err[160];
  FILE *f;
  int ok = 1;

  memset(targets, 0, sizeof(*targets));
  if (!fileExists((char *)path)) {
    if (nmap)
      seriousError(options, "Nmap file %s does not exist.", path);
    else
      printf_error("Targets file %s does not exist.", path);
    return !nmap;
  }
  if ((f = fopen(path, "r")) == NULL) {
    if (nmap)
      seriousError(options, "Could not open nmap file %s.", path);
    else
      printf_error("Could not open targets file %s.", path);
    return !nmap;
  }
  if (!nmap)
    targets_read(f, &how, targets);
  else if (!targets_read_nmap(f, &how, targets, err, sizeof(err))) {
    seriousError(options, "Could not read nmap file %s: %s.", path, err);
    ok = 0;
  } else if (targets->incomplete) {
    seriousError(options, "The nmap file %s ends early, so some of its hosts may be missing.", path);
    list_incomplete = 1;
    if (options->gate != NULL) {
      fprintf(stderr, "--fail-on: the list of targets is not complete\n");
      options->gate_failed = true;
    }
  }
  fclose(f);
  return ok;
}

/* Says what became of the open ports in the result of nmap, as a port that isn't scanned is easy to miss. */
static void printNmapPorts(const struct target_list *t) {
  const unsigned long tls = t->used[TARGET_TLS], ssh = t->used[TARGET_SSH], ike = t->used[TARGET_IKE];
  const unsigned long skipped = t->skipped, invalid = t->invalid, duplicates = t->duplicates;
  fprintf(stderr, "--nmap: used %lu open ports (%lu TLS, %lu SSH, %lu IKEv2); skipped %lu", tls + ssh + ike, tls, ssh, ike, skipped + invalid + duplicates);
  if (skipped + invalid + duplicates > 0)
    fprintf(stderr, " (%lu not TLS, SSH or IKEv2 from the start or not asked for, %lu without a valid address, %lu listed twice)", skipped, invalid, duplicates);
  fprintf(stderr, "\n");
}

int main(int argc, char *argv[])
{
    // Variables...
    struct sslCheckOptions sslOptions;
    int argLoop;
    int tempInt;
    int maxSize;
    int xmlArg;
    const char *jsonPath = NULL;
    const char *baselinePath = NULL;
    const char *unknownArg = NULL;
    const char *targetsPath = NULL, *nmapPath = NULL;
    int parallel = 1;
    int stopped = 0, unusable = false;
    int mode = mode_help;
    int msec;
#ifdef _WIN32
    WORD wVersionRequested;
    WSADATA wsaData;
    int err;
    HANDLE hConsole;
    DWORD consoleMode;
    unsigned int enable_colors;
#endif

#ifndef _WIN32
    // Without a STDIN, STDOUT or STDERR, a socket or an output file could take its place.
    int null;
    while ((null = open("/dev/null", O_RDWR)) >= 0 && null <= STDERR_FILENO)
        ;
    if (null >= 0)
        close(null);
#endif

    // Init...
    memset(&sslOptions, 0, sizeof(struct sslCheckOptions));
    sslOptions.port = 0;
    xmlArg = 0;
    strncpy(sslOptions.host, "127.0.0.1", 10);
    sslOptions.showCertificate = false;
    sslOptions.showTrustedCAs = false;
    sslOptions.checkCertificate = true;
    sslOptions.showClientCiphers = false;
    sslOptions.showCipherIds = false;
    sslOptions.showTimes = false;
    sslOptions.ciphersuites = true;
    sslOptions.reneg = true;
    sslOptions.fallback = true;
    sslOptions.compression = true;
    sslOptions.heartbleed = true;
    sslOptions.groups = true;
    sslOptions.groups_all_versions = false;
    sslOptions.signature_algorithms = false;
    sslOptions.pqc = false;
    sslOptions.starttls_ftp = false;
    sslOptions.starttls_imap = false;
    sslOptions.starttls_irc = false;
    sslOptions.starttls_ldap = false;
    sslOptions.starttls_pop3 = false;
    sslOptions.starttls_smtp = false;
    sslOptions.starttls_mysql = false;
    sslOptions.starttls_xmpp = false;
    sslOptions.starttls_psql = false;
    sslOptions.xmpp_server = false;
    sslOptions.verbose = false;
    sslOptions.cipher_details = true;
    sslOptions.ipv4 = true;
    sslOptions.ipv6 = true;
    sslOptions.ocspStatus = false;

    // Default socket timeout 3s
    sslOptions.timeout.tv_sec = 3;
    sslOptions.timeout.tv_usec = 0;
    // Default connect timeout 75s
    sslOptions.connect_timeout = 75;
    sslOptions.sleep = 0;

    sslOptions.sslVersion = ssl_all;

    struct sslCheckOptions *options = &sslOptions;

#ifdef _WIN32
    /* Attempt to enable console colors.  This succeeds in Windows 10.  For other
     * OSes, color is disabled. */
    enable_colors = 1;
    hConsole = GetStdHandle(STD_OUTPUT_HANDLE);

    /* Cygwin's terminal is re-directed, so GetConsoleMode() fails on it.  So we'll try to get a direct handle in that case. */
    if (!GetConsoleMode(hConsole, &consoleMode)) {
      hConsole = CreateFile("CONIN$", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

      /* Also, Cygwin appears to do full buffering of output, so the program seems to hang until its fully complete, then the output gets dumped all at once.  To be more responsive, we'll force line buffering at 80 bytes (the default terminal width). */
      setvbuf(stdout, NULL, _IOLBF, 80);

      /* If we still can't get console information, then disable colors. */
      if (!GetConsoleMode(hConsole, &consoleMode))
	enable_colors = 0;
    }

    /* Some terminals already have colors enabled, and somehow don't like being set. */
    if (enable_colors && ((consoleMode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0)) {
      if (!SetConsoleMode(hConsole, consoleMode | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
	enable_colors = 0;
    }

    if (!enable_colors) {
        RESET = "";
        COL_RED = "";
        COL_YELLOW = "";
        COL_BLUE = "";
        COL_GREEN = "";
        COL_PURPLE = "";
        COL_GREY = "";
        COL_RED_BG = "";
    }

    /* Initialize networking library. */
    wVersionRequested = MAKEWORD(2, 2);
    err = WSAStartup(wVersionRequested, &wsaData);
    if (err != 0)
    {
        printf_error("WSAStartup failed: %d", err);
        return -1;
    }
#endif

    // Get program parameters
    // The host is expected last.  If there are options after it, move it there.
    int hostArg = 0, hostArgs = 0;
    for (argLoop = 1; argLoop < argc; argLoop++)
    {
        if (argv[argLoop][0] != '-')
        {
            hostArg = argLoop;
            hostArgs++;
        }
    }
    if (hostArgs == 1)
    {
        char *host = argv[hostArg];
        for (argLoop = hostArg; argLoop + 1 < argc; argLoop++)
            argv[argLoop] = argv[argLoop + 1];
        argv[argc - 1] = host;
    }

    for (argLoop = 1; argLoop < argc; argLoop++)
    {
        // Help
        if ((strcmp("--help", argv[argLoop]) == 0) || (strcmp("-h", argv[argLoop]) == 0))
            mode = mode_help;

        // targets
        else if ((strncmp("--targets=", argv[argLoop], 10) == 0) && (strlen(argv[argLoop]) > 10))
        {
            mode = mode_multiple;
            targetsPath = argv[argLoop] + 10;
        }

        // Targets from the results of nmap
        else if ((strncmp("--nmap=", argv[argLoop], 7) == 0) && (strlen(argv[argLoop]) > 7))
        {
            mode = mode_multiple;
            nmapPath = argv[argLoop] + 7;
        }

        // How many targets to scan at a time
        else if (strncmp("--parallel=", argv[argLoop], 11) == 0)
        {
            const char *number = argv[argLoop] + 11;
            size_t len = strlen(number);
            parallel = len >= 1 && len <= 2 && strspn(number, "0123456789") == len ? atoi(number) : 0;
            if (parallel < 1 || parallel > WORKERS_MAX)
            {
                printf_error("--parallel needs a number from 1 to %d.", WORKERS_MAX);
                exit(1);
            }
#ifdef _WIN32
            if (parallel > 1)
            {
                printf_error("--parallel is not available on Windows.");
                exit(1);
            }
#endif
        }

        // Show certificate (only one)
        else if (strcmp("--show-certificate", argv[argLoop]) == 0)
            options->showCertificate = true;

        // Show certificates (all)
        else if (strcmp("--show-certificates", argv[argLoop]) == 0)
            options->showCertificates = true;

        // Don't check certificate strength
        else if (strcmp("--no-check-certificate", argv[argLoop]) == 0)
            options->checkCertificate = false;

        // Show supported client ciphers
        else if (strcmp("--show-ciphers", argv[argLoop]) == 0)
            options->showClientCiphers = true;

        // Show ciphers ids
        else if (strcmp("--show-cipher-ids", argv[argLoop]) == 0)
        {
            options->showCipherIds = true;
        }

        // Show handshake times
        else if (strcmp("--show-times", argv[argLoop]) == 0)
        {
            options->showTimes = true;
        }

        // Show client auth trusted CAs
        else if (strcmp("--show-client-cas", argv[argLoop]) == 0)
            options->showTrustedCAs = true;

        // Version
        else if (strcmp("--version", argv[argLoop]) == 0)
            mode = mode_version;

        // XML Output
        else if (strncmp("--xml=", argv[argLoop], 6) == 0)
            xmlArg = argLoop;

        // JSON Output
        else if (strcmp("--json", argv[argLoop]) == 0)
            jsonPath = "-";
        else if (strncmp("--json=", argv[argLoop], 7) == 0)
            jsonPath = argv[argLoop] + 7;

        // CycloneDX CBOM and SARIF output
        else if (strncmp("--cbom=", argv[argLoop], 7) == 0)
            cbom_path = argv[argLoop] + 7;
        else if (strncmp("--sarif=", argv[argLoop], 8) == 0)
            sarif_path = argv[argLoop] + 8;

        // HTML report, comparison with an earlier scan, and configuration to paste
        else if (strncmp("--html=", argv[argLoop], 7) == 0)
            fleet.html_path = argv[argLoop] + 7;
        else if (strncmp("--baseline=", argv[argLoop], 11) == 0)
            baselinePath = argv[argLoop] + 11;
        else if (strcmp("--fix", argv[argLoop]) == 0)
            options->fix = true;

        // Verbose
        else if (strcmp("--verbose", argv[argLoop]) == 0)
            options->verbose = true;

        // Cipher details (curve names and EDH key lengths)
        else if (strcmp("--no-cipher-details", argv[argLoop]) == 0)
            options->cipher_details = false;

        // Disable coloured output
        else if ((strcmp("--no-colour", argv[argLoop]) == 0) || (strcmp("--no-color", argv[argLoop]) == 0))
        {
            RESET = "";
            COL_RED = "";
            COL_YELLOW = "";
            COL_BLUE = "";
            COL_GREEN = "";
            COL_PURPLE = "";
            COL_RED_BG = "";
            COL_GREY = "";
        }

        // Client Certificates
        else if (strncmp("--certs=", argv[argLoop], 8) == 0)
            options->clientCertsFile = argv[argLoop] +8;

        // Private Key File
        else if (strncmp("--pk=", argv[argLoop], 5) == 0)
            options->privateKeyFile = argv[argLoop] +5;

        // Private Key Password
        else if (strncmp("--pkpass=", argv[argLoop], 9) == 0)
            options->privateKeyPassword = argv[argLoop] +9;

        // Should we check for supported cipher suites
        else if (strcmp("--no-ciphersuites", argv[argLoop]) == 0)
            options->ciphersuites = false;

        // Should we check for TLS Falback SCSV?
        else if (strcmp("--no-fallback", argv[argLoop]) == 0)
            options->fallback = false;

        // Should we check for TLS renegotiation?
        else if (strcmp("--no-renegotiation", argv[argLoop]) == 0)
            options->reneg = false;

        // Should we check for TLS Compression
        else if (strcmp("--no-compression", argv[argLoop]) == 0)
            options->compression = false;

        // Should we check for Heartbleed (CVE-2014-0160)
        else if (strcmp("--no-heartbleed", argv[argLoop]) == 0)
            options->heartbleed = false;

        // Should we check for key exchange groups?
        else if (strcmp("--no-groups", argv[argLoop]) == 0)
            options->groups = false;

        // Should we enumerate groups across all supported TLS versions?
        else if (strcmp("--all-groups", argv[argLoop]) == 0)
            options->groups_all_versions = true;

        // Exit with code 3 when a host meets one of these conditions
        else if (strncmp("--fail-on=", argv[argLoop], 10) == 0)
        {
            static struct pqc_gate gate;
            char err[160];
            if (!pqc_gate_parse(argv[argLoop] + 10, &gate, err, sizeof(err)))
            {
                printf_error("%s. See %s --help.", err, argv[0]);
                exit(1);
            }
            options->gate = &gate;
        }

        // Only assess post-quantum readiness
        else if (strcmp("--pqc", argv[argLoop]) == 0)
        {
            options->pqc = true;
            options->ciphersuites = false;
            options->reneg = false;
            options->fallback = false;
            options->compression = false;
            options->heartbleed = false;
            options->groups = false;
            options->checkCertificate = false;
        }

        // Should we check for signature algorithms?
        else if (strcmp("--show-sigs", argv[argLoop]) == 0)
            options->signature_algorithms = true;

        // Show IANA/RFC cipher names in output
        else if (strcmp("--iana-names", argv[argLoop]) == 0)
            options->ianaNames = true;

        // StartTLS... FTP
        else if (strcmp("--starttls-ftp", argv[argLoop]) == 0)
            options->starttls_ftp = true;

        // StartTLS... IMAP
        else if (strcmp("--starttls-imap", argv[argLoop]) == 0)
            options->starttls_imap = true;

        else if (strcmp("--starttls-irc", argv[argLoop]) == 0)
            options->starttls_irc = true;

        // StartTLS... LDAP
        else if (strcmp("--starttls-ldap", argv[argLoop]) == 0)
            options->starttls_ldap = true;

        // StartTLS... POP3
        else if (strcmp("--starttls-pop3", argv[argLoop]) == 0)
            options->starttls_pop3 = true;

        // StartTLS... SMTP
        else if (strcmp("--starttls-smtp", argv[argLoop]) == 0)
            options->starttls_smtp = true;

        // StartTLS... MYSQL
        else if (strcmp("--starttls-mysql", argv[argLoop]) == 0)
            options->starttls_mysql = true;

        // StartTLS... XMPP
        else if (strcmp("--starttls-xmpp", argv[argLoop]) == 0)
            options->starttls_xmpp = true;

        // StartTLS... PostgreSQL
        else if (strcmp("--starttls-psql", argv[argLoop]) == 0)
            options->starttls_psql = true;

        // SSL v2 only...
        else if (strcmp("--ssl2", argv[argLoop]) == 0)
            options->sslVersion = ssl_v2;

        // SSL v3 only...
        else if (strcmp("--ssl3", argv[argLoop]) == 0)
            options->sslVersion = ssl_v3;

        // TLS v1 only...
        else if (strcmp("--tls10", argv[argLoop]) == 0)
            options->sslVersion = tls_v10;

        // TLS v11 only...
        else if (strcmp("--tls11", argv[argLoop]) == 0)
            options->sslVersion = tls_v11;

        // TLS v12 only...
        else if (strcmp("--tls12", argv[argLoop]) == 0)
            options->sslVersion = tls_v12;

        // TLS v13 only...
        else if (strcmp("--tls13", argv[argLoop]) == 0)
            options->sslVersion = tls_v13;

        // TLS (all versions)...
        else if (strcmp("--tlsall", argv[argLoop]) == 0)
            options->sslVersion = tls_all;

        // Use a server-to-server XMPP handshake
        else if (strcmp("--xmpp-server", argv[argLoop]) == 0)
            options->xmpp_server = true;

        // SSL Bugs...
        else if (strcmp("--bugs", argv[argLoop]) == 0)
            options->sslbugs = 1;

        // Socket Timeout (both send and receive)
        else if (strncmp("--timeout=", argv[argLoop], 10) == 0)
            options->timeout.tv_sec = atoi(argv[argLoop] + 10);

        // Connect Timeout
        else if (strncmp("--connect-timeout=", argv[argLoop], 18) == 0)
            options->connect_timeout = atoi(argv[argLoop] + 18);

        // Sleep between requests (ms)
        else if (strncmp("--sleep=", argv[argLoop], 8) == 0)
        {
            msec = atoi(argv[argLoop] + 8);
            if (msec >= 0) {
                options->sleep = msec;
            }
        }

        // RDP Preamble...
        else if (strcmp("--rdp", argv[argLoop]) == 0)
            options->rdp = 1;

        // Assess SSH key exchange and host keys instead of TLS
        else if (strcmp("--ssh", argv[argLoop]) == 0)
            options->ssh = options->ssh_all = true;

        // Assess IKEv2 key exchange instead of TLS
        else if (strcmp("--quic", argv[argLoop]) == 0)
            options->quic = true;
        else if (strcmp("--ike", argv[argLoop]) == 0)
            options->ike = options->ike_all = true;
        else if (strcmp("--ike-prove", argv[argLoop]) == 0)
            options->ike_prove = true;

        // Whose deadlines --pqc holds the server to
        else if (strncmp("--policy=", argv[argLoop], 9) == 0)
        {
            options->policy = pqc_policy_lookup(argv[argLoop] + 9);
            if (options->policy == NULL)
            {
                printf_error("--policy: unknown policy '%s'; use one of: %s.", argv[argLoop] + 9, pqc_policy_ids());
                exit(1);
            }
        }

        // The origin server behind a CDN, to compare with what visitors get
        else if (strncmp("--origin=", argv[argLoop], 9) == 0)
        {
            const char *origin = argv[argLoop] + 9;
            int bad = origin[0] == '\0' || strlen(origin) >= sizeof(options->origin);
            for (const char *c = origin; *c && !bad; c++)
                bad = !(isalnum((unsigned char)*c) || *c == '.' || *c == '-' || *c == ':' || *c == '_');
            if (bad)
            {
                printf_error("--origin needs an IP address or a host name.");
                exit(1);
            }
            snprintf(options->origin, sizeof(options->origin), "%s", origin);
        }

        // IPv4 only
        else if ((strcmp("--ipv4", argv[argLoop]) == 0) || (strcmp("-4", argv[argLoop]) == 0))
            options->ipv6 = false;

        // IPv6 only
        else if ((strcmp("--ipv6", argv[argLoop]) == 0) || (strcmp("-6", argv[argLoop]) == 0))
            options->ipv4 = false;

        // Check OCSP response
        else if (strcmp("--ocsp", argv[argLoop]) == 0)
            options->ocspStatus = true;

        // SNI name
        else if (strncmp("--sni-name=", argv[argLoop], 11) == 0)
        {
            strncpy(options->sniname, argv[argLoop]+11, strlen(argv[argLoop])-11);
            options->sni_set = 1;
        }


        // Host (maybe port too)...
        else if (argLoop + 1 == argc)
        {
            mode = mode_single;

            // Get host...
            // IPv6 [] address parsing by DinoTools/phibos
            tempInt = 0;
            char *hostString = argv[argLoop];

            maxSize = strlen(hostString);

            if (strncmp((char*)hostString, "https://", 8) == 0)
            {
                // Strip https:// from the start of the hostname
                memmove(hostString, hostString + 8, (maxSize - 8));
                memset(hostString + (maxSize - 8), 0, 8);
                maxSize = strlen(hostString);
            }

            int squareBrackets = false;
            if (hostString[0] == '[')
            {
                squareBrackets = true;
                // skip the square bracket
                hostString++;
            }

            while ((hostString[tempInt] != 0) && ((squareBrackets == true && hostString[tempInt] != ']')
                        || (squareBrackets == false && hostString[tempInt] != ':' && hostString[tempInt] != '/')))
            {
                tempInt++;
            }

            if (squareBrackets == true && hostString[tempInt] == ']')
            {
                hostString[tempInt] = 0;
                if (tempInt < maxSize && (hostString[tempInt + 1] == ':' || hostString[tempInt + 1] == '/'))
                {
                    tempInt++;
                    hostString[tempInt] = 0;
                }
            }
            else
            {
                hostString[tempInt] = 0;
            }
            strncpy(options->host, hostString, sizeof(options->host) -1);

            // No SNI name passed on command line
            if (!options->sni_set)
            {
                strncpy(options->sniname, options->host, sizeof(options->host) -1);
            }

            // Get port (if it exists)...
            tempInt++;
            if (tempInt < maxSize)
            {
                errno = 0;
                options->port = strtol((hostString + tempInt), NULL, 10);
                if (options->port < 1 || options->port > 65535)
                {
                    printf_error("Invalid target specified.");
                    exit(1);
                }
            }
            else if (options->port == 0) {
                if (options->starttls_ftp)
                    options->port = 21;
                else if (options->starttls_imap)
                    options->port = 143;
                else if (options->starttls_irc)
                    options->port = 6667;
                else if (options->starttls_ldap)
                    options->port = 389;
                else if (options->starttls_pop3)
                    options->port = 110;
                else if (options->starttls_smtp)
                    options->port = 25;
                else if (options->starttls_mysql)
                    options->port = 3306;
                else if (options->starttls_xmpp)
                    options->port = 5222;
                else if (options->starttls_psql)
                    options->port = 5432;
                else if (options->rdp)
                    options->port = 3389;
                else if (options->ssh)
                    options->port = 22;
                else if (options->ike)
                    options->port = 500;
                else
                    options->port = 443;
            }
        }

        // Not too sure what the user is doing...
        else
        {
            mode = mode_help;
            unknownArg = argv[argLoop];
        }
    }

    // Help on STDOUT is no use to a program that expects JSON.
    if (jsonPath != NULL && (mode == mode_help || unknownArg != NULL))
    {
        if (unknownArg != NULL)
            printf_error("Unexpected argument %s. See %s --help.", unknownArg, argv[0]);
        else
            printf_error("No host given. See %s --help.", argv[0]);
        exit(1);
    }
    if (mode != mode_help && mode != mode_version && nmapPath != NULL && (targetsPath != NULL || mode != mode_multiple))
    {
        printf_error("--nmap can't be combined with --targets or a host.");
        exit(1);
    }
    if (mode != mode_help && mode != mode_version && parallel > 1 && mode != mode_multiple)
    {
        printf_error("--parallel scans several hosts at once, so it needs --targets or --nmap.");
        exit(1);
    }
    if (options->gate != NULL && pqc_gate_needs_pqc(options->gate) && !options->pqc && !options->ssh && !options->ike && mode != mode_help && mode != mode_version)
    {
        printf_error("These --fail-on conditions need --pqc, --ssh or --ike; only 'unreachable' works without them.");
        exit(1);
    }
    if (sarif_path != NULL && !options->pqc && !options->ssh && !options->ike && mode != mode_help && mode != mode_version)
    {
        printf_error("--sarif writes the findings of --pqc, --ssh or --ike, so it needs one of them.");
        exit(1);
    }
    if (options->gate != NULL && (options->gate->n_profiles > 0 || options->gate->overdue) && (options->ssh || options->ike) && mode != mode_help && mode != mode_version)
    {
        printf_error("--fail-on: guidance ids such as cnsa-2.0, and overdue, only apply to TLS, not to --ssh or --ike.");
        exit(1);
    }
    if ((options->ssh || options->ike) && (options->starttls_ftp || options->starttls_imap || options->starttls_irc || options->starttls_ldap || options->starttls_pop3 ||
        options->starttls_smtp || options->starttls_mysql || options->starttls_xmpp || options->starttls_psql || options->rdp))
    {
        printf_error("--ssh and --ike can't be combined with --rdp or STARTTLS.");
        exit(1);
    }
    if (mode != mode_help && mode != mode_version && options->ike_prove && !options->ike && mode != mode_multiple)
    {
        printf_error("--ike-prove adds a test to --ike, so it needs --ike, ike:// lines in a --targets file, or --nmap.");
        exit(1);
    }
    if (options->fix && !options->pqc && !options->ssh && !options->ike && mode != mode_help && mode != mode_version)
    {
        printf_error("--fix shows how to fix the findings of --pqc, --ssh or --ike, so it needs one of them.");
        exit(1);
    }
    if (options->gate != NULL && (options->gate->regressed || options->gate->removed) && baselinePath == NULL && mode != mode_help && mode != mode_version)
    {
        printf_error("--fail-on=regressed and removed compare with an earlier scan, so they need --baseline.");
        exit(1);
    }
    if (options->ssh && options->ike)
    {
        printf_error("--ssh and --ike can't be combined; use ssh:// and ike:// lines in a --targets file.");
        exit(1);
    }
    if (mode != mode_help && mode != mode_version && options->origin[0] && (!options->pqc || options->ssh || options->ike || mode == mode_multiple))
    {
        printf_error("--origin compares one TLS host with its origin server, so it needs --pqc and a single host.");
        exit(1);
    }
    if (mode != mode_help && mode != mode_version && options->quic && (!options->pqc || options->ssh || options->ike))
    {
        printf_error("--quic adds an HTTP/3 test to --pqc, so it needs --pqc (and not --ssh or --ike).");
        exit(1);
    }
    if (mode != mode_help && mode != mode_version && options->policy != NULL && !options->pqc)
    {
        printf_error("--policy sets the deadlines that --pqc checks, so it needs --pqc.");
        exit(1);
    }
    if (mode != mode_help)
    {
        /* No two outputs may share a file, or STDOUT. */
        const char *names[] = {"--xml", "--json", "--cbom", "--sarif", "--html"};
        const char *paths[] = {xmlArg > 0 ? argv[xmlArg] + 6 : NULL, jsonPath, cbom_path, sarif_path, fleet.html_path};
        for (int i = 0; i < 5; i++)
        {
            if (paths[i] != NULL && paths[i][0] == '\0')
            {
                printf_error("%s needs a file name, or - for STDOUT.", names[i]);
                exit(1);
            }
            /* --json may replace the --baseline file, which is read first, so that each scan is compared with the last. */
            if (baselinePath != NULL && paths[i] != NULL && i != 1 && sameFile(paths[i], baselinePath))
            {
                printf_error("%s would overwrite the --baseline file %s.", names[i], baselinePath);
                exit(1);
            }
            for (int j = i + 1; j < 5; j++)
                if (paths[i] != NULL && paths[j] != NULL && sameFile(paths[i], paths[j]))
                {
                    printf_error("%s and %s can't both write to %s.", names[i], names[j], strcmp(paths[i], "-") == 0 ? "STDOUT" : paths[i]);
                    exit(1);
                }
        }
        if ((cbom_path != NULL && strcmp(cbom_path, "-") == 0) || (sarif_path != NULL && strcmp(sarif_path, "-") == 0) ||
            (fleet.html_path != NULL && strcmp(fleet.html_path, "-") == 0))
            xml_to_stdout = 1;
    }
    if (mode == mode_single || mode == mode_multiple)
    {
        /* Read before any output file is opened, as --json may write to the same one. */
        if (baselinePath != NULL)
        {
            char err[256];
            if ((fleet.baseline = baseline_load(baselinePath, err, sizeof(err))) == NULL)
            {
                seriousError(options, "--baseline: %s %s.", baselinePath, err);
                exit(1);
            }
        }
        if (baselinePath != NULL || fleet.html_path != NULL || (mode == mode_multiple && (options->pqc || options->ssh || options->ike)))
            fleet.results = json_new_array();
    }

    // Open XML file output...
    if ((xmlArg > 0) && (mode != mode_help))
    {
        if (strcmp(argv[xmlArg] + 6, "-") == 0)
        {
            options->xmlOutput = stdout;
            xml_to_stdout = 1;
        }
        else
        {
            options->xmlOutput = fopen(argv[xmlArg] + 6, "w");
            if (options->xmlOutput == NULL)
            {
                printf_error("Could not open XML output file %s.", argv[xmlArg] + 6);
                exit(1);
            }
        }

        // Output file header...
        fprintf(options->xmlOutput, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<document title=\"SSLScan Results\" version=\"%s\" web=\"http://github.com/rbsec/sslscan\">\n", VERSION);
    }

    if ((cbom_path != NULL || sarif_path != NULL || fleet.html_path != NULL) && (mode == mode_single || mode == mode_multiple))
    {
        /* Fail now rather than after the scan if a file can't be written. */
        const char *paths[] = {cbom_path, sarif_path, fleet.html_path};
        for (int i = 0; i < 3; i++)
        {
            FILE *f;
            if (paths[i] == NULL || strcmp(paths[i], "-") == 0)
                continue;
            if ((f = fopen(paths[i], "w")) == NULL)
            {
                printf_error("Could not open output file %s.", paths[i]);
                exit(1);
            }
            fclose(f);
        }
        cbomIdentify();
        if (cbom_path != NULL || sarif_path != NULL)
        {
            if ((options->exporter = export_new()) == NULL)
            {
                printf_error("Out of memory.");
                exit(1);
            }
            export_unfinished = options;
            atexit(exportFinish);
        }
    }
    if (jsonPath != NULL && (mode == mode_single || mode == mode_multiple))
        jsonStart(options, jsonPath, baselinePath != NULL && sameFile(jsonPath, baselinePath));

    // Build the list of ciphers missing from OpenSSL.
    findMissingCiphers();

    // Ignore SIGPIPE, or otherwise we might be aborted by the OS if the remote host closes our socket and we try to write to it
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif


    switch (mode)
    {
        case mode_version:
            printf("%s\n%s\n", VERSION, OpenSSL_version(OPENSSL_VERSION));
            break;

        case mode_help:
            // Program version banner...
            printf("%s%s%s\n", COL_BLUE, program_banner, RESET);
            printf("%s\t\t%s\n\t\t%s\n%s\n\n", COL_BLUE, VERSION,
                    OpenSSL_version(OPENSSL_VERSION), RESET);
            printf("%sCommand:%s\n", COL_BLUE, RESET);
            printf("  %s%s [options] [host:port | host]%s\n\n", COL_GREEN, argv[0], RESET);
            printf("%sOptions:%s\n", COL_BLUE, RESET);
            printf("  %s--targets=<file>%s     A file containing a list of hosts to check.\n", COL_GREEN, RESET);
            printf("                       Hosts can  be supplied  with ports (host:port)\n");
            printf("  %s--nmap=<file>%s        Check the TLS, SSH and IKEv2 ports that nmap found open, from the file it wrote\n", COL_GREEN, RESET);
            printf("                       with -oX or -oG\n");
            printf("  %s--parallel=<n>%s       Check up to n hosts of --targets or --nmap at a time (1 to %d, default 1)\n", COL_GREEN, RESET, WORKERS_MAX);
            printf("  %s--sni-name=<name>%s    Hostname for SNI\n", COL_GREEN, RESET);
            printf("  %s--ipv4, -4%s           Only use IPv4\n", COL_GREEN, RESET);
            printf("  %s--ipv6, -6%s           Only use IPv6\n", COL_GREEN, RESET);
            printf("\n");
            printf("  %s--show-certificate%s   Show full certificate information\n", COL_GREEN, RESET);
            printf("  %s--show-certificates%s  Show chain full certificates information\n", COL_GREEN, RESET);
            printf("  %s--show-client-cas%s    Show trusted CAs for TLS client auth\n", COL_GREEN, RESET);
            printf("  %s--no-check-certificate%s  Don't warn about weak certificate algorithm or keys\n", COL_GREEN, RESET);
            printf("  %s--ocsp%s               Request OCSP response from server\n", COL_GREEN, RESET);
            printf("  %s--pk=<file>%s          A file containing the private key or a PKCS#12 file\n", COL_GREEN, RESET);
            printf("                       containing a private key/certificate pair\n");
            printf("  %s--pkpass=<password>%s  The password for the private  key or PKCS#12 file\n", COL_GREEN, RESET);
            printf("  %s--certs=<file>%s       A file containing PEM/ASN1 formatted client certificates\n", COL_GREEN, RESET);
            printf("\n");
            printf("  %s--ssl2%s               Only check if SSLv2 is enabled\n", COL_GREEN, RESET);
            printf("  %s--ssl3%s               Only check if SSLv3 is enabled\n", COL_GREEN, RESET);
            printf("  %s--tls10%s              Only check TLSv1.0 ciphers\n", COL_GREEN, RESET);
            printf("  %s--tls11%s              Only check TLSv1.1 ciphers\n", COL_GREEN, RESET);
            printf("  %s--tls12%s              Only check TLSv1.2 ciphers\n", COL_GREEN, RESET);
            printf("  %s--tls13%s              Only check TLSv1.3 ciphers\n", COL_GREEN, RESET);
            printf("  %s--tlsall%s             Only check TLS ciphers (all versions)\n", COL_GREEN, RESET);
            printf("  %s--show-ciphers%s       Show supported client ciphers\n", COL_GREEN, RESET);
            printf("  %s--show-cipher-ids%s    Show cipher ids\n", COL_GREEN, RESET);
            printf("  %s--iana-names%s         Use IANA/RFC cipher names rather than OpenSSL ones\n", COL_GREEN, RESET);
            printf("  %s--show-times%s         Show handshake times in milliseconds\n", COL_GREEN, RESET);
            printf("\n");
            printf("  %s--no-cipher-details%s  Disable EC curve names and EDH/RSA key lengths output\n", COL_GREEN, RESET);
            printf("  %s--no-ciphersuites%s    Do not check for supported ciphersuites\n", COL_GREEN, RESET);
            printf("  %s--no-compression%s     Do not check for TLS compression (CRIME)\n", COL_GREEN, RESET);
            printf("  %s--no-fallback%s        Do not check for TLS Fallback SCSV\n", COL_GREEN, RESET);
            printf("  %s--no-groups%s          Do not enumerate key exchange groups\n", COL_GREEN, RESET);
            printf("  %s--all-groups%s         Enumerate key exchange groups for all supported TLS versions\n", COL_GREEN, RESET);
            printf("  %s--no-heartbleed%s      Do not check for OpenSSL Heartbleed (CVE-2014-0160)\n", COL_GREEN, RESET);
            printf("  %s--no-renegotiation%s   Do not check for TLS renegotiation\n", COL_GREEN, RESET);
            printf("  %s--show-sigs%s          Enumerate signature algorithms\n", COL_GREEN, RESET);
            printf("  %s--pqc%s                Only assess post-quantum readiness\n", COL_GREEN, RESET);
            printf("\n");
            printf("  %s--starttls-ftp%s       STARTTLS setup for FTP\n", COL_GREEN, RESET);
            printf("  %s--starttls-imap%s      STARTTLS setup for IMAP\n", COL_GREEN, RESET);
            printf("  %s--starttls-irc%s       STARTTLS setup for IRC\n", COL_GREEN, RESET);
            printf("  %s--starttls-ldap%s      STARTTLS setup for LDAP\n", COL_GREEN, RESET);
            printf("  %s--starttls-mysql%s     STARTTLS setup for MYSQL\n", COL_GREEN, RESET);
            printf("  %s--starttls-pop3%s      STARTTLS setup for POP3\n", COL_GREEN, RESET);
            printf("  %s--starttls-psql%s      STARTTLS setup for PostgreSQL\n", COL_GREEN, RESET);
            printf("  %s--starttls-smtp%s      STARTTLS setup for SMTP\n", COL_GREEN, RESET);
            printf("  %s--starttls-xmpp%s      STARTTLS setup for XMPP\n", COL_GREEN, RESET);
            printf("  %s--xmpp-server%s        Use a server-to-server XMPP handshake\n", COL_GREEN, RESET);
            printf("  %s--rdp%s                Send RDP preamble before starting scan\n", COL_GREEN, RESET);
            printf("\n");
            printf("  %s--bugs%s               Enable SSL implementation bug work-arounds\n", COL_GREEN, RESET);
            printf("  %s--no-colour%s          Disable coloured output\n", COL_GREEN, RESET);
            printf("  %s--sleep=<msec>%s       Pause between connection request. Default is disabled\n", COL_GREEN, RESET);
            printf("  %s--timeout=<sec>%s      Set socket timeout. Default is 3s\n", COL_GREEN, RESET);
            printf("  %s--connect-timeout=<sec>%s  Set connect timeout. Default is 75s\n", COL_GREEN, RESET);
            printf("  %s--verbose%s            Display verbose output\n", COL_GREEN, RESET);
            printf("  %s--version%s            Display the program version\n", COL_GREEN, RESET);
            printf("  %s--xml=<file>%s         Output results to an XML file. Use - for STDOUT.\n", COL_GREEN, RESET);
            printf("  %s--json%s               Output results as JSON to STDOUT\n", COL_GREEN, RESET);
            printf("  %s--json=<file>%s        Output results to a JSON file\n", COL_GREEN, RESET);
            printf("  %s--cbom=<file>%s        Write a CycloneDX 1.6 cryptography bill of materials (- for STDOUT)\n", COL_GREEN, RESET);
            printf("  %s--sarif=<file>%s       Write the --pqc and --ssh findings as SARIF 2.1.0 (- for STDOUT)\n", COL_GREEN, RESET);
            printf("  %s--html=<file>%s        Write a report for people as one HTML file (- for STDOUT)\n", COL_GREEN, RESET);
            printf("  %s--baseline=<file>%s    Show what changed since an earlier scan, saved with --json=<file>\n", COL_GREEN, RESET);
            printf("  %s--fix%s                With --pqc, --ssh or --ike, show configuration to paste for what can be\n", COL_GREEN, RESET);
            printf("                       fixed: nginx, Apache, HAProxy, OpenSSH and strongSwan\n");
            printf("  %s--ssh%s                Assess SSH post-quantum readiness instead of TLS (port 22).\n", COL_GREEN, RESET);
            printf("                       In a --targets file, ssh://host[:port] does this for one line\n");
            printf("  %s--ike%s                Assess IKEv2 (IPsec VPN) post-quantum key exchange instead of TLS\n", COL_GREEN, RESET);
            printf("                       (UDP port 500). In a --targets file, ike://host[:port] does this for one line\n");
            printf("  %s--ike-prove%s          With --ike, check that the chosen ML-KEM key exchange completes.  This sends an IKE_AUTH\n", COL_GREEN, RESET);
            printf("                       that is bound to fail, so the gateway logs a failed authentication.  Only use it on\n");
            printf("                       gateways you are allowed to test.\n");
            printf("  %s--policy=<id>%s        Whose deadlines --pqc reports: %s (default: nist)\n", COL_GREEN, RESET, pqc_policy_ids());
            printf("  %s--quic%s               With --pqc, also test the key exchange of HTTP/3 (QUIC) on the same UDP port\n", COL_GREEN, RESET);
            printf("  %s--origin=<address>%s   With --pqc, also test the origin server behind a CDN, using the same SNI name\n", COL_GREEN, RESET);
            printf("  %s--fail-on=<list>%s     Exit with code 3 if a host meets any of these conditions:\n", COL_GREEN, RESET);
            printf("                       unreachable, and with --pqc: not-ready, action-required,\n");
            printf("                       not-post-quantum, inconclusive, fail, warn, a guidance id\n");
            printf("                       such as cnsa-2.0 (fails unless met), overdue (a --policy deadline\n");
            printf("                       has passed), or a finding id; and with --baseline: regressed, removed\n");
            printf("  %s--help%s               Display the help text you are now reading\n\n", COL_GREEN, RESET);
            printf("%sExample:%s\n", COL_BLUE, RESET);
            printf("  %s%s 127.0.0.1%s\n", COL_GREEN, argv[0], RESET);
            printf("  %s%s [::1]%s\n\n", COL_GREEN, argv[0], RESET);
            break;

        // Check a single host/port ciphers...
        case mode_single:
        case mode_multiple:
            printf("Version: %s%s%s\n%s\n%s\n", COL_GREEN, VERSION, RESET,
                    OpenSSL_version(OPENSSL_VERSION), RESET);

            // Do the testing...
            if (mode == mode_single)
            {
                testTarget(options);
            }
            else
            {
                struct target_list targets;
                unusable = !readTargets(options, nmapPath != NULL ? nmapPath : targetsPath, nmapPath != NULL, &targets);
                stopped = testTargets(options, &targets, parallel);
                if (nmapPath != NULL && !unusable)
                    printNmapPorts(&targets);
                targets_free(&targets);
            }

            freeCiphers(options);
            break;
    }

    // Close XML file, if required...
    if ((xmlArg > 0) && (mode != mode_help))
    {
        fprintf(options->xmlOutput, "</document>\n");
        int failed = ferror(options->xmlOutput);
        if (fclose(options->xmlOutput) != 0 || failed)
        {
            fprintf(stderr, "ERROR: Could not write all of the XML output.\n");
            output_failed = 1;
        }
    }
    scan_complete = !stopped && !unusable && !list_incomplete && (mode == mode_single || targets_tested > 0);
    if (scan_complete && scans_failed == 0)
        json_keep = NULL;
    fleetFinish(options, mode == mode_multiple);
    jsonFinish();
    exportFinish(); /* Here too, not only from atexit: options lives on this stack. */
    fleetFree();

    if (options->gate != NULL && targets_tested == 0 && (mode == mode_single || mode == mode_multiple))
    {
        fprintf(stderr, "--fail-on: no host was tested\n");
        options->gate_failed = 1;
    }

#ifndef _WIN32
    if (stopped)
    {
        /* The output is complete, but the caller must see that the scan isn't. */
        fflush(NULL);
        signal(stopped, SIG_DFL);
        raise(stopped);
    }
#endif
    if (options->gate_failed)
        return 3;
    return stopped || unusable || list_incomplete || scans_failed > 0 || output_failed ? 1 : 0;
}

int runSSLv2Test(struct sslCheckOptions *options) {
  int ret = false, s = -1;
  char sslv2_client_hello[] = {
    0x80,
    0x34, /* Length: 52 */
    0x01, /* Handshake Message Type: Client Hello */
    0x00, 0x02, /* Version: SSL 2.0 */
    0x00, 0x1b, /* Cipher Spec Length: 27 */
    0x00, 0x00, /* Session ID Length: 0 */
    0x00, 0x10, /* Challenge Length: 16 */
    0x05, 0x00, 0x80, /* SSL2_IDEA_128_CBC_WITH_MD5 */
    0x03, 0x00, 0x80, /* SSL2_RC2_128_CBC_WITH_MD5 */
    0x01, 0x00, 0x80, /* SSL2_RC4_128_WITH_MD5 */
    0x07, 0x00, 0xc0, /* SSL2_DES_192_EDE3_CBC_WITH_MD5 */
    0x08, 0x00, 0x80, /* SSL2_RC4_64_WITH_MD5 */
    0x06, 0x00, 0x40, /* SSL2_DES_64_CBC_WITH_MD5 */
    0x04, 0x00, 0x80, /* SSL2_RC2_128_CBC_EXPORT40_WITH_MD5 */
    0x02, 0x00, 0x80, /* SSL2_RC4_128_EXPORT40_WITH_MD5 */
    0x00, 0x00, 0x00, /* TLS_NULL_WITH_NULL_NULL */
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f /* Challenge */
  };
  char response[8] = {0};

  /* Create a socket to the target. */
  s = tcpConnect(options);

  /* If a connection could not be made, return false. */
  if (s == 0)
    return false;

  /* Send the SSLv2 Client Hello packet. */
  if (send(s, sslv2_client_hello, sizeof(sslv2_client_hello), 0) <= 0) {
    printf_error("send() failed: %s", strerror(errno));
    unfinished("lost a connection");
    goto done;
  }

  /* Read a small amount of the response. */
  if (recv(s, response, sizeof(response), 0) != sizeof(response))
    goto done; /* Returns false. */

  /* If the Handshake Message Type is Server Hello (0x04) and the Version is SSL 2.0
   * (0x00, 0x02), we confirm that this is SSL v2. */
  if ((response[2] == 0x04) && (response[5] == 0x00) && (response[6] == 0x02))
    ret = true;

 done:
  close(s);
  return ret;
}

int runSSLv3Test(struct sslCheckOptions *options) {
  int ret = false, s = -1;
  uint32_t timestamp = 0;
  unsigned char timestamp_bytes[4] = {0};
  char sslv3_client_hello_1[] = {
    0x16, /* Content Type: Handshake (22) */
    0x03, 0x00, /* Version SSL 3.0 */
    0x00, 0xe8, /* Length: 232 */
    0x01, /* Handshake Type: Client Hello */
    0x00, 0x00, 0xe4, /* Length: 228 */
    0x03, 0x00, /* Version: SSL 3.0 */
  };

  char sslv3_client_hello_2[] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, /* Random bytes */
    0x00, /* Session ID Length */
    0x00, 0xbc, /* Cipher Suites Length: 188 */
    0xc0, 0x14, /* TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA */
    0xc0, 0x0a, /* TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA */
    0x00, 0x39, /* TLS_DHE_RSA_WITH_AES_256_CBC_SHA */
    0x00, 0x38, /* TLS_DHE_DSS_WITH_AES_256_CBC_SHA */
    0x00, 0x37, /* TLS_DH_RSA_WITH_AES_256_CBC_SHA */
    0x00, 0x36, /* TLS_DH_DSS_WITH_AES_256_CBC_SHA */
    0x00, 0x88, /* TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA */
    0x00, 0x87, /* TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA */
    0x00, 0x86, /* TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA */
    0x00, 0x85, /* TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA */
    0xc0, 0x19, /* TLS_ECDH_anon_WITH_AES_256_CBC_SHA */
    0x00, 0x3a, /* TLS_DH_anon_WITH_AES_256_CBC_SHA */
    0x00, 0x89, /* TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA */
    0xc0, 0x0f, /* TLS_ECDH_RSA_WITH_AES_256_CBC_SHA */
    0xc0, 0x05, /* TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA */
    0x00, 0x35, /* TLS_RSA_WITH_AES_256_CBC_SHA */
    0x00, 0x84, /* TLS_RSA_WITH_CAMELLIA_256_CBC_SHA */
    0x00, 0x95, /* TLS_RSA_PSK_WITH_AES_256_CBC_SHA */
    0xc0, 0x13, /* TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA */
    0xc0, 0x09, /* TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA */
    0x00, 0x33, /* TLS_DHE_RSA_WITH_AES_128_CBC_SHA */
    0x00, 0x32, /* TLS_DHE_DSS_WITH_AES_128_CBC_SHA */
    0x00, 0x31, /* TLS_DH_RSA_WITH_AES_128_CBC_SHA */
    0x00, 0x30, /* TLS_DH_DSS_WITH_AES_128_CBC_SHA */
    0x00, 0x9a, /* TLS_DHE_RSA_WITH_SEED_CBC_SHA */
    0x00, 0x99, /* TLS_DHE_DSS_WITH_SEED_CBC_SHA */
    0x00, 0x98, /* TLS_DH_RSA_WITH_SEED_CBC_SHA */
    0x00, 0x97, /* TLS_DH_DSS_WITH_SEED_CBC_SHA */
    0x00, 0x45, /* TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA */
    0x00, 0x44, /* TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA */
    0x00, 0x43, /* TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA */
    0x00, 0x42, /* TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA */
    0xc0, 0x18, /* TLS_ECDH_anon_WITH_AES_128_CBC_SHA */
    0x00, 0x34, /* TLS_DH_anon_WITH_AES_128_CBC_SHA */
    0x00, 0x9b, /* TLS_DH_anon_WITH_SEED_CBC_SHA */
    0x00, 0x46, /* TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA */
    0xc0, 0x0e, /* TLS_ECDH_RSA_WITH_AES_128_CBC_SHA */
    0xc0, 0x04, /* TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA */
    0x00, 0x2f, /* TLS_RSA_WITH_AES_128_CBC_SHA */
    0x00, 0x96, /* TLS_RSA_WITH_SEED_CBC_SHA */
    0x00, 0x41, /* TLS_RSA_WITH_CAMELLIA_128_CBC_SHA */
    0x00, 0x07, /* TLS_RSA_WITH_IDEA_CBC_SHA */
    0x00, 0x94, /* TLS_RSA_PSK_WITH_AES_128_CBC_SHA */
    0xc0, 0x11, /* TLS_ECDHE_RSA_WITH_RC4_128_SHA */
    0xc0, 0x07, /* TLS_ECDHE_ECDSA_WITH_RC4_128_SHA */
    0x00, 0x66, /* TLS_DHE_DSS_WITH_RC4_128_SHA */
    0xc0, 0x16, /* TLS_ECDH_anon_WITH_RC4_128_SHA */
    0x00, 0x18, /* TLS_DH_anon_WITH_RC4_128_MD5 */
    0xc0, 0x0c, /* TLS_ECDH_RSA_WITH_RC4_128_SHA */
    0xc0, 0x02, /* TLS_ECDH_ECDSA_WITH_RC4_128_SHA */
    0x00, 0x05, /* TLS_RSA_WITH_RC4_128_SHA */
    0x00, 0x04, /* TLS_RSA_WITH_RC4_128_MD5 */
    0x00, 0x92, /* TLS_RSA_PSK_WITH_RC4_128_SHA */
    0xc0, 0x12, /* TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA */
    0xc0, 0x08, /* TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA */
    0x00, 0x16, /* TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA */
    0x00, 0x13, /* TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA */
    0x00, 0x10, /* TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA */
    0x00, 0x0d, /* TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA */
    0xc0, 0x17, /* TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA */
    0x00, 0x1b, /* TLS_DH_anon_WITH_3DES_EDE_CBC_SHA */
    0xc0, 0x0d, /* TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA */
    0xc0, 0x03, /* TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA */
    0x00, 0x0a, /* TLS_RSA_WITH_3DES_EDE_CBC_SHA */
    0x00, 0x93, /* TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA */
    0x00, 0x63, /* TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA */
    0x00, 0x15, /* TLS_DHE_RSA_WITH_DES_CBC_SHA */
    0x00, 0x12, /* TLS_DHE_DSS_WITH_DES_CBC_SHA */
    0x00, 0x0f, /* TLS_DH_RSA_WITH_DES_CBC_SHA */
    0x00, 0x0c, /* TLS_DH_DSS_WITH_DES_CBC_SHA */
    0x00, 0x1a, /* TLS_DH_anon_WITH_DES_CBC_SHA */
    0x00, 0x62, /* TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA */
    0x00, 0x09, /* TLS_RSA_WITH_DES_CBC_SHA */
    0x00, 0x61, /* TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5 */
    0x00, 0x65, /* TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA */
    0x00, 0x64, /* TLS_RSA_EXPORT1024_WITH_RC4_56_SHA */
    0x00, 0x60, /* TLS_RSA_EXPORT1024_WITH_RC4_56_MD5 */
    0x00, 0x14, /* TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA */
    0x00, 0x11, /* TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA */
    0x00, 0x0e, /* TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA */
    0x00, 0x0b, /* TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA */
    0x00, 0x19, /* TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA */
    0x00, 0x08, /* TLS_RSA_EXPORT_WITH_DES40_CBC_SHA */
    0x00, 0x06, /* TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5 */
    0x00, 0x17, /* TLS_DH_anon_EXPORT_WITH_RC4_40_MD5 */
    0x00, 0x03, /* TLS_RSA_EXPORT_WITH_RC4_40_MD5 */
    0xc0, 0x10, /* TLS_ECDHE_RSA_WITH_NULL_SHA */
    0xc0, 0x06, /* TLS_ECDHE_ECDSA_WITH_NULL_SHA */
    0xc0, 0x15, /* TLS_ECDH_anon_WITH_NULL_SHA */
    0xc0, 0x0b, /* TLS_ECDH_RSA_WITH_NULL_SHA */
    0xc0, 0x01, /* TLS_ECDH_ECDSA_WITH_NULL_SHA */
    0x00, 0x02, /* TLS_RSA_WITH_NULL_SHA */
    0x00, 0x01, /* TLS_RSA_WITH_NULL_MD5 */
    0x00, 0xff, /* TLS_EMPTY_RENEGOTIATION_INFO_SCSV */
    0x02, /* Compression Methods Length: 2 */
    0x01, 0x00, /* DEFLATE, none */
  };
  char response[16] = {0};

  /* Create a socket to the target. */
  s = tcpConnect(options);

  /* If a connection could not be made, return false. */
  if (s == 0)
    return false;

  /* Send the SSLv3 Client Hello packet. */
  if (send(s, sslv3_client_hello_1, sizeof(sslv3_client_hello_1), 0) <= 0) {
    printf_error("send() failed: %s", strerror(errno));
    unfinished("lost a connection");
    goto done;
  }

  timestamp = htonl(time(NULL)); /* Current time stamp. */
  timestamp_bytes[0] = timestamp & 0xff;
  timestamp_bytes[1] = (timestamp >> 8) & 0xff;
  timestamp_bytes[2] = (timestamp >> 16) & 0xff;
  timestamp_bytes[3] = (timestamp >> 24) & 0xff;

  if (send(s, timestamp_bytes, sizeof(timestamp_bytes), 0) <= 0) {
    printf_error("send() failed: %s", strerror(errno));
    unfinished("lost a connection");
    goto done;
  }

  if (send(s, sslv3_client_hello_2, sizeof(sslv3_client_hello_2), 0) <= 0) {
    printf_error("send() failed: %s", strerror(errno));
    unfinished("lost a connection");
    goto done;
  }

  /* Read a small amount of the response. */
  if (recv(s, response, sizeof(response), 0) != sizeof(response))
    goto done; /* Returns false. */

  /* Examine response. */
  if ((response[0] == 0x16) && /* Content Type is Handshake (22) */
      (response[1] == 0x03) && (response[2] == 0x00) && /* Version is SSL 3.0 */
      (response[5] == 0x02) && /* Handshake Type is Server Hello (2) */
      (response[9] == 0x03) && (response[10] == 0x00)) /* Version is SSL 3.0 (again) */
    ret = true;

 done:
  close(s);
  return ret;
}

/* Compares the list of supported ciphersuites by OpenSSL with the complete list of ciphersuites from IANA.  Marks the matches so they are not re-tested again later. */
void findMissingCiphers() {
  STACK_OF(SSL_CIPHER) *cipherList = NULL;
  const SSL_CIPHER *cipher = NULL;
  unsigned int tls_version = 0;
  uint32_t id = 0;
  const SSL_METHOD *sslMethods[] = { TLSv1_client_method(), TLSv1_1_client_method(), TLSv1_2_client_method() };
  unsigned int tls_versions[] = { V1_0, V1_1, V1_2 };

  /* For each TLS version (not including v1.3)... */
  for (int m = 0; m < (sizeof(sslMethods) / sizeof(const SSL_METHOD *)); m++) {
    tls_version = tls_versions[m];
    SSL_CTX *ctx = new_CTX(sslMethods[m]);
    SSL_CTX_set_cipher_list(ctx, CIPHERSUITE_LIST_ALL);
    cipherList = SSL_CTX_get_ciphers(ctx);

    /* Loop through all OpenSSL ciphers... */
    for (int i = 0; i < sk_SSL_CIPHER_num(cipherList); i++) {
      cipher = sk_SSL_CIPHER_value(cipherList, i);
      id = SSL_CIPHER_get_protocol_id(cipher);

      /* Using the cipher ID, find the match in the IANA list. */
      for (int j = 0; j < (sizeof(missing_ciphersuites) / sizeof(struct missing_ciphersuite)); j++) {
	if ((missing_ciphersuites[j].id == id) && (missing_ciphersuites[j].check_tls_versions & tls_version)) {
	  /* Turn off the flag for this version of TLS. */
	  missing_ciphersuites[j].check_tls_versions &= ~tls_version;
	}
      }
    }

    FREE_CTX(ctx);
  }
}

/* Creates a new byte string of size BS_DEFAULT_NEW_SIZE.  Caller must eventually free it with bs_free().  The caller MUST initialize the pointer to NULL, otherwise the heap will be corrupted. */
void bs_new(bs **b) {
  bs_new_size(b, BS_DEFAULT_NEW_SIZE);
}

/* Creates a new byte string with the specified initial size (or BS_DEFAULT_NEW_SIZE if 0).  Caller must eventually free it with bs_free(). The caller MUST initialize the pointer to NULL, otherwise the heap will be corrupted. */
void bs_new_size(bs **b, size_t new_size) {
  if (b == NULL) {
    fprintf(stderr, "Error: bs_new*() given NULL pointer!\n");
    exit(-1);
  }

  /* If this byte string was already initialized, silently free it, then continue on. */
  if (*b != NULL)
    bs_free(b);

  if (new_size == 0)
    new_size = BS_DEFAULT_NEW_SIZE;

  *b = calloc(1, sizeof(bs));
  if (*b == NULL) {
    fprintf(stderr, "bs_new_size(): failed to allocate new buffer.\n");
    exit(-1);
  }

  (*b)->buf = calloc(new_size, sizeof(unsigned char));
  if ((*b)->buf == NULL) {
    fprintf(stderr, "bs_new_size(): failed to allocate new buffer.\n");
    exit(-1);
  }

  (*b)->size = new_size;
  (*b)->len = 0;
}

/* De-allocates a byte string.  May be safely called multiple times.  Furthermore, bs_free(NULL) does nothing. */
void bs_free(bs **b) {
  if ((b == NULL) || (*b == NULL))
    return;

  free((*b)->buf);
  (*b)->buf = NULL;

  (*b)->size = 0;
  (*b)->len = 0;
  free(*b);
  *b = NULL;
}

/* Appends an array of bytes to this byte string.  The byte string is automatically re-sized if necessary. */
#define OVERFLOW_MESSAGE "Cannot lengthen buffer without overflowing length!\n"
void bs_append_bytes(bs *b, unsigned char *bytes, size_t bytes_len) {
  size_t new_len = 0, b_len = 0, b_size = 0;

  if ((b == NULL) || (bytes == NULL) || (bytes_len == 0))
    return;

  b_len = b->len;
  b_size = b->size;
  new_len = b_len + bytes_len;

  /* Ensure that the new length does not cause an integer overflow. */
  if ((new_len < b_len) || (new_len < bytes_len)) {
    fprintf(stderr, OVERFLOW_MESSAGE);
    exit(-1);
  }

  /* If the buffer needs re-sizing... */
  if (new_len > b_size) {
    /* Double the size of the buffer until it is larger than what we need right now. */
    while (new_len > b_size) {
      /* Ensure we don't overflow the length. */
      if ((b_len * 2) < b_len) {
        fprintf(stderr, OVERFLOW_MESSAGE);
        exit(-1);
      }
      b_size = b_size * 2;
    }

    /* Extend the buffer's size. */
    b->buf = realloc(b->buf, b_size);
    if (b->buf == NULL) {
      fprintf(stderr, "Failed to resize buffer.\n");
      exit(-1);
    }
    b->size = b_size;

    /* Zero out the extended buffer region; leave the existing bytes intact. */
    memset(b->buf + b_len, 0, b_size - b_len);
  }

  /* Copy the new bytes into the buffer right after the existing bytes. */
  memcpy(b->buf + b_len, bytes, bytes_len);

  /* Update the number of used bytes in the buffer. */
  b->len = new_len;
}

/* Appends a uint32_t to the byte string. */
void bs_append_uint32_t(bs *b, uint32_t u) {
  bs_append_bytes(b, (unsigned char *)&u, sizeof(uint32_t));
}

/* Converts an unsigned short to network-order, then appends it to the byte string. */
void bs_append_ushort(bs *b, unsigned short us) {
  uint16_t u16 = htons(us);
  bs_append_bytes(b, (unsigned char *)&u16, sizeof(uint16_t));
}

/* Appends one byte string (src) to another (dst). */
void bs_append_bs(bs *dst, bs *src) {
  if (src == NULL)
    return;

  bs_append_bytes(dst, src->buf, src->len);
}

/* Returns the number of bytes in this byte string. */
size_t bs_get_len(bs *b) {
  if (b == NULL)
    return 0;

  return b->len;
}

/* Returns the number of bytes allocated in the underlying byte string. */
size_t bs_get_size(bs *b) {
  if (b == NULL)
    return 0;

  return b->size;
}

/* Gets the bytes of this byte string.  The caller must _never_ free it directly themselves. */
unsigned char *bs_get_bytes(bs *b) {
  if (b == NULL)
    return NULL;

  return b->buf;
}

/* Gets a single byte from the offset position.  Performs safety checks that the read will not overflow.  Returns 0 if out of bounds.  */
unsigned char bs_get_byte(bs *b, size_t offset) {
  if ((b == NULL) || (offset >= b->len))
    return 0;

  return b->buf[offset];
}

/* Gets a single byte from the offset position.  Performs safety checks that the read will not overflow. */
void bs_set_byte(bs *b, size_t offset, unsigned char byte) {
  if ((b == NULL) || (offset >= b->len))
    return;

  b->buf[offset] = byte;
}

/* Sets a length field in a TLS packet at the specified offset. */
void bs_set_ushort(bs *b, size_t offset, unsigned short length) {
  uint16_t u = htons(length);

  bs_set_byte(b, offset, (unsigned char)u);
  bs_set_byte(b, offset + 1, (unsigned char)(u >> 8));
}

/* Reads the specified number of bytes from socket s into byte string b.  Returns 0 on success, or errno on error. */
int bs_read_socket(bs *b, int s, size_t num_bytes) {
  int ret = -1, n = 0;
  unsigned int i = 0;
  size_t old_len = 0, bytes_read = 0;
  const time_t deadline = time(NULL) + 30; /* The socket's timeout starts again with each byte. */

  if (b == NULL)
    return -1;

  /* Append num_bytes to the byte string to ensure that the underlying buffer is resized appropriately.  Then reset the length. */
  old_len = b->len;
  for (; i < (num_bytes / sizeof(uint32_t)) + 1; i++)
    bs_append_uint32_t(b, 0);

  b->len = old_len;

  /* Read in num_bytes from the socket and store it in the underlying buffer. */
  bytes_read = 0;
  while (bytes_read < num_bytes) {
    if (time(NULL) > deadline) {
      ret = ETIMEDOUT;
      b->len += bytes_read;
      goto err;
    }
    n = recv(s, b->buf + b->len + bytes_read, num_bytes - bytes_read, 0);
    if (n <= 0) {
      /* errno is only set by a failed recv(); 0 means the peer closed the connection. */
      if ((n < 0) && (errno != 0) && (errno != ECONNRESET))
        ret = errno;

      b->len += bytes_read;
      goto err;
    }
    bytes_read += n;
  }
  b->len += bytes_read;
  ret = 0;

err:
  return ret;
}


/* Generates a MLKEM encapsulation key and appends it to the string.  variant field must be 512, 768, or 1024. */
int bs_append_mlkem(unsigned int variant, bs *b) {

  char *mlkem_str = NULL;
  if (variant == 512)
    mlkem_str = "ML-KEM-512";
  else if (variant == 768)
    mlkem_str = "ML-KEM-768";
  else if (variant == 1024)
    mlkem_str = "ML-KEM-1024";
  else {
    fprintf(stderr, "Unimplemented MLKEM variant: %u\n", variant);
    return 0;
  }

  /* Generate the key. */
  EVP_PKEY *mlkem_key = EVP_PKEY_Q_keygen(NULL, NULL, mlkem_str);
  if (!mlkem_key) {
    fprintf(stderr, "Failed to generate MLKEM%u key.\n", variant);
    return 0;
  }

  /* Extract the encapsulation key. */
  unsigned char *encap_key = NULL;
  size_t encap_key_len = EVP_PKEY_get1_encoded_public_key(mlkem_key, &encap_key);

  if ((encap_key_len == 0) || (encap_key == NULL)) {
    fprintf(stderr, "Failed to extract encapsulation key for MLKEM%u.\n", variant);
    EVP_PKEY_free(mlkem_key);
    return 0;
  }

  /* Append it to the string. */
  bs_append_bytes(b, encap_key, encap_key_len);

  /* Free the keys. */
  EVP_PKEY_free(mlkem_key);
  OPENSSL_free(encap_key);

  return 1;
}


/* Internal function.  Use  bs_append_x25519_pubkey() and bs_append_x448_pubkey() instead. */
void __bs_append_xstar_pubkey(bs *b, unsigned int gen_x25519) {
  unsigned char public_key[64] = {0};  /* X25519 requires 32 bytes minimum, and X448 requires 56 bytes minimum. */
  size_t public_key_len = sizeof(public_key);
  EVP_PKEY *pkey = NULL;
  EVP_PKEY_CTX *pctx = NULL;


  /* Create an X25519 or X448 key depending on which is requested. */
  if (gen_x25519)
    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
  else
    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X448, NULL);

  /* Create the private and public keys, and append the raw public key to the byte string. */
  EVP_PKEY_keygen_init(pctx);
  EVP_PKEY_keygen(pctx, &pkey);
  EVP_PKEY_get_raw_public_key(pkey, public_key, &public_key_len);
  bs_append_bytes(b, public_key, public_key_len);

  EVP_PKEY_free(pkey);  pkey = NULL;
  EVP_PKEY_CTX_free(pctx);  pctx = NULL;
}


/* Generates a random x25519 public key and appends it to the byte string. */
void bs_append_x25519_pubkey(bs *b) {
  __bs_append_xstar_pubkey(b, 1);
}


/* Generates a random x448 public key and appends it to the byte string. */
void bs_append_x448_pubkey(bs *b) {
  __bs_append_xstar_pubkey(b, 0);
}


/* Returns true if the ServerHello response contains TLSv1.3 in its supported_versions extension. */
unsigned int checkSupportedVersionsExtensionForTLS13(bs *server_hello) {

  unsigned int handshake_record_len = bs_get_byte(server_hello, 3) << 8 | bs_get_byte(server_hello, 4);

  /* The Server Hello *record* passed into this function can have multiple handshake protocols inside.  We need to find the Server Hello *handshake protocol*, specifically, since that contains the extensions we need to parse. */
  unsigned int handshake_record_ptr = 5;
  while (handshake_record_ptr < handshake_record_len) {
    unsigned int handshake_protocol_type = bs_get_byte(server_hello, handshake_record_ptr);
    unsigned int handshake_protocol_len = bs_get_byte(server_hello, handshake_record_ptr + 1) << 16 | bs_get_byte(server_hello, handshake_record_ptr + 2) << 8 | bs_get_byte(server_hello, handshake_record_ptr + 3);

    /* We found the Server Hello handshake protocol entry... */
    if (handshake_protocol_type == 2) {

      /* The session ID field is variable, so we need to find its length first so we can skip over it and get to the extensions section. */
      unsigned int session_id_len = (unsigned int)bs_get_byte(server_hello, handshake_record_ptr + 5 + 32 + 1);

      /* Get the length of all the extensions. */
      unsigned int extensions_len_offset = handshake_record_ptr + 5 + 32 + 1 + session_id_len + 4;
      unsigned int extensions_len = bs_get_byte(server_hello, extensions_len_offset) << 8 | bs_get_byte(server_hello, extensions_len_offset + 1);

      /* Loop through each extension. */
      unsigned int extensions_base_offset = extensions_len_offset + 2;
      unsigned int extensions_offset = 0;
      while (extensions_offset < extensions_len) {

	/* Get the extension type and length. */
	unsigned int extension_type = bs_get_byte(server_hello, extensions_base_offset + extensions_offset) << 8 | bs_get_byte(server_hello, extensions_base_offset + extensions_offset + 1);
	unsigned int extension_len = bs_get_byte(server_hello, extensions_base_offset + extensions_offset + 2) << 8 | bs_get_byte(server_hello, extensions_base_offset + extensions_offset + 3);

	/* The supported_version extension is type 43. */
	if (extension_type == 43) {

	  /* The length of this extension should be divisible by 2, since the TLS versions are each 2 bytes. */
	  if ((extension_len % 2) != 0) {
	    fprintf(stderr, "Error in %s: extension length for supported_versions is not even!: %u\n", __func__, extension_len);
	    return 0;
	  }

	  /* Loop through all the TLS versions in the supported_versions extension.  Each version uses two bytes. */
	  for (int i = 0; i < extension_len; i += 2) {
	    unsigned int tls_high_byte = (unsigned int)bs_get_byte(server_hello, extensions_base_offset + extensions_offset + 4 + i);
	    unsigned int tls_low_byte = (unsigned int)bs_get_byte(server_hello, extensions_base_offset + extensions_offset + 5 + i);

	    /* If we find TLS version 0x0304 in the supported_versions extension, then the server supports TLSv1.3! */
	    if ((tls_high_byte == 3) && (tls_low_byte == 4))
	      return 1;
	  }
	}

	extensions_offset += (4 + extension_len);
      }

      /* We already found the Server Hello protocol handshake and looked through all the extensions.  If we reached here, then there's no point in continuing. */
      return 0;
    }

    handshake_record_ptr += (4 + handshake_protocol_len);
  }

  return 0;
}


/* Returns true if a specific TLS version is supported by the server. */
unsigned int checkIfTLSVersionIsSupported(struct sslCheckOptions *options, unsigned int tls_version) {
  bs *tls_extensions = NULL, *ciphersuite_list = NULL, *client_hello = NULL, *server_hello = NULL;
  int ret = false, s = -1;


  tls_extensions = makeTLSExtensions(options, 1);

  /* Add the supported_groups extension. */
  tlsExtensionAddSupportedGroups(tls_version, tls_extensions);

  if (tls_version == TLSv1_3) {
    /* Add key share for X25519 & X25519MLKEM768. */
    tlsExtensionAddDefaultKeyShare(tls_extensions);

    /* Explicitly mark that this is a TLSv1.3 Client Hello. */
    tlsExtensionAddTLSv1_3(tls_extensions);
  }

  /* Update the length of the extensions. */
  tlsExtensionUpdateLength(tls_extensions);


  ciphersuite_list = makeCiphersuiteListAll(tls_version);
  client_hello = makeClientHello(options, tls_version, ciphersuite_list, tls_extensions);
  bs_free(&ciphersuite_list);
  bs_free(&tls_extensions);

  /* Now connect to the target server. */
  s = tcpConnect(options);
  if (s == 0)
    goto done;

  /* Send the Client Hello message. */
  if (send(s, bs_get_bytes(client_hello), bs_get_len(client_hello), 0) <= 0) {
    printf_error("send() failed while sending Client Hello: %d (%s)", errno, strerror(errno));
    goto done; /* Returns false. */
  }
  bs_free(&client_hello);

  server_hello = getServerHello(s);

  /* If we don't receive a proper Server Hello message, then this TLS version is not supported. */
  if (server_hello == NULL)
    goto done;

  unsigned int expected_tls_version_low = tls_version + 1;
  if (tls_version == TLSv1_3)
    expected_tls_version_low = 3;

  /* Get the server's TLS version and compare it with what we sent. */
  unsigned int server_tls_version_high = bs_get_byte(server_hello, 9);
  unsigned int server_tls_version_low = bs_get_byte(server_hello, 10);
  if ((server_tls_version_high != 3) || (server_tls_version_low != expected_tls_version_low))
    goto done;

  /* TLSv1.3's ServerHello will be tagged as TLSv1.2 in the header, but will include v1.3 in the supported_versions extension.  Some servers (like Windows Server 2019), when only supporting v1.2, will still respond with a ServerHello to our v1.3 Client Hello.  So to eliminate false positives, we need to check the supported_versions extension and ensure v1.3 is listed there. */
  if ((tls_version == TLSv1_3) && (!checkSupportedVersionsExtensionForTLS13(server_hello)))
    goto done;

  /* A valid Server Hello was returned, so this TLS version is supported. */
  ret = true;

 done:
  CLOSE(s);
  bs_free(&ciphersuite_list);
  bs_free(&tls_extensions);
  bs_free(&client_hello);
  bs_free(&server_hello);

  /* If we're about to return false, let's make one last attempt using OpenSSL's built-in functions to test the protocol. Some non-standard TLS stacks don't like our ClientHello because it includes "too many" ciphersuite options (even though it is perfectly valid per the specs). */
  if (ret == false)
    ret = checkIfTLSVersionIsSupported_Backup(options, tls_version);

  return ret;
}

/* Makes a fallback attempt to check if a TLS version is supported.  Uses OpenSSL's functions instead of building our own ClientHello.  Useful in odd cases where non-standard TLS stacks reject our valid ClientHellos. */
unsigned int checkIfTLSVersionIsSupported_Backup(struct sslCheckOptions *options, unsigned int tls_version) {

  int ret = false;
  int version = -1;
  int socketDescriptor = -1;
  SSL *ssl = NULL;
  const SSL_METHOD *sslMethod = NULL;

  /* Determine the right client method, ciphersuite list, and TLS version we need to work with. */
  strncpy(options->cipherstring, CIPHERSUITE_LIST_ALL, sizeof(options->cipherstring) - 1);
  if (tls_version == TLSv1_0) {
    sslMethod = TLSv1_client_method();
    version = TLS1_VERSION;
  } else if (tls_version == TLSv1_1) {
    sslMethod = TLSv1_1_client_method();
    version = TLS1_1_VERSION;
  } else if (tls_version == TLSv1_2) {
    sslMethod = TLSv1_2_client_method();
    version = TLS1_2_VERSION;
  } else if (tls_version == TLSv1_3) {
    sslMethod = TLSv1_3_client_method();
    version = TLS1_3_VERSION;
    strncpy(options->cipherstring, TLSV13_CIPHERSUITES, sizeof(options->cipherstring) - 1);
  }

  if (sslMethod == NULL)
    goto done;

  printf_verbose("Using fallback method for checking if %s is supported.\n", getPrintableTLSName(tls_version));

  /* Connect to the target host. */
  socketDescriptor = tcpConnect(options);
  if (socketDescriptor == 0) {
    printf_verbose("%s: failed to connect to target.\n", __func__);
    goto done;
  }

  /* Create a new context. */
  options->ctx = new_CTX(sslMethod);
  if (options->ctx == NULL) {
    printf_verbose("%s: failed to create context.\n", __func__);
    goto done;
  }

  /* Set the minimum and maximum protocol versions to the same thing.  This ensures that if we connect, we're only connected with this exact TLS version. */
  if (!SSL_CTX_set_min_proto_version(options->ctx, version)) {
    printf_verbose("%s: failed to set minimum protocol version.\n", __func__);
    goto done;
  }

  if (!SSL_CTX_set_max_proto_version(options->ctx, version)) {
    printf_verbose("%s: failed to set maximum protocol version.\n", __func__);
    goto done;
  }

  /* Set the ciphersuite string in the context. */
  if (!setCipherSuite(options, sslMethod, options->cipherstring)) {
    printf_verbose("%s: failed to set the ciphersuite list: [%s]\n", __func__, options->cipherstring);
    goto done;
  }

  /* Create the SSL object. */
  ssl = new_SSL(options->ctx);
  if (ssl == NULL) {
    printf_verbose("%s: failed to create SSL object.\n", __func__);
    goto done;
  }

  /* Set the SNI. */
  if (!SSL_set_tlsext_host_name(ssl, options->sniname)) {
    printf_verbose("%s: failed to set SNI.\n", __func__);
    goto done;
  }

  /* Wrap the raw socket with a new BIO. */
  BIO *bio = newSocketBio(socketDescriptor);
  if (bio == NULL) {
    printf_verbose("%s: failed to create BIO socket.\n", __func__);
    goto done;
  }

  SSL_set_bio(ssl, bio, bio);

  /* Start the TLS handshake. */
  int connStatus = SSL_connect(ssl);
  if (connStatus == 1) {
    ret = true;
    printf_verbose("Backup connection succeeded for %s!\n", getPrintableTLSName(tls_version));
  } else {
    printf_verbose("%s: backup connection failed: %d\n", __func__, SSL_get_error(ssl, connStatus));
  }

 done:
  CLOSE(socketDescriptor);
  FREE_CTX(options->ctx);
  FREE_SSL(ssl);
  return ret;
}

/* Given a TLSv1_? constant, return its printable string representation. */
char *getPrintableTLSName(unsigned int tls_version) {
  switch (tls_version) {
  case TLSv1_0:
    return "TLSv1.0";
  case TLSv1_1:
    return "TLSv1.1";
  case TLSv1_2:
    return "TLSv1.2";
  case TLSv1_3:
    return "TLSv1.3";
  default:
    return "Unknown";
  }
}

/* Returns a byte string of all TLSv1.3 cipher suites.  The caller must eventually call bs_free() on it. */
bs *makeCiphersuiteListTLS13All() {
  bs *ciphersuite_list = NULL;

  bs_new_size(&ciphersuite_list, 16);
  bs_append_bytes(ciphersuite_list, (unsigned char []) {
    0x13, 0x01, // TLS_AES_128_GCM_SHA256
    0x13, 0x02, // TLS_AES_256_GCM_SHA384
    0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
    0x13, 0x04, // TLS_AES_128_CCM_SHA256
    0x13, 0x05, // TLS_AES_128_CCM_8_SHA256
  }, 10);

  return ciphersuite_list;
}


/* Returns a byte string with a list of all ciphersuites registered by IANA. */
bs *makeCiphersuiteListAll(unsigned int tls_version) {
  bs *ciphersuite_list = NULL;

  /* If its TLSv1.3, return the smaller v1.3-specific list. */
  if (tls_version == TLSv1_3)
    return makeCiphersuiteListTLS13All();

  bs_new_size(&ciphersuite_list, 1024);

  for (int i = 0; i < (sizeof(missing_ciphersuites) / sizeof(struct missing_ciphersuite)); i++) {
    if (!strstr(missing_ciphersuites[i].protocol_name, "PRIVATE_CIPHER_"))
      bs_append_ushort(ciphersuite_list, missing_ciphersuites[i].id);
  }

  /* Append TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00ff), otherwise some servers will reject the connection outright. */
  bs_append_ushort(ciphersuite_list, 255);

  return ciphersuite_list;
}


/* Returns a byte string with a list of all missing ciphersuites for a given TLS version (TLSv1_? constant) .*/
bs *makeCiphersuiteListMissing(unsigned int tls_version) {
  bs *ciphersuite_list = NULL;

  bs_new_size(&ciphersuite_list, 1024);

  if (tls_version == TLSv1_0)
    tls_version = V1_0;
  else if (tls_version == TLSv1_1)
    tls_version = V1_1;
  else if (tls_version == TLSv1_2)
    tls_version = V1_2;

  for (int i = 0; i < (sizeof(missing_ciphersuites) / sizeof(struct missing_ciphersuite)); i++) {
    /* Append only those that OpenSSL does not cover, and those that were not already accepted through a previous run. */
    if ((missing_ciphersuites[i].check_tls_versions & tls_version) && ((missing_ciphersuites[i].accepted_tls_versions & tls_version) == 0)) {
      bs_append_ushort(ciphersuite_list, missing_ciphersuites[i].id);
    }
  }

  return ciphersuite_list;
}

/* Marks a ciphersuite as found so that it is not re-tested again. */
void markFoundCiphersuite(unsigned short server_cipher_id, unsigned int tls_version) {
  if (tls_version == TLSv1_0)
    tls_version = V1_0;
  else if (tls_version == TLSv1_1)
    tls_version = V1_1;
  else if (tls_version == TLSv1_2)
    tls_version = V1_2;

  for (int i = 0; i < (sizeof(missing_ciphersuites) / sizeof(struct missing_ciphersuite)); i++) {
    if (missing_ciphersuites[i].id == server_cipher_id) {
      missing_ciphersuites[i].accepted_tls_versions |= tls_version;
      break;
    }
  }
}

/* Resolves an IANA cipher ID to its IANA name.  Sets the cipher_bits argument to the cipher strength (or to -1 if unknown).  Returns "UNKNOWN_CIPHER if cipher ID is not found. */
char *resolveCipherID(unsigned short cipher_id, int *cipher_bits) {
  for (int i = 0; i < (sizeof(missing_ciphersuites) / sizeof(struct missing_ciphersuite)); i++) {
    if (missing_ciphersuites[i].id == cipher_id) {
      *cipher_bits = missing_ciphersuites[i].bits;
      return missing_ciphersuites[i].protocol_name;
    }
  }
  *cipher_bits = -1;
  return "UNKNOWN_CIPHER";
}

/* Creates a basic set of TLS extensions, including SNI, ec_point_formats, Session Ticket TLS, and signature_algorithms. */
bs *makeTLSExtensions(struct sslCheckOptions *options, unsigned int include_signature_algorithms) {
  bs *tls_extensions = NULL;

  bs_new_size(&tls_extensions, 64);

  /* Add the length of the extensions (to be filled in later). */
  bs_append_ushort(tls_extensions, 0);

  /* Extension: server name */
  uint16_t sni_length = strlen(options->sniname);
  uint16_t sni_list_length = sni_length + 3;
  uint16_t extension_length = sni_list_length + 2;

  bs_append_ushort(tls_extensions, 0x0000); /* Extension: server_name */
  bs_append_ushort(tls_extensions, extension_length);
  bs_append_ushort(tls_extensions, sni_list_length);
  bs_append_bytes(tls_extensions, (unsigned char []) { 0x00 /* Server Name Type: host_name */ }, 1);
  bs_append_ushort(tls_extensions, sni_length); /* The length of the hostname. */
  bs_append_bytes(tls_extensions, (unsigned char *)options->sniname, sni_length); /* The hostname itself. */

  /* Extension: ec_point_formats */
  bs_append_bytes(tls_extensions, (unsigned char []) {
    0x00, 0x0b, // Extension: ec_point_formats (11)
    0x00, 0x04, // Extension Length (4)
    0x03, // EC Point Formats Length (3)
    0x00, // Uncompressed
    0x01, // ansiX962_compressed_prime
    0x02, // ansiX962_compressed_char2
  }, 8);

  /* Extension: SessionTicket TLS */
  bs_append_bytes(tls_extensions, (unsigned char []) {
    0x00, 0x23, // Extension: SessionTicket TLS (35)
    0x00, 0x00, // Extension Length (0)
  }, 4);

  if (include_signature_algorithms) {
    /* Extension: signature_algorithms */
    bs_append_bytes(tls_extensions, (unsigned char []) {
      0x00, 0x0d, // Extension: signature_algorithms (13)
      0x00, 0x36, // Extension Length (54)
      0x00, 0x34, // Signature Hash Algorithms Length (52)
      0x08, 0x04, // rsa_pss_rsae_sha256
      0x08, 0x05, // rsa_pss_rsae_sha384
      0x08, 0x06, // rsa_pss_rsae_sha512
      0x08, 0x07, // ed25519
      0x08, 0x08, // ed448
      0x08, 0x09, // rsa_pss_pss_sha256
      0x08, 0x0a, // rsa_pss_pss_sha384
      0x08, 0x0b, // rsa_pss_pss_sha512
      0x06, 0x01, // rsa_pkcs1_sha512
      0x06, 0x02, // SHA512 DSA
      0x06, 0x03, // ecdsa_secp521r1_sha512
      0x05, 0x01, // rsa_pkcs1_sha384
      0x05, 0x02, // SHA384 DSA
      0x05, 0x03, // ecdsa_secp384r1_sha384
      0x04, 0x01, // rsa_pkcs1_sha256"
      0x04, 0x02, // SHA256 DSA
      0x04, 0x03, // ecdsa_secp256r1_sha256
      0x03, 0x01, // SHA224 ECDSA
      0x03, 0x02, // SHA224 DSA
      0x03, 0x03, // SHA224 ECDSA
      0x02, 0x01, // rsa_pkcs1_sha1
      0x02, 0x02, // SHA1 DSA
      0x02, 0x03, // ecdsa_sha1
      0x09, 0x04, // mldsa44
      0x09, 0x05, // mldsa65
      0x09, 0x06, // mldsa87
    }, 58);
  }

  /* Set the extension length. */
  tlsExtensionUpdateLength(tls_extensions);
  return tls_extensions;
}

/* Adds the TLS supported_versions extension, set to TLSv1.3 only. */
void tlsExtensionAddTLSv1_3(bs *tls_extensions) {
  bs_append_bytes(tls_extensions, (unsigned char []) {
      0x00, 0x2b, // supported_versions (43)
      0x00, 0x03, // Length
      0x02,       // Supported Versions Length
      0x03, 0x04, // Supported Version: TLS v1.3
  }, 7);
  tlsExtensionUpdateLength(tls_extensions);
}

/* Adds default key_share extension. */
void tlsExtensionAddDefaultKeyShare(bs *tls_extensions) {

  bs_append_bytes(tls_extensions, (unsigned char []) {
    0x00, 0x33, // key_share (51)
    0x04, 0xea, // Length (1258)
    0x04, 0xe8, // Key Share List Length (1256)
    0x00, 0x1d, // Group ID (X25519)
    0x00, 0x20, // Key Exchange Length (32)
  }, 10);

  /* Append a random X25519 public key. */
  bs_append_x25519_pubkey(tls_extensions);

  bs_append_bytes(tls_extensions, (unsigned char []) {
    0x11, 0xec, // Group ID (X25519MLKEM768)
    0x04, 0xc0, // Length (1216)
  }, 4);

  /* Append the MLKEM768 encapsulation key with an X25519 key concatenated. */
  bs_append_mlkem(768, tls_extensions);
  bs_append_x25519_pubkey(tls_extensions);

  /* Update the length of the extensions. */
  tlsExtensionUpdateLength(tls_extensions);
}

/* Adds the supported_groups extension, depending on the version of TLS we're speaking. */
void tlsExtensionAddSupportedGroups(unsigned int tls_version, bs *tls_extensions) {

  /* The supported groups we send is dependent on what version of TLS we're speaking.  Some groups are only defined for TLS v1.3. */
  if (tls_version == TLSv1_3) {
    bs_append_bytes(tls_extensions, (unsigned char []) {
      0x00, 0x0a, // Extension: supported_groups (10)
      0x00, 0x24, // Extension Length (36)
      0x00, 0x22, // Supported Groups List Length (34)
      0x00, 0x17, // secp256r1
      0x00, 0x19, // secp521r1
      0x00, 0x18, // secp384r1
      0x00, 0x1d, // X25519
      0x00, 0x1e, // X448
      0x01, 0x00, // FFDHE2048
      0x01, 0x01, // FFDHE3072
      0x01, 0x02, // FFDHE4096
      0x01, 0x03, // FFDHE6144
      0x01, 0x04, // FFDHE8192
      0x11, 0xec, // X25519MLKEM768
      0x63, 0x99, // X25519Kyber768Draft00
      0x11, 0xeb, // SecP256r1MLKEM768
      0x11, 0xed, // SecP384r1MLKEM1024
      0x02, 0x02, // MLKEM1024
      0x02, 0x01, // MLKEM768
      0x02, 0x00, // MLKEM512
    }, 40);
  } else {
    bs_append_bytes(tls_extensions, (unsigned char []) {
      0x00, 0x0a, // Extension: supported_groups (10)
      0x00, 0x1c, // Extension Length (28)
      0x00, 0x1a, // Supported Groups List Length (26)
      0x00, 0x17, // secp256r1
      0x00, 0x19, // secp521r1
      0x00, 0x1c, // brainpoolP512r1
      0x00, 0x1b, // brainpoolP384r1
      0x00, 0x18, // secp384r1
      0x00, 0x1a, // brainpoolP256r1
      0x00, 0x16, // secp256k1
      0x00, 0x0e, // sect571r1
      0x00, 0x0d, // sect571k1
      0x00, 0x0b, // sect409k1
      0x00, 0x0c, // sect409r1
      0x00, 0x09, // sect283k1
      0x00, 0x0a, // sect283r1
    }, 32);
  }

  /* Update the length of the extensions. */
  tlsExtensionUpdateLength(tls_extensions);
}

/* Retrieves a TLS Handshake record, or returns NULL on error. */
bs *getTLSHandshakeRecord(int s) {
  bs *tls_record = NULL;
  bs_new_size(&tls_record, 512);

  /* Read in the first 5 bytes to get the length of the rest of the record. */
  int err = bs_read_socket(tls_record, s, 5);
  if (err != 0)
    goto err;

  /* Ensure that the Content Type is Handshake (22). */
  if (bs_get_byte(tls_record, 0) != 0x16)
    goto err;

  /* Get the length of the record. */
  unsigned short packet_len = (bs_get_byte(tls_record, 3) << 8) | bs_get_byte(tls_record, 4);

  /* Read in the rest of the record. */
  err = bs_read_socket(tls_record, s, packet_len);
  if (err != 0)
    goto err;

  return tls_record;

 err:
  bs_free(&tls_record);
  return NULL;
}

/* Update the length of the TLS extensions. */
void tlsExtensionUpdateLength(bs *tls_extensions) {
  bs_set_ushort(tls_extensions, 0, bs_get_len(tls_extensions) - 2);
}

/* From socket s, reads a ServerHello from the network.  Returns a byte string on success (which the caller must bs_free()), or NULL on failure. */
bs *getServerHello(int s) {
  bs *server_hello = getTLSHandshakeRecord(s);

  if (server_hello == NULL)
    goto err;

  /* Ensure that the Handshake Type is Server Hello (2). */
  if (bs_get_byte(server_hello, 5) != 0x02)
    goto err;

  return server_hello;

 err:
  bs_free(&server_hello);
  return NULL;
}

/* Returns a byte string (which the caller must later bs_free()) containing a TLS Client Hello message.  The 'tls_version' must be one of the TLSv1_? constants.  The specified ciphersuite list and TLS extensions will be included.  */
bs *makeClientHello(struct sslCheckOptions *options, unsigned int tls_version, bs *ciphersuite_list, bs *tls_extensions) {
  bs *client_hello = NULL;
  unsigned int tls_record_version_low_byte = 1, tls_handshake_version_low_byte = 1;
  time_t time_now = time(NULL);


  /* For TLSv1.0, 1.1, and 1.2, the TLS Record version and Handshake version are the same (and what they should be).  For TLSv1.3, the TLS Record claims to be TLSv1.0 and the Handshake claims to be TLSv1.2; this is for compatibility of buggy middleware that most implementations follow. */
  if (tls_version < TLSv1_3) {
    tls_record_version_low_byte += tls_version;
    tls_handshake_version_low_byte += tls_version;
  } else {
    tls_record_version_low_byte = 1;
    tls_handshake_version_low_byte = 3;
  }

  /* Allocate byte string for the Client Hello and TLS extensions. */
  bs_new_size(&client_hello, 1024);

  /* Build the TLSv1 Record with the ClientHello message. */
  bs_append_bytes(client_hello, (unsigned char []) {
    0x16,       // Content Type: Handshake (22)
    0x03, (unsigned char)tls_record_version_low_byte, // Version: TLS 1.x
    0x00, 0x00, // Length (to be filled in later)
    0x01,       // Handshake Type: Client Hello
    0x00, 0x00, 0x00, // Length (to be filled in later)
    0x03, (unsigned char)tls_handshake_version_low_byte, // Version: TLS 1.x
  }, 11);

  /* Random (32 bytes), then a 32-byte session ID, as TLSv1.3 middlebox compatibility mode sends.  Both come from the
     CSPRNG; should it fail, a value derived from the time still makes a well-formed message. */
  unsigned char random_bytes[64];
  if (RAND_bytes(random_bytes, sizeof(random_bytes)) != 1)
    for (size_t i = 0; i < sizeof(random_bytes); i++)
      random_bytes[i] = (unsigned char)((uint32_t)time_now >> (8 * (i % 4))) ^ (unsigned char)(i * 37u);
  bs_append_bytes(client_hello, random_bytes, 32);
  bs_append_bytes(client_hello, (unsigned char []) { 32 }, 1);
  bs_append_bytes(client_hello, random_bytes + 32, 32);

  /* Add the length (in bytes) of the ciphersuites list to the Client Hello. */
  bs_append_ushort(client_hello, bs_get_len(ciphersuite_list));

  /* Add the ciphersuite list. */
  bs_append_bs(client_hello, ciphersuite_list);

  /* Add the compression options. */
  bs_append_bytes(client_hello, (unsigned char []) {
    0x01, // Compression Methods Length (1)
    0x00  // Compression Method: null (0)
  }, 2);

  /* Add the extensions to the Client Hello. */
  bs_append_bs(client_hello, tls_extensions);

  /* Set the length of the Client Hello. */
  bs_set_byte(client_hello, 6, 0);
  bs_set_ushort(client_hello, 7, bs_get_len(client_hello) - 9);

  /* Set the length of the Record Layer. */
  bs_set_ushort(client_hello, 3, bs_get_len(client_hello) - 5);
  return client_hello;
}

/* Checks all ciphersuites that OpenSSL does not support.  When version is 0, TLSv1.0 is tested.  When set to 1, TLSv1.1 is tested.  When set to 2, TLSv1.2 is tested. */
int testMissingCiphers(struct sslCheckOptions *options, unsigned int tls_version) {
  int ret = false, s = -1, valid_cipher_id = false;
  unsigned int tls_version_low_byte = 1;
  char *tls_printable_name = getPrintableTLSName(tls_version);
  bs *client_hello = NULL, *server_hello = NULL, *ciphersuite_list = NULL, *tls_extensions = NULL;


  tls_version_low_byte += tls_version;

  /* Continue until a Server Hello isn't received. */
  while (1) {
    int cipher_bits = -1;
    char *cipher_name = NULL;
    struct timeval tval_start = {0}, tval_end = {0}, tval_elapsed = {0};


    gettimeofday(&tval_start, NULL);

    tls_extensions = makeTLSExtensions(options, 1);

    /* Extension: supported_groups */
    bs_append_bytes(tls_extensions, (unsigned char []) {
      0x00, 0x0a, // Extension: supported_groups (10)
      0x00, 0x1c, // Extension Length (28)
      0x00, 0x1a, // Supported Groups List Length (26)
      0x00, 0x17, // secp256r1
      0x00, 0x19, // secp521r1
      0x00, 0x1c, // brainpoolP512r1
      0x00, 0x1b, // brainpoolP384r1
      0x00, 0x18, // secp384r1
      0x00, 0x1a, // brainpoolP256r1
      0x00, 0x16, // secp256k1
      0x00, 0x0e, // sect571r1
      0x00, 0x0d, // sect571k1
      0x00, 0x0b, // sect409k1
      0x00, 0x0c, // sect409r1
      0x00, 0x09, // sect283k1
      0x00, 0x0a, // sect283r1
    }, 32);

    tlsExtensionUpdateLength(tls_extensions);

    /* Construct the list of all ciphersuites not implemented by OpenSSL. */
    ciphersuite_list = makeCiphersuiteListMissing(tls_version);

    client_hello = makeClientHello(options, tls_version, ciphersuite_list, tls_extensions);
    bs_free(&tls_extensions);

    /* Now connect to the target server. */
    s = tcpConnect(options);
    if (s == 0)
      goto done;

    /* Send the Client Hello message. */
    if (send(s, bs_get_bytes(client_hello), bs_get_len(client_hello), 0) <= 0) {
      printf_error("send() failed while sending Client Hello: %d (%s)", errno, strerror(errno));
      goto done; /* Returns false. */
    }
    bs_free(&client_hello);

    server_hello = getServerHello(s);

    /* If we don't receive a proper Server Hello message, or its too short, abort.  We need to reach at least the session ID field (offset 44). */
    if ((server_hello == NULL) || (bs_get_len(server_hello) < 44))
      goto done;

    /* Close the socket, since we're done reading. */
    CLOSE(s);

    /* Check that the TLS version returned is what we sent earlier. */
    if ((bs_get_byte(server_hello, 1) != 0x03) || (bs_get_byte(server_hello, 2) != (unsigned char)tls_version_low_byte))
      goto done;

    /* At this point, the test is considered a success, even if the server rejects our Client Hello. */
    ret = true;

    /* Get the length of the session ID.  We must jump over this to reach the ciphersuite selected by the server. */
    unsigned int session_id_len = bs_get_byte(server_hello, 43);

    /* Its impossible for one byte to overflow an unsigned int (on any modern hardware), but still... */
    if ((session_id_len + 43 + 2 + 1) < session_id_len) {
      fprintf(stderr, "Error: potential integer overflow averted (%d).\n", session_id_len);
      exit(-1);
    }

    /* Check that the session ID length wouldn't put us past our buffer boundary. */
    if ((session_id_len + 43 + 2 + 1) > bs_get_len(server_hello)) {
      fprintf(stderr, "Error: size of server_hello (%"SIZE_T_FMT") is not large enough to reach cipher suite (%u).\n", sizeof(server_hello), session_id_len + 43 + 2);
      exit(-1);
    }

    /* Extract the cipher ID. */
    unsigned char cipher_id_byte1 = bs_get_byte(server_hello, session_id_len + 43 + 1);
    unsigned char cipher_id_byte2 = bs_get_byte(server_hello, session_id_len + 43 + 2);
    unsigned short cipher_id = (cipher_id_byte1 << 8) | cipher_id_byte2;

    bs_free(&server_hello);

    /* Check that the server returned a cipher ID that we requested.  Some servers
     * will return a cipher ID that we didn't request when our ciphersuite list
     * doesn't match anything (this likely violates the spec, but real servers in the
     * wild do this sometimes, so we have to handle it).  When this happens, we
     * conclude that the server does not accept any of the ciphers, so we're done. */
    valid_cipher_id = false;
    for (int i = 0; i < (bs_get_len(ciphersuite_list) / 2) && (valid_cipher_id == false); i++) {
      if ((bs_get_byte(ciphersuite_list, i * 2) == cipher_id_byte1) &&
          (bs_get_byte(ciphersuite_list, (i * 2) + 1) == cipher_id_byte2))
        valid_cipher_id = true;
    }

    if (valid_cipher_id == false)
      goto done;

    bs_free(&ciphersuite_list);

    /* Mark this cipher ID as supported by the server, so when we loop again, the next ciphersuite list doesn't include it. */
    markFoundCiphersuite(cipher_id, tls_version);

    /* Get the IANA name and cipher bit strength (maybe -1 when unknown). */
    cipher_name = resolveCipherID(cipher_id, &cipher_bits);

    /* Get the number of milliseconds that have elapsed. */
    gettimeofday(&tval_end, NULL);
    timersub(&tval_end, &tval_start, &tval_elapsed);
    unsigned int milliseconds_elapsed = tval_elapsed.tv_sec * 1000 + (int)tval_elapsed.tv_usec / 1000;

    /* Output the cipher information. */
    outputCipher(options, NULL, tls_printable_name, cipher_id, cipher_name, cipher_bits, 1, milliseconds_elapsed);
  }

 done:
  CLOSE(s);
  bs_free(&ciphersuite_list);
  bs_free(&tls_extensions);
  bs_free(&client_hello);
  bs_free(&server_hello);
  return ret;
}

/* Enumerates all the group key exchanges supported by the server.  Tests TLSv1.3 (if enabled) and,
 * by default, only the highest supported protocol between TLSv1.0 and v1.2.  With --all-groups,
 * tests every supported TLSv1.0-1.2 version so that groups only accepted under older protocol
 * policies are not missed. */
int testSupportedGroups(struct sslCheckOptions *options) {
  int ret = true, s = -1;
  unsigned int printed_header = 0;
  int test_versions[4] = {-1, -1, -1, -1};
  bs *client_hello = NULL, *ciphersuite_list = NULL, *tls_extensions = NULL, *tls_record = NULL, *key_exchange = NULL;

  struct group_key_exchange {
    uint16_t group_id;
    char *group_name;
    unsigned int group_bit_strength; /* The bit strength equivalent of this group. */
    char *color;
    int nid;               /* NID for group, or -1 for X25519/X448. */
    unsigned int nid_type; /* One of the NID_TYPE_* flags. */
    uint16_t key_exchange_len;
  };


#define COL_PLAIN ""
#define NID_TYPE_UNUSED 0
#define NID_TYPE_ECDHE 1 /* For ECDHE curves (sec*, P-256/384-521) */
#define NID_TYPE_DHE 2   /* For ffdhe* */
#define NID_TYPE_X25519 3
#define NID_TYPE_X448 4
#define NID_TYPE_MLKEM512 5
#define NID_TYPE_MLKEM768 6
#define NID_TYPE_MLKEM1024 7
#define NID_TYPE_X25519MLKEM768 8
#define NID_TYPE_SECP256R1MLKEM768 9
#define NID_TYPE_SECP384R1MLKEM1024 10
#define NID_TYPE_BRAINPOOL_TLS13 11
#define NID_TYPE_X25519Kyber768Draft00 12

  /* Bit strength of DHE 2048 and 3072-bit moduli is taken directly from NIST SP 800-57 pt.1, rev4., pg. 53; DHE 4096, 6144, and 8192 are estimated using that document. */
  struct group_key_exchange group_key_exchanges[] = {
    {0x0001, "sect163k1", 81, COL_RED, NID_sect163k1, NID_TYPE_ECDHE, 0},
    {0x0002, "sect163r1", 81, COL_RED, NID_sect163r1, NID_TYPE_ECDHE, 0},
    {0x0003, "sect163r2", 81, COL_RED, NID_sect163r2, NID_TYPE_ECDHE, 0},
    {0x0004, "sect193r1", 96, COL_RED, NID_sect193r1, NID_TYPE_ECDHE, 0},
    {0x0005, "sect193r2", 96, COL_RED, NID_sect193r2, NID_TYPE_ECDHE, 0},
    {0x0006, "sect233k1", 116, COL_YELLOW, NID_sect233k1, NID_TYPE_ECDHE, 0},
    {0x0007, "sect233r1", 116, COL_YELLOW, NID_sect233r1, NID_TYPE_ECDHE, 0},
    {0x0008, "sect239k1", 119, COL_YELLOW, NID_sect239k1, NID_TYPE_ECDHE, 0},
    {0x0009, "sect283k1", 141, COL_PLAIN, NID_sect283k1, NID_TYPE_ECDHE, 0},
    {0x000a, "sect283r1", 141, COL_PLAIN, NID_sect283r1, NID_TYPE_ECDHE, 0},
    {0x000b, "sect409k1", 204, COL_PLAIN, NID_sect409k1, NID_TYPE_ECDHE, 0},
    {0x000c, "sect409r1", 204, COL_PLAIN, NID_sect409r1, NID_TYPE_ECDHE, 0},
    {0x000d, "sect571k1", 285, COL_PLAIN, NID_sect571k1, NID_TYPE_ECDHE, 0},
    {0x000e, "sect571r1", 285, COL_PLAIN, NID_sect571r1, NID_TYPE_ECDHE, 0},
    {0x000f, "secp160k1", 80, COL_RED, NID_secp160k1, NID_TYPE_ECDHE, 0},
    {0x0010, "secp160r1", 80, COL_RED, NID_secp160r1, NID_TYPE_ECDHE, 0},
    {0x0011, "secp160r2", 80, COL_RED, NID_secp160r2, NID_TYPE_ECDHE, 0},
    {0x0012, "secp192k1", 96, COL_RED, NID_secp192k1, NID_TYPE_ECDHE, 0},
    {0x0013, "secp192r1", 96, COL_RED, NID_X9_62_prime192v1, NID_TYPE_ECDHE, 0},
    {0x0014, "secp224k1", 112, COL_YELLOW, NID_secp224k1, NID_TYPE_ECDHE, 0},
    {0x0015, "secp224r1", 112, COL_YELLOW, NID_secp224r1, NID_TYPE_ECDHE, 0},
    {0x0016, "secp256k1", 128, COL_GREEN, NID_secp256k1, NID_TYPE_ECDHE, 0},  /* Marked green since this is the very well-tested Bitcoin curve. */
    {0x0017, "secp256r1 (NIST P-256)", 128, COL_PLAIN, NID_X9_62_prime256v1, NID_TYPE_ECDHE, 0},
    {0x0018, "secp384r1 (NIST P-384)", 192, COL_PLAIN, NID_secp384r1, NID_TYPE_ECDHE, 0},
    {0x0019, "secp521r1 (NIST P-521)", 260, COL_PLAIN, NID_secp521r1, NID_TYPE_ECDHE, 0},
    {0x001a, "brainpoolP256r1", 128, COL_PLAIN, NID_brainpoolP256r1, NID_TYPE_ECDHE, 0},
    {0x001b, "brainpoolP384r1", 192, COL_PLAIN, NID_brainpoolP384r1, NID_TYPE_ECDHE, 0},
    {0x001c, "brainpoolP512r1", 256, COL_PLAIN, NID_brainpoolP512r1, NID_TYPE_ECDHE, 0},
    {0x001d, "x25519", 128, COL_GREEN, -1, NID_TYPE_X25519, 32},
    {0x001e, "x448", 224, COL_GREEN, -1, NID_TYPE_X448, 56},
    {0x001f, "brainpoolP256r1tls13", 128, COL_PLAIN, -1, NID_TYPE_BRAINPOOL_TLS13, 0},
    {0x0020, "brainpoolP384r1tls13", 192, COL_PLAIN, -1, NID_TYPE_BRAINPOOL_TLS13, 0},
    {0x0021, "brainpoolP512r1tls13", 256, COL_PLAIN, -1, NID_TYPE_BRAINPOOL_TLS13, 0},
    {0x0029, "curveSM2", 128, COL_RED, NID_sm2, NID_TYPE_ECDHE, 0},
    {0x0100, "ffdhe2048", 112, COL_YELLOW, NID_ffdhe2048, NID_TYPE_DHE, 256},
    {0x0101, "ffdhe3072", 128, COL_PLAIN, NID_ffdhe3072, NID_TYPE_DHE, 384},
    {0x0102, "ffdhe4096", 150, COL_PLAIN, NID_ffdhe4096, NID_TYPE_DHE, 512},
    {0x0103, "ffdhe6144", 175, COL_PLAIN, NID_ffdhe6144, NID_TYPE_DHE, 768},
    {0x0104, "ffdhe8192", 192, COL_PLAIN, NID_ffdhe8192, NID_TYPE_DHE, 1024},
    /* There are no demonstrated weaknesses with the pure MLKEM groups.
     * But they've only very recently been standardised, and the implemenations
     * haven't really been battle-proved to the extent of other groups.
     * As such, they've flagged in yellow for now, but this should be reconsidered:
     * - In a couple of years (2027)
     * - If any significant weaknesses are identified
     * - If they're considered robust by projects like OpenSSH or OpenSSL */
    {0x0200, "MLKEM512", 128, COL_YELLOW, -1, NID_TYPE_MLKEM512, 800},
    {0x0201, "MLKEM768", 192, COL_YELLOW, -1, NID_TYPE_MLKEM768, 1184},
    {0x0202, "MLKEM1024", 256, COL_YELLOW, -1, NID_TYPE_MLKEM1024, 1568},
    {0x11eb, "SecP256r1MLKEM768", 192, COL_PLAIN, -1, NID_TYPE_SECP256R1MLKEM768, 1249},
    {0x11ec, "X25519MLKEM768", 192, COL_GREEN, -1, NID_TYPE_X25519MLKEM768, 1216},
    {0x11ed, "SecP384r1MLKEM1024", 256, COL_PLAIN, -1, NID_TYPE_SECP384R1MLKEM1024, 1665},
    /* X25519Kyber768Draft00 is the pre-standard (round 3) Kyber hybrid.  IANA
     * marks it obsolete, superseded by X25519MLKEM768 (0x11ec), and it is not
     * wire-compatible with FIPS 203 ML-KEM.  Major clients have dropped it
     * (Chrome 131, Go 1.24), so a server still offering it is running legacy
     * pre-standard crypto.  It's not known to be broken, so flag it in yellow
     * rather than red. */
    {0x6399, "X25519Kyber768Draft00", 192, COL_YELLOW, -1, NID_TYPE_X25519Kyber768Draft00, 1216},  };


  /* If TLSv1.3 is supported, test it first. */
  unsigned int index = 0;
  if (options->tls13_supported) {
    test_versions[index] = TLSv1_3;
    index++;
  }

  /* For TLSv1.2 and below: with --all-groups, test every supported version so
   * that groups only accepted under older protocol policies are not missed.
   * Without --all-groups, only test the highest supported version (default). */
  if (options->groups_all_versions) {
    if (options->tls12_supported) { test_versions[index] = TLSv1_2; index++; }
    if (options->tls11_supported) { test_versions[index] = TLSv1_1; index++; }
    if (options->tls10_supported) { test_versions[index] = TLSv1_0; index++; }
  } else {
    if (options->tls12_supported)      test_versions[index] = TLSv1_2;
    else if (options->tls11_supported) test_versions[index] = TLSv1_1;
    else if (options->tls10_supported) test_versions[index] = TLSv1_0;
  }

  /* Loop through the TLS versions to test. */
  for (index = 0; index < (sizeof(test_versions) / sizeof(int)); index++) {
    int tls_version = test_versions[index];

    /* If there's only one version to test... */
    if (tls_version == -1)
      break;

    if (tls_version == TLSv1_3)
      ciphersuite_list = makeCiphersuiteListAll(tls_version);
    else {
      /* Restrict to ephemeral (ECDHE/DHE) suites only: only ephemeral key exchange causes the
         server to negotiate a named group, which is what this scan is trying to discover.
         Static-KX suites (RSA, DH, ECDH) never produce a group in the server response. */
      bs_new(&ciphersuite_list);
      bs_append_bytes(ciphersuite_list, (unsigned char []) {
        /* ECDHE AES-256 */
        0xC0, 0x30,  /* TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384   */
        0xC0, 0x2C,  /* TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 */
        0xC0, 0x28,  /* TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384   */
        0xC0, 0x24,  /* TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 */
        0xC0, 0x14,  /* TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA      */
        0xC0, 0x0A,  /* TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA    */
        /* ECDHE AES-128 */
        0xC0, 0x2F,  /* TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256   */
        0xC0, 0x2B,  /* TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 */
        0xC0, 0x27,  /* TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256   */
        0xC0, 0x23,  /* TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 */
        0xC0, 0x13,  /* TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA      */
        0xC0, 0x09,  /* TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA    */
        /* DHE AES-256 */
        0x00, 0x9F,  /* TLS_DHE_RSA_WITH_AES_256_GCM_SHA384     */
        0x00, 0xA3,  /* TLS_DHE_DSS_WITH_AES_256_GCM_SHA384     */
        0x00, 0x6B,  /* TLS_DHE_RSA_WITH_AES_256_CBC_SHA256     */
        0x00, 0x6A,  /* TLS_DHE_DSS_WITH_AES_256_CBC_SHA256     */
        0x00, 0x39,  /* TLS_DHE_RSA_WITH_AES_256_CBC_SHA        */
        0x00, 0x38,  /* TLS_DHE_DSS_WITH_AES_256_CBC_SHA        */
        /* DHE AES-128 */
        0x00, 0x9E,  /* TLS_DHE_RSA_WITH_AES_128_GCM_SHA256     */
        0x00, 0xA2,  /* TLS_DHE_DSS_WITH_AES_128_GCM_SHA256     */
        0x00, 0x67,  /* TLS_DHE_RSA_WITH_AES_128_CBC_SHA256     */
        0x00, 0x40,  /* TLS_DHE_DSS_WITH_AES_128_CBC_SHA256     */
        0x00, 0x33,  /* TLS_DHE_RSA_WITH_AES_128_CBC_SHA        */
        0x00, 0x32,  /* TLS_DHE_DSS_WITH_AES_128_CBC_SHA        */
        /* SCSV */
        0x00, 0xFF   /* TLS_EMPTY_RENEGOTIATION_INFO_SCSV       */
      }, 50);
    }

    /* For each key exchange group... */
    for (int i = 0; i < (sizeof(group_key_exchanges) / sizeof(struct group_key_exchange)); i++) {
      uint16_t group_id = group_key_exchanges[i].group_id;
      char *group_name = group_key_exchanges[i].group_name;
      char *color = group_key_exchanges[i].color;
      unsigned int group_bit_strength = group_key_exchanges[i].group_bit_strength;
      int nid = group_key_exchanges[i].nid;
      unsigned nid_type = group_key_exchanges[i].nid_type;
      uint16_t key_exchange_len = group_key_exchanges[i].key_exchange_len;

      /* This will hold the key exchange data that we send to the server. */
      bs_new_size(&key_exchange, key_exchange_len);

      /* Generate the right type of key exchange data. */
      if (nid_type == NID_TYPE_X25519)
	bs_append_x25519_pubkey(key_exchange);
      else if (nid_type == NID_TYPE_X448)
        bs_append_x448_pubkey(key_exchange);
      else if (nid_type == NID_TYPE_MLKEM512) {
        /* Only defined for TLS v1.3. */
        if (tls_version != TLSv1_3)
          continue;

        bs_append_mlkem(512, key_exchange);

      } else if (nid_type == NID_TYPE_MLKEM768) {
        /* Only defined for TLS v1.3. */
        if (tls_version != TLSv1_3)
          continue;

        bs_append_mlkem(768, key_exchange);

      } else if (nid_type == NID_TYPE_MLKEM1024) {
        /* Only defined for TLS v1.3. */
        if (tls_version != TLSv1_3)
          continue;

        bs_append_mlkem(1024, key_exchange);

      } else if (nid_type == NID_TYPE_X25519MLKEM768) {
        /* Only defined for TLS v1.3. */
        if (tls_version != TLSv1_3)
          continue;

        bs_append_mlkem(768, key_exchange);
        bs_append_x25519_pubkey(key_exchange);

      } else if (nid_type == NID_TYPE_X25519Kyber768Draft00) {
        /* Only defined for TLS v1.3. */
        if (tls_version != TLSv1_3)
          continue;

        /* Unlike X25519MLKEM768, the draft put the X25519 key first. */
        bs_append_x25519_pubkey(key_exchange);
        bs_append_mlkem(768, key_exchange);

      } else if ((nid_type == NID_TYPE_SECP256R1MLKEM768) || (nid_type == NID_TYPE_SECP384R1MLKEM1024)) {
        /* Only defined for TLS v1.3. */
        if (tls_version != TLSv1_3)
          continue;

        /* Set the curve and MLKEM variable appropriately. */
        char *curve = "P-256";
        int mlkem_variant = 768;
        if (nid_type == NID_TYPE_SECP384R1MLKEM1024) {
          curve = "SecP384r1";
          mlkem_variant = 1024;
        }

        /* Generate the key. */
        EVP_PKEY *key = EVP_EC_gen(curve);
        if (key == NULL) {
          fprintf(stderr, "Failed to generate %s key.\n", curve);
          continue;
        }

        /* Extract the public key. */
        unsigned char *pubkey_bytes = NULL;
        size_t pubkey_bytes_len = EVP_PKEY_get1_encoded_public_key(key, &pubkey_bytes);
        if ((pubkey_bytes == NULL) || (pubkey_bytes_len <= 0)) {
          EVP_PKEY_free(key); key = NULL;
          fprintf(stderr, "Failed to get public key bytes for %s key.\n", curve);
          continue;
        }

        bs_append_bytes(key_exchange, pubkey_bytes, pubkey_bytes_len);
        bs_append_mlkem(mlkem_variant, key_exchange);

        OPENSSL_free(pubkey_bytes); pubkey_bytes = NULL;
        EVP_PKEY_free(key); key = NULL;

      } else if (nid_type == NID_TYPE_BRAINPOOL_TLS13) {
        /* Only defined for TLS v1.3. */
        if (tls_version != TLSv1_3)
          continue;

        /* Copy the group name since we will be modifying it. */
        char my_group_name[32] = {0};
        strncpy(my_group_name, group_name, sizeof(my_group_name) - 1);

        /* Strip the trailing "tls13" string from "brainpoolP256r1tls13". */
        if (strlen(my_group_name) >= 16)
          my_group_name[15] = '\0';

        /* Generate the braintree public key. */
        EVP_PKEY *key = EVP_EC_gen(my_group_name);
        if (key == NULL) {
          fprintf(stderr, "Failed to generate %s key.\n", my_group_name);
          continue;
        }

        /* Get the public key bytes. */
        unsigned char *pubkey_bytes = NULL;
        size_t pubkey_bytes_len = EVP_PKEY_get1_encoded_public_key(key, &pubkey_bytes);
        if ((pubkey_bytes == NULL) || (pubkey_bytes_len <= 0)) {
          fprintf(stderr, "Failed to get public key bytes for %s key.\n", my_group_name);
          EVP_PKEY_free(key); key = NULL;
          continue;
        }

        bs_append_bytes(key_exchange, pubkey_bytes, pubkey_bytes_len);

        OPENSSL_free(pubkey_bytes); pubkey_bytes = NULL;
        EVP_PKEY_free(key); key = NULL;

      } else if (nid_type == NID_TYPE_ECDHE) {

        /* Generate the ECDHE key. */
        EC_KEY *key = EC_KEY_new_by_curve_name(nid);
        if ((key == NULL) || (EC_KEY_generate_key(key) != 1)) {
          EC_KEY_free(key); key = NULL;
          fprintf(stderr, "Failed to generate ECDHE key for nid %d\n", nid);
          continue;
        }

        /* Allocate a *new* byte array and put the key into it. */
        unsigned char *kex_buf = NULL;
        key_exchange_len = EC_KEY_key2buf(key, POINT_CONVERSION_UNCOMPRESSED, &kex_buf, NULL);
        if ((key_exchange_len == 0) || (kex_buf == NULL)) {
          EC_KEY_free(key); key = NULL;
          fprintf(stderr, "Failed to obtain ECDHE public key bytes.\n");
          continue;
        }

        bs_append_bytes(key_exchange, kex_buf, key_exchange_len);
        OPENSSL_free(kex_buf); kex_buf = NULL;
        EC_KEY_free(key); key = NULL;

      } else if (nid_type == NID_TYPE_DHE) {

        /* The value (Y) for FFDHE group must be 1 < Y < p - 1 (see RFC7919).  Furthermore, GnuTLS checks that Y ^ q mod p == 1 (see GnuTLS v3.6.11.1, lib/nettle/pk.c:291).  The easiest way to do this seems to be to actually generate real DH public keys. */
        DH *dh = DH_new_by_nid(nid);
        if (dh == NULL || !DH_generate_key(dh)) {
          DH_free(dh);
          bs_free(&key_exchange);
          fprintf(stderr, "Failed to generate DH key for nid %d\n", nid);
          continue;
        }

        /* Make array to read in DH public key. */
        unsigned int bytes_len = key_exchange_len;
        unsigned char *bytes = calloc(bytes_len, sizeof(unsigned char));
        if (bytes == NULL) {
          DH_free(dh);
          fprintf(stderr, "Failed to allocate buffer for key.\n");
          exit(-1);
        }

        /* Export the public key to our array. */
        const BIGNUM *pub_key = NULL;
        DH_get0_key(dh, &pub_key, NULL);
        if (BN_bn2binpad(pub_key, bytes, bytes_len) <= 0) {
          FREE(bytes);
          DH_free(dh);
          bs_free(&key_exchange);
          fprintf(stderr, "Failed to get DH key for nid %d\n", nid);
          continue;
        }

        /* Add the bytes to our byte string. */
        bs_append_bytes(key_exchange, bytes, bytes_len);
        FREE(bytes);
        DH_free(dh);

      } else {
        /* Use the provided value, since it must be a specific format. */
        fprintf(stderr, "Error: unknown NID_TYPE in struct: %d\n", nid_type);
        exit(-1);
      }

      /* Make generic TLS extensions (with SNI, accepted EC point formats, etc). */
      tls_extensions = makeTLSExtensions(options, 1);

      /* Add the supported_versions extension to signify we are using TLS v1.3. */
      if (tls_version == TLSv1_3)
        tlsExtensionAddTLSv1_3(tls_extensions);

      /* Add the supported_groups extension.  Only add the one group we are testing for. */
      bs_append_bytes(tls_extensions, (unsigned char []) {
        0x00, 0x0a, // Extension Type: supported_groups (10)
        0x00, 0x04, // Extension Length (4)
        0x00, 0x02, // Supported Groups List Length (2)
      }, 6);
      bs_append_ushort(tls_extensions, group_id);

      /* Only add the key_share extension if we're using TLS v1.3. */
      if (tls_version == TLSv1_3) {
        /* Add the key_share extension for the current group type. */
        bs_append_bytes(tls_extensions, (unsigned char []) { 0x00, 0x33 }, 2); // Extension Type: key_share (51)
        bs_append_ushort(tls_extensions, bs_get_len(key_exchange) + 6); // Extension Length
        bs_append_ushort(tls_extensions, bs_get_len(key_exchange) + 4); // Client Key Share Length
        bs_append_ushort(tls_extensions, group_id); // Group ID.
        bs_append_ushort(tls_extensions, bs_get_len(key_exchange)); // Key Exchange Length
        bs_append_bs(tls_extensions, key_exchange); // Key Exchange
      }
      bs_free(&key_exchange);

      /* Update the TLS extensions length since we manually added to it. */
      tlsExtensionUpdateLength(tls_extensions);

      /* Create the Client Hello buffer using the ciphersuite list and TLS extensions. */
      client_hello = makeClientHello(options, tls_version, ciphersuite_list, tls_extensions);

      /* Free the TLS extensions since we're done with them.  Note: we don't free the ciphersuite_list because we'll need them on the next loop. */
      bs_free(&tls_extensions);

      CLOSE(s); /* In case the last loop left the socket open. */

      /* Now connect to the target server. */
      s = tcpConnect(options);
      if (s == 0) {
        ret = false;
        goto done;
      }

      /* Send the Client Hello message. */
      if (send(s, bs_get_bytes(client_hello), bs_get_len(client_hello), 0) <= 0) {
        printf_error("send() failed while sending Client Hello: %d (%s)", errno, strerror(errno));
        ret = false;
        goto done;
      }
      bs_free(&client_hello);

      tls_record = getServerHello(s);

      /* This group is definitely not supported. */
      if (tls_record == NULL) {
        CLOSE(s);
        continue;
      }

      /* For TLSv1.2 and below, we need to examine the Server Key Exchange record. */
      if (tls_version < TLSv1_3) {
	unsigned int handshake_type = 0;
	unsigned int handshake_type_offset = 5;
	uint32_t handshake_len = 0;

	/* Loop through all the handshake protocols inside this TLS record.  Some implementations only include one (such as OpenSSL), and others include several (such as Windows Server 2022). */
        while (tls_record != NULL) {

	  handshake_type = bs_get_byte(tls_record, handshake_type_offset);

	  /* Handshake type 12 is a Server Key Exchange.  This may have the group information we need, so we can stop searching. */
	  if (handshake_type == 12) {
            break;
	  /* Handshake type 14 is a Server Hello Done.  If we reach this before finding a Server Key Exchange, we know the server does not support this group. */
	  } else if (handshake_type == 14) {
            bs_free(&tls_record);
            CLOSE(s);
            continue;
          }

	  /* The handshake length is strangely only three bytes... */
	  handshake_len = bs_get_byte(tls_record, handshake_type_offset + 1) << 16;
	  handshake_len |= bs_get_byte(tls_record, handshake_type_offset + 2) << 8;
	  handshake_len |= bs_get_byte(tls_record, handshake_type_offset + 3) << 0;

	  /* If we processed all handshake messages in this TLS record, read the next record. */
	  if (tls_record->len < handshake_len + handshake_type_offset) {
	    bs_free(&tls_record);
	    tls_record = getTLSHandshakeRecord(s);
	    handshake_type_offset = 5;
	  } else
	    handshake_type_offset += (handshake_len + 4);

        }

        /* Error, so skip this group. */
        if (tls_record == NULL) {
          bs_free(&tls_record);
          CLOSE(s);
          continue;
        }

        /* If this Server Key Exchange does not have a named_curve (3) field, skip this group. */
        if (bs_get_byte(tls_record, handshake_type_offset + 4) != 3) {
          bs_free(&tls_record);
          CLOSE(s);
          continue;
        }

        /* Check that the named_curve result is the group we requested. */
        uint16_t server_group_id = bs_get_byte(tls_record, handshake_type_offset + 5) << 8 | bs_get_byte(tls_record, handshake_type_offset + 6);
        if (server_group_id != group_id) {
          bs_free(&tls_record);
          CLOSE(s);
          continue;
        }
      }

      bs_free(&tls_record);
      CLOSE(s);

      if (!printed_header) {
        printf("\n  %sServer Key Exchange Group(s):%s\n", COL_BLUE, RESET);
        printed_header = 1;
      }

      char *bits_color;
      char *strength;
      if (group_bit_strength < 112) {
        bits_color = COL_RED;
        strength = "weak";
      }
      else if (group_bit_strength < 128) {
        bits_color = COL_YELLOW;
        strength = "medium";
      }
      else {
        bits_color = COL_GREEN;
        strength = "good";
      }

      char *printable_TLS_name = getPrintableTLSName(tls_version);
      printf("%s  %s%d%s bits  %s%s%s\n", printable_TLS_name, bits_color, group_bit_strength, RESET, color, group_name, RESET);
      printf_xml("  <group sslversion=\"%s\" bits=\"%d\" name=\"%s\" id=\"0x%04x\" strength=\"%s\" />\n", printable_TLS_name, group_bit_strength, group_name, group_id, strength);
      struct json *group = json_add_item(options->json, "groups");
      json_add_string(group, "protocol", printable_TLS_name);
      json_add_string(group, "name", group_name);
      json_add_format(group, "id", "0x%04x", group_id);
      json_add_int(group, "bits", group_bit_strength);
      json_add_string(group, "strength", strength);
    }
  }

 done:
  CLOSE(s);
  bs_free(&ciphersuite_list);
  bs_free(&tls_extensions);
  bs_free(&client_hello);
  bs_free(&tls_record);
  return ret;
}

/* Enumerates all the signature algorithms supported by the server. */
int testSignatureAlgorithms(struct sslCheckOptions *options) {

  struct signature_algorithm {
    uint16_t sig_id;
    char *sig_name;
    char *color;
  };

#define COL_PLAIN ""
#define BOGUS_SIG_ALG_ID 0xfdff /* Last un-assigned ID. */
  struct signature_algorithm signature_algorithms[] = {
    {BOGUS_SIG_ALG_ID, "bogus", COL_RED}, /* Tests if the server is accepting all. */
    {0x0001, "rsa_pkcs1_nohash", COL_RED},
    {0x0002, "dsa_nohash", COL_RED},
    {0x0003, "ecdsa_nohash", COL_RED},
    {0x0101, "rsa_pkcs1_md5", COL_RED},
    {0x0102, "dsa_md5", COL_RED},
    {0x0103, "ecdsa_md5", COL_RED},
    {0x0201, "rsa_pkcs1_sha1", COL_RED},
    {0x0202, "dsa_sha1", COL_RED},
    {0x0203, "ecdsa_sha1", COL_RED},
    {0x0301, "rsa_pkcs1_sha224", COL_YELLOW},
    {0x0302, "dsa_sha224", COL_RED},
    {0x0303, "ecdsa_sha224", COL_YELLOW},
    {0x0401, "rsa_pkcs1_sha256", COL_PLAIN},
    {0x0402, "dsa_sha256", COL_RED},
    {0x0403, "ecdsa_secp256r1_sha256", COL_PLAIN},
    {0x0501, "rsa_pkcs1_sha384", COL_PLAIN},
    {0x0502, "dsa_sha384", COL_RED},
    {0x0503, "ecdsa_secp384r1_sha384", COL_PLAIN},
    {0x0601, "rsa_pkcs1_sha512", COL_PLAIN},
    {0x0602, "dsa_sha512", COL_RED},
    {0x0603, "ecdsa_secp521r1_sha512", COL_PLAIN},
    {0x0804, "rsa_pss_rsae_sha256", COL_PLAIN},
    {0x0805, "rsa_pss_rsae_sha384", COL_PLAIN},
    {0x0806, "rsa_pss_rsae_sha512", COL_PLAIN},
    {0x0807, "ed25519", COL_GREEN},
    {0x0808, "ed448", COL_GREEN},
    {0x0809, "rsa_pss_pss_sha256", COL_PLAIN},
    {0x080a, "rsa_pss_pss_sha384", COL_PLAIN},
    {0x080b, "rsa_pss_pss_sha512", COL_PLAIN},
    {0x0904, "mldsa44", COL_GREEN},
    {0x0905, "mldsa65", COL_GREEN},
    {0x0906, "mldsa87", COL_GREEN},
  };

  unsigned int printed_header = 0;
  int ret = true, s = -1;
  int test_versions[4] = {-1, -1, -1, -1};
  bs *client_hello = NULL, *ciphersuite_list = NULL, *tls_extensions = NULL, *server_hello = NULL;

  /* If TLSv1.3 is supported, test it first. */
  unsigned int index = 0;
  if (options->tls13_supported) {
    test_versions[index] = TLSv1_3;
    index++;
  }

  /* For TLSv1.2 and below: with --all-groups, test every supported version so
   * that groups only accepted under older protocol policies are not missed.
   * Without --all-groups, only test the highest supported version (default). */
  if (options->groups_all_versions) {
    if (options->tls12_supported) { test_versions[index] = TLSv1_2; index++; }
    if (options->tls11_supported) { test_versions[index] = TLSv1_1; index++; }
    if (options->tls10_supported) { test_versions[index] = TLSv1_0; index++; }
  } else {
    if (options->tls12_supported)      test_versions[index] = TLSv1_2;
    else if (options->tls11_supported) test_versions[index] = TLSv1_1;
    else if (options->tls10_supported) test_versions[index] = TLSv1_0;
  }

  /* Loop through the TLS versions to test. */
  for (index = 0; index < (sizeof(test_versions) / sizeof(int)); index++) {
    int tls_version = test_versions[index];

    /* If there's only one version to test... */
    if (tls_version == -1)
      break;

    if (tls_version == TLSv1_3) {
      /* Get all TLSv1.3 ciphersuites. */
      ciphersuite_list = makeCiphersuiteListTLS13All();
    } else
      ciphersuite_list = makeCiphersuiteListAll(tls_version);


    /* For each signature algorithm... */
    for (int i = 0; i < (sizeof(signature_algorithms) / sizeof(struct signature_algorithm)); i++) {
      uint16_t sig_id = signature_algorithms[i].sig_id;
      char *sig_name = signature_algorithms[i].sig_name;
      char *color = signature_algorithms[i].color;


      /* Make generic TLS extensions (with SNI, accepted EC point formats, etc). */
      tls_extensions = makeTLSExtensions(options, 0);

      if (tls_version == TLSv1_3) {

        /* Add the supported_groups extension. */
        tlsExtensionAddSupportedGroups(tls_version, tls_extensions);

        /* Add key shares for X25519 & X25519MLKEM768. */
        tlsExtensionAddDefaultKeyShare(tls_extensions);

        /* Add the supported_versions extension to signify we are using TLS v1.3. */
        tlsExtensionAddTLSv1_3(tls_extensions);
      }

      /* Add the signature_algorithms extension.  Only add the one group we are testing for. */
      bs_append_bytes(tls_extensions, (unsigned char []) {
        0x00, 0x0d, // Extension Type: signature_algorithms (13)
        0x00, 0x04, // Extension Length (4)
        0x00, 0x02, // Signature Hash Algorithms List Length (2)
      }, 6);
      bs_append_ushort(tls_extensions, sig_id);

      /* Update the TLS extensions length since we manually added to it. */
      tlsExtensionUpdateLength(tls_extensions);

      /* Create the Client Hello buffer using the ciphersuite list and TLS extensions. */
      client_hello = makeClientHello(options, tls_version, ciphersuite_list, tls_extensions);

      /* Free the TLS extensions since we're done with them.  Note: we don't free the ciphersuite_list because we'll need them on the next loop. */
      bs_free(&tls_extensions);

      /* Now connect to the target server. */
      s = tcpConnect(options);
      if (s == 0) {
        ret = false;
        goto done;
      }

      /* Send the Client Hello message. */
      if (send(s, bs_get_bytes(client_hello), bs_get_len(client_hello), 0) <= 0) {
        printf_error("send() failed while sending Client Hello: %d (%s)", errno, strerror(errno));
        ret = false;
        goto done;
      }
      bs_free(&client_hello);

      server_hello = getServerHello(s);
      CLOSE(s);

      /* This signature algorithm is not supported. */
      if (server_hello == NULL)
        continue;

      bs_free(&server_hello);

      if (!printed_header) {
        printf("\n  %sServer Signature Algorithm(s):%s\n", COL_BLUE, RESET);
        printed_header = 1;
      }

      /* If the server accepted our bogus signature ID, then we can conclude that it will accept all of them (and not test any further).  Some servers in the wild do this for some reason... */
      if (sig_id == BOGUS_SIG_ALG_ID) {
        printf("%s%s  Server accepts all signature algorithms.%s\n", getPrintableTLSName(tls_version), COL_RED, RESET);
        printf_xml("  <connection-signature-algorithm sslversion=\"%s\" name=\"ANY\" id=\"0xfdff\" />\n", getPrintableTLSName(tls_version));
        jsonAddSignatureAlgorithm(options, tls_version, "ANY", sig_id);
        break;
      } else {
        printf("%s  %s%s%s\n", getPrintableTLSName(tls_version), color, sig_name, RESET);
        printf_xml("  <connection-signature-algorithm sslversion=\"%s\" name=\"%s\" id=\"0x%04x\" />\n", getPrintableTLSName(tls_version), sig_name, sig_id);
        jsonAddSignatureAlgorithm(options, tls_version, sig_name, sig_id);
      }
    }
  }

 done:
  CLOSE(s);
  bs_free(&ciphersuite_list);
  bs_free(&tls_extensions);
  bs_free(&client_hello);
  bs_free(&server_hello);
  return ret;
}

/* Appends a KeyShareEntry holding a freshly generated public key for the group.  Returns false if the key could not be generated. */
static int pqcAppendKeyShare(bs *out, uint16_t group) {
  int ret = false, mlkem = 0, mlkem_first = false;
  const char *curve = NULL, *ffdhe = NULL;
  bs *key = NULL;

  switch (group) {
    case GROUP_SECP256R1: curve = "P-256"; break;
    case GROUP_SECP384R1: curve = "P-384"; break;
    case GROUP_SECP521R1: curve = "P-521"; break;
    case GROUP_X25519: curve = "X25519"; break;
    case GROUP_X448: curve = "X448"; break;
    case GROUP_FFDHE2048: ffdhe = "ffdhe2048"; break;
    case GROUP_FFDHE3072: ffdhe = "ffdhe3072"; break;
    case GROUP_FFDHE4096: ffdhe = "ffdhe4096"; break;
    case GROUP_MLKEM512: mlkem = 512; break;
    case GROUP_MLKEM768: mlkem = 768; break;
    case GROUP_MLKEM1024: mlkem = 1024; break;
    case GROUP_SECP256R1MLKEM768: curve = "P-256"; mlkem = 768; break;
    case GROUP_SECP384R1MLKEM1024: curve = "P-384"; mlkem = 1024; break;
    case GROUP_X25519MLKEM768: curve = "X25519"; mlkem = 768; mlkem_first = true; break;
    /* Hybrids only defined in Internet-Drafts, with the share order each one specifies. */
    case GROUP_SECP256R1MLKEM512: curve = "P-256"; mlkem = 512; break;
    case GROUP_MLKEM512X25519: curve = "X25519"; mlkem = 512; mlkem_first = true; break;
    case GROUP_CURVESM2MLKEM768: curve = "SM2"; mlkem = 768; break;
    case GROUP_MLKEM1024X448: curve = "X448"; mlkem = 1024; mlkem_first = true; break;
    /* Draft Kyber public keys have the same format as ML-KEM ones.  X25519Kyber768Draft00 put X25519 first. */
    case GROUP_X25519KYBER768: curve = "X25519"; mlkem = 768; break;
    case GROUP_SECP256R1KYBER768: curve = "P-256"; mlkem = 768; break;
    default: return false;
  }

  bs_new_size(&key, 2048);
  if (mlkem_first)
    bs_append_mlkem(mlkem, key);

  if (curve != NULL || ffdhe != NULL) {
    unsigned char *pub = NULL;
    EVP_PKEY *pkey = NULL;
    if (ffdhe != NULL) {
      EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
      if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_group_name(ctx, ffdhe) <= 0 || EVP_PKEY_generate(ctx, &pkey) <= 0)
        pkey = NULL;
      EVP_PKEY_CTX_free(ctx);
    } else
      pkey = (curve[0] == 'X') ? EVP_PKEY_Q_keygen(NULL, NULL, curve) : EVP_EC_gen(curve);
    size_t pub_len = pkey ? EVP_PKEY_get1_encoded_public_key(pkey, &pub) : 0;
    EVP_PKEY_free(pkey);
    if (pub_len == 0)
      goto done;
    bs_append_bytes(key, pub, pub_len);
    OPENSSL_free(pub);
  }

  if (mlkem && !mlkem_first)
    bs_append_mlkem(mlkem, key);

  bs_append_ushort(out, group);
  bs_append_ushort(out, bs_get_len(key));
  bs_append_bs(out, key);
  ret = true;

 done:
  bs_free(&key);
  return ret;
}

#ifdef _WIN32
#define SOCK_RESET WSAECONNRESET
#define SOCK_PIPE WSAECONNABORTED
#else
#define SOCK_RESET ECONNRESET
#define SOCK_PIPE EPIPE
#endif

/* A ClientHello to send.  The lists are in order of preference. */
struct pqc_hello {
  const uint16_t *groups, *shares;
  int n_groups, n_shares;
  bs *ciphers;
  int tls12;  /* Accept TLSv1.2 too. */
  int tls13;
  int pad_to; /* Minimum size in bytes, or 0. */
  int browser; /* Offer only the signature algorithms that browsers do. */
  int damage;  /* 1 + a pqc_share_case: break the first key share on purpose; 0 to leave it alone. */
};

enum pqc_reply { PQC_ACCEPTED, PQC_REFUSED, PQC_CLOSED, PQC_SILENT };

/* Reads from the socket until 'len' bytes have arrived.  The deadline stops a server that sends them one at a time. */
static int pqcReadBytes(int s, unsigned char *buf, size_t len, time_t deadline) {
  while (len > 0) {
    int n = time(NULL) > deadline ? 0 : (int)recv(s, (char *)buf, len, 0);
    if (n <= 0)
      return false;
    buf += n;
    len -= n;
  }
  return true;
}

/* Reads a ServerHello into a single record.  With ML-KEM it is big enough for some servers to split it over several. */
static bs *pqcReadServerHello(int s) {
  const time_t deadline = time(NULL) + 10;
  unsigned char header[5], payload[16384];
  size_t wanted = 4;
  bs *hello = NULL;

  bs_new_size(&hello, 2048);
  while (bs_get_len(hello) < 5 + wanted) {
    if (!pqcReadBytes(s, header, sizeof(header), deadline))
      goto err;
    size_t len = (size_t)header[3] << 8 | header[4];
    if (header[0] != 0x16 || len == 0 || len > sizeof(payload) || !pqcReadBytes(s, payload, len, deadline))
      goto err;
    if (bs_get_len(hello) == 0)
      bs_append_bytes(hello, header, sizeof(header));
    bs_append_bytes(hello, payload, len);
    if (bs_get_len(hello) >= 9)
      wanted = 4 + ((size_t)bs_get_byte(hello, 6) << 16 | (size_t)bs_get_byte(hello, 7) << 8 | bs_get_byte(hello, 8));
    if (bs_get_byte(hello, 5) != 0x02 || wanted > 65536)
      goto err;
  }
  return hello;

 err:
  bs_free(&hello);
  return NULL;
}

/* Breaks the X25519MLKEM768 key share that is first in 'shares' (RFC 10024: the ML-KEM key, then X25519).  Returns false if it isn't there. */
static int pqcDamageKeyShare(bs **shares, enum pqc_share_case how) {
  const size_t mlkem = 1184, x25519 = 32, entry = 4 + mlkem + x25519;
  bs *b = *shares;
  if (bs_get_len(b) < entry || (bs_get_byte(b, 0) << 8 | bs_get_byte(b, 1)) != GROUP_X25519MLKEM768 || (bs_get_byte(b, 2) << 8 | bs_get_byte(b, 3)) != (int)(mlkem + x25519))
    return false;

  if (how == PQC_SHARE_BAD_MLKEM) {
    /* Coefficients are 12 bits; 0xfff is above q = 3329, which FIPS 203's modulus check refuses. */
    for (size_t i = 4; i < 7; i++)
      bs_set_byte(b, i, 0xff);
  } else if (how == PQC_SHARE_ZERO_X25519) {
    for (size_t i = 4 + mlkem; i < entry; i++)
      bs_set_byte(b, i, 0);
  } else if (how == PQC_SHARE_SHORT) {
    bs *shorter = NULL;
    bs_new_size(&shorter, entry);
    bs_append_bytes(shorter, bs_get_bytes(b), entry - 1);
    bs_append_bytes(shorter, bs_get_bytes(b) + entry, bs_get_len(b) - entry);
    bs_set_ushort(shorter, 2, mlkem + x25519 - 1);
    bs_free(shares);
    *shares = shorter;
  } else
    return false;
  return true;
}

/* Sends a ClientHello once and classifies the reply.  A connection that closes without a reply can be a refusal or a connection limit, so it is kept apart. */
static enum pqc_reply pqcSendHello(struct sslCheckOptions *options, const struct pqc_hello *hello, struct pqc_server_hello *sh) {
  bs *ext = NULL, *key_shares = NULL, *client_hello = NULL, *record = NULL;
  enum pqc_reply ret = PQC_SILENT;
  int s = 0, alert = -1;

  memset(sh, 0, sizeof(*sh));

  bs_new_size(&key_shares, 4096);
  for (int i = 0; i < hello->n_shares; i++)
    if (!pqcAppendKeyShare(key_shares, hello->shares[i])) {
      ret = PQC_REFUSED; /* Can't be tested with this OpenSSL. */
      goto done;
    }
  if (hello->damage && !pqcDamageKeyShare(&key_shares, hello->damage - 1)) {
    ret = PQC_REFUSED;
    goto done;
  }

  ext = makeTLSExtensions(options, !hello->browser);
  if (hello->browser) /* signature_algorithms, the same as in the "browsers" certificate offer. */
    bs_append_bytes(ext, (unsigned char []) {
      0x00, 0x0d, 0x00, 0x12, 0x00, 0x10,
      0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01}, 22);
  if (hello->tls13) {
    bs_append_ushort(ext, 0x002b); /* supported_versions */
    bs_append_ushort(ext, hello->tls12 ? 5 : 3);
    bs_append_bytes(ext, (unsigned char []) {hello->tls12 ? 4 : 2, 0x03, 0x04, 0x03, 0x03}, hello->tls12 ? 5 : 3);

    bs_append_ushort(ext, 0x0033); /* key_share */
    bs_append_ushort(ext, 2 + bs_get_len(key_shares));
    bs_append_ushort(ext, bs_get_len(key_shares));
    bs_append_bs(ext, key_shares);
  }

  bs_append_ushort(ext, 0x000a); /* supported_groups */
  bs_append_ushort(ext, 2 + 2 * hello->n_groups);
  bs_append_ushort(ext, 2 * hello->n_groups);
  for (int i = 0; i < hello->n_groups; i++)
    bs_append_ushort(ext, hello->groups[i]);

  int padding = hello->pad_to - (int)bs_get_len(ext);
  if (padding > 0) {
    static const unsigned char zeros[2048];
    padding = padding < (int)sizeof(zeros) ? padding : (int)sizeof(zeros);
    bs_append_ushort(ext, 0x0015); /* padding */
    bs_append_ushort(ext, padding);
    bs_append_bytes(ext, (unsigned char *)zeros, padding);
  }
  tlsExtensionUpdateLength(ext);

  client_hello = makeClientHello(options, hello->tls13 ? TLSv1_3 : TLSv1_2, hello->ciphers, ext);

  s = tcpConnect(options);
  if (s == 0)
    goto done;
  if (send(s, (const char *)bs_get_bytes(client_hello), bs_get_len(client_hello), 0) <= 0) {
    ret = PQC_CLOSED;
    goto done;
  }

  /* Look at the first byte before reading, to tell a closed connection and a timeout from an alert. */
  unsigned char type = 0;
  int n = recv(s, (char *)&type, 1, MSG_PEEK);
  if (n == 0 || (n < 0 && sock_errno == SOCK_RESET))
    ret = PQC_CLOSED;
  if (n <= 0)
    goto done;

  ret = PQC_REFUSED;
  if (type == 0x15) { /* An alert: level and description, in the clear before the handshake keys. */
    unsigned char a[7];
    if (pqcReadBytes(s, a, sizeof(a), time(NULL) + 10) && a[3] == 0 && a[4] == 2)
      alert = a[6];
    goto done;
  }
  if (type != 0x16)
    goto done;
  record = pqcReadServerHello(s);
  if (record == NULL || !pqc_parse_server_hello(bs_get_bytes(record), bs_get_len(record), sh))
    goto done;

  /* Some servers answer with a cipher suite that wasn't offered when they support none that was. */
  int offered = false;
  for (size_t i = 0; i + 1 < bs_get_len(hello->ciphers); i += 2)
    offered |= sh->cipher == (bs_get_byte(hello->ciphers, i) << 8 | bs_get_byte(hello->ciphers, i + 1));
  if (!offered)
    goto done;

  if (!sh->is_tls13)
    ret = hello->tls12 ? PQC_ACCEPTED : PQC_REFUSED;
  for (int i = 0; sh->is_tls13 && i < hello->n_groups; i++)
    if (sh->group == hello->groups[i])
      ret = PQC_ACCEPTED;

 done:
  if (s != 0)
    close(s);
  if (ret != PQC_ACCEPTED)
    memset(sh, 0, sizeof(*sh));
  sh->alert = alert;
  bs_free(&ext);
  bs_free(&key_shares);
  bs_free(&client_hello);
  bs_free(&record);
  return ret;
}

/* Keeps count of missing replies during one assessment. */
struct pqc_tally {
  int closed, silent;
};

/* Sends a ClientHello, and repeats it if there was no reply.  Returns true if the server accepted it. */
static int pqcProbe(struct sslCheckOptions *options, const struct pqc_hello *hello, struct pqc_tally *tally, struct pqc_server_hello *sh) {
  enum pqc_reply reply = pqcSendHello(options, hello, sh);
  if (reply == PQC_CLOSED || (reply == PQC_SILENT && tally->silent < 3)) { /* Each silent test costs a full timeout. */
    SLEEPMS(250);
    reply = pqcSendHello(options, hello, sh);
  }
  tally->closed += reply == PQC_CLOSED;
  tally->silent += reply == PQC_SILENT;
  return reply == PQC_ACCEPTED;
}

/* Makes a list of the cipher suites whose IANA name contains any of the words. */
static bs *pqcCiphersNamed(const char *const *words, int n_words) {
  bs *list = NULL;
  bs_new_size(&list, 256);
  for (size_t i = 0; i < sizeof(missing_ciphersuites) / sizeof(missing_ciphersuites[0]); i++)
    for (int w = 0; w < n_words; w++)
      if (missing_ciphersuites[i].id != 0 && strstr(missing_ciphersuites[i].protocol_name, words[w])) {
        bs_append_ushort(list, missing_ciphersuites[i].id);
        break;
      }
  return list;
}

/* Copies a string from a certificate, dropping anything that could corrupt the terminal. */
static void pqcCopyPrintable(char *dst, size_t dst_len, const char *src) {
  size_t i = 0;
  for (; src[i] != '\0' && i < dst_len - 1; i++)
    dst[i] = (src[i] >= 0x20 && src[i] < 0x7f) ? src[i] : '?';
  dst[i] = '\0';
}

/* Checks a certificate's extensions against RFC 8603 section 6 and draft-jenkins-cnsa2-pkix-profile section 7, which agree on these. */
static int pqcUsageFollowsCNSA(X509 *x, int is_leaf) {
  const uint32_t ca_bits = KU_KEY_CERT_SIGN | KU_CRL_SIGN, optional = KU_DIGITAL_SIGNATURE | KU_NON_REPUDIATION;
  uint32_t flags = X509_get_extension_flags(x), usage = X509_get_key_usage(x);
  int self_signed = X509_self_signed(x, 0) == 1;
  int ku = X509_get_ext_by_NID(x, NID_key_usage, -1), bc = X509_get_ext_by_NID(x, NID_basic_constraints, -1);

  if (X509_get_version(x) != X509_VERSION_3 || (flags & EXFLAG_INVALID) || ku < 0 || !X509_EXTENSION_get_critical(X509_get_ext(x, ku)))
    return false;
  if (!self_signed && X509_get0_authority_key_id(x) == NULL)
    return false;
  if (is_leaf) /* A signing key, or an RSA key used only for key transport. */
    return (usage & ~(uint32_t)KU_NON_REPUDIATION) == KU_DIGITAL_SIGNATURE ||
           (usage == KU_KEY_ENCIPHERMENT && EVP_PKEY_is_a(X509_get0_pubkey(x), "RSA"));
  return (flags & EXFLAG_CA) && bc >= 0 && X509_EXTENSION_get_critical(X509_get_ext(x, bc)) && X509_get0_subject_key_id(x) != NULL &&
         (usage & ca_bits) == ca_bits && (usage & ~(ca_bits | optional)) == 0 && !(self_signed && X509_get_pathlen(x) != -1);
}

static int pqcHasRevocation(X509 *x) {
  int found = X509_get_ext_by_NID(x, NID_crl_distribution_points, -1) >= 0;
  STACK_OF(OPENSSL_STRING) *ocsp = X509_get1_ocsp(x);
  found |= sk_OPENSSL_STRING_num(ocsp) > 0;
  X509_email_free(ocsp);
  return found;
}

static void pqcDescribeCert(X509 *x, struct pqc_cert *c, int is_leaf) {
  char buf[256] = {0};
  EVP_PKEY *key = X509_get0_pubkey(x);
  const X509_NAME *name = X509_get_subject_name(x);
  int md_nid = NID_undef, pk_nid = NID_undef;
  struct tm tm;

  memset(c, 0, sizeof(*c));

  /* The CN is the most readable name, but some CAs only have an O or OU. */
  if (X509_NAME_get_text_by_NID((X509_NAME *)name, NID_commonName, buf, sizeof(buf)) <= 0)
    X509_NAME_oneline((X509_NAME *)name, buf, sizeof(buf));
  pqcCopyPrintable(c->subject, sizeof(c->subject), buf);

  snprintf(c->key_name, sizeof(c->key_name), "unknown");
  if (key != NULL) {
    const char *type = EVP_PKEY_get0_type_name(key);
    c->key_bits = EVP_PKEY_bits(key);
    if (EVP_PKEY_is_a(key, "RSA") || EVP_PKEY_is_a(key, "RSA-PSS")) {
      c->key_type = PQC_KEY_RSA;
      snprintf(c->key_name, sizeof(c->key_name), "RSA %d", c->key_bits);
    } else if (EVP_PKEY_is_a(key, "EC")) {
      char group[64] = {0};
      const char *nist = NULL;
      c->key_type = PQC_KEY_EC;
      if (EVP_PKEY_get_group_name(key, group, sizeof(group), NULL))
        nist = EC_curve_nid2nist(OBJ_txt2nid(group));
      c->is_p256 = nist && strcmp(nist, "P-256") == 0;
      c->is_nist_curve = c->is_p256 || (nist && (strcmp(nist, "P-384") == 0 || strcmp(nist, "P-521") == 0));
      snprintf(c->key_name, sizeof(c->key_name), "EC %s", nist ? nist : group);
    } else if (type != NULL) {
      snprintf(c->key_name, sizeof(c->key_name), "%s", type);
      if (strncmp(type, "ML-DSA-", 7) == 0) {
        c->key_type = PQC_KEY_MLDSA;
        c->key_bits = atoi(type + 7);
      } else if (strncmp(type, "SLH-DSA-", 8) == 0)
        c->key_type = PQC_KEY_SLHDSA;
      else if (strncasecmp(type, "ED", 2) == 0)
        c->key_type = PQC_KEY_EDDSA;
    }
  }
  if (c->key_type == PQC_KEY_OTHER) {
    /* OpenSSL can't read composite ML-DSA keys yet, but their OID says what they are. */
    const ASN1_OBJECT *key_oid = NULL;
    char oid[80], composite[48];
    if (X509_PUBKEY_get0_param((ASN1_OBJECT **)&key_oid, NULL, NULL, NULL, X509_get_X509_PUBKEY(x)) == 1 && key_oid != NULL &&
        OBJ_obj2txt(oid, sizeof(oid), key_oid, 1) > 0 && (c->key_bits = pqc_composite_mldsa(oid, composite, sizeof(composite))) != 0) {
      c->key_type = PQC_KEY_COMPOSITE;
      snprintf(c->key_name, sizeof(c->key_name), "%s", composite);
    }
  }

  const char *sig = OBJ_nid2ln(X509_get_signature_nid(x));
  pqcCopyPrintable(c->sig_name, sizeof(c->sig_name), sig ? sig : "unknown");
  c->sig_is_pq = strncmp(c->sig_name, "ML-DSA-", 7) == 0 || strncmp(c->sig_name, "SLH-DSA-", 8) == 0;
  if (X509_get_signature_nid(x) == NID_undef) {
    const X509_ALGOR *alg = NULL;
    const ASN1_OBJECT *sig_oid = NULL;
    char oid[80];
    X509_get0_signature(NULL, &alg, x);
    if (alg != NULL)
      X509_ALGOR_get0(&sig_oid, NULL, NULL, alg);
    if (sig_oid != NULL && OBJ_obj2txt(oid, sizeof(oid), sig_oid, 1) > 0)
      c->sig_is_pq = pqc_composite_mldsa(oid, c->sig_name, sizeof(c->sig_name)) != 0;
  }
  if (X509_get_signature_info(x, &md_nid, &pk_nid, NULL, NULL) && md_nid != NID_undef) {
    const EVP_MD *md = EVP_get_digestbynid(md_nid);
    c->sig_hash_bits = md ? EVP_MD_get_size(md) * 8 : 0;
  }

  c->self_signed = X509_self_signed(x, 0) == 1;
  c->usage_ok = pqcUsageFollowsCNSA(x, is_leaf);
  c->eku_ok = X509_get_ext_by_NID(x, NID_ext_key_usage, -1) >= 0 && !(X509_get_extended_key_usage(x) & XKU_ANYEKU);
  c->has_revocation = pqcHasRevocation(x);
  ASN1_TIME *epoch = ASN1_TIME_set(NULL, 0);
  int days = 0, secs = 0;
  if (epoch && ASN1_TIME_to_tm(X509_get0_notAfter(x), &tm) && ASN1_TIME_diff(&days, &secs, epoch, X509_get0_notAfter(x)))
    c->not_after = (time_t)days * 86400 + secs;
  if (epoch && ASN1_TIME_to_tm(X509_get0_notBefore(x), &tm) && ASN1_TIME_diff(&days, &secs, epoch, X509_get0_notBefore(x)))
    c->not_before = (time_t)days * 86400 + secs;
  ASN1_TIME_free(epoch);
}

/* What a client offers, in order of preference. */
struct pqc_offer {
  const char *label;
  const char *sigalgs;
  const char *groups;       /* NULL for the defaults. */
  const char *ciphers;      /* TLSv1.2 and earlier; NULL for everything. */
  const char *ciphersuites; /* TLSv1.3; NULL for the defaults. */
  int version;              /* The only version to offer, or 0 for any. */
};

/* Waits briefly for session tickets, and returns true if one allows early data. */
static int pqcOffersEarlyData(SSL *ssl, int s) {
  char c;
  SSL_clear_mode(ssl, SSL_MODE_AUTO_RETRY); /* Return after each ticket instead of waiting for application data. */
  for (int i = 0; i < 4; i++) {
    struct timeval wait = {1, 0};
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(s, &fds);
    if (!SSL_has_pending(ssl) && select(s + 1, &fds, NULL, NULL, &wait) <= 0)
      break;
    int ret = SSL_read(ssl, &c, 1);
    if (SSL_SESSION_get_max_early_data(SSL_get0_session(ssl)) > 0)
      return true;
    if (ret > 0 || SSL_get_error(ssl, ret) != SSL_ERROR_WANT_READ)
      break;
  }
  return false;
}

/* Records what was negotiated. */
static void pqcDescribeSession(SSL *ssl, struct pqc_session *session) {
  static const uint16_t known[] = {
    GROUP_SECP256R1, GROUP_SECP384R1, GROUP_SECP521R1, GROUP_X25519, GROUP_X448, GROUP_FFDHE2048, GROUP_FFDHE3072, GROUP_FFDHE4096,
    GROUP_MLKEM512, GROUP_MLKEM768, GROUP_MLKEM1024, GROUP_SECP256R1MLKEM768, GROUP_X25519MLKEM768, GROUP_SECP384R1MLKEM1024};
  const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
  EVP_PKEY *tmp = NULL;
  char name[64] = {0};
  int nid = NID_undef;

  if (cipher == NULL) /* The handshake stopped early, for example because a client certificate is required. */
    cipher = SSL_get_pending_cipher(ssl);
  session->cipher = cipher ? SSL_CIPHER_get_protocol_id(cipher) : 0;

  if (SSL_version(ssl) == TLS1_3_VERSION) {
    const char *group = SSL_get0_group_name(ssl);
    for (size_t i = 0; group != NULL && i < sizeof(known) / sizeof(known[0]); i++)
      if (strcasecmp(group, pqc_group_name(known[i])) == 0)
        session->group = known[i];
  } else if (SSL_get_peer_tmp_key(ssl, &tmp)) {
    if (EVP_PKEY_is_a(tmp, "DH"))
      session->dh_bits = EVP_PKEY_bits(tmp);
    else if (EVP_PKEY_is_a(tmp, "X25519"))
      session->group = GROUP_X25519;
    else if (EVP_PKEY_is_a(tmp, "EC") && EVP_PKEY_get_group_name(tmp, name, sizeof(name), NULL)) {
      int curve = OBJ_txt2nid(name);
      session->group = curve == NID_secp384r1 ? GROUP_SECP384R1 : curve == NID_X9_62_prime256v1 ? GROUP_SECP256R1 : 0;
    }
    EVP_PKEY_free(tmp);
  }

  if (SSL_get_peer_signature_nid(ssl, &nid) && nid != NID_undef) {
    const EVP_MD *md = EVP_get_digestbynid(nid);
    session->sig_hash_bits = md ? EVP_MD_get_size(md) * 8 : 0;
  }
}

static int trust_store_found = 0;

#ifndef _WIN32
/* Whether the directories (separated by colons) hold certificates under the names that OpenSSL looks for, such as 5ad8a5d6.0. */
static int hasHashedCerts(const char *dirs) {
  int found = 0;
  char *copy = strdup(dirs), *state = NULL;
  for (char *dir = copy ? strtok_r(copy, ":", &state) : NULL; dir != NULL && !found; dir = strtok_r(NULL, ":", &state)) {
    DIR *d = opendir(dir);
    struct dirent *entry;
    while (d != NULL && !found && (entry = readdir(d)) != NULL)
      found = strspn(entry->d_name, "0123456789abcdef") == 8 && entry->d_name[8] == '.' && isdigit((unsigned char)entry->d_name[9]);
    if (d != NULL)
      closedir(d);
  }
  free(copy);
  return found;
}
#endif

/* Returns the CA certificates of this system, which are loaded once, and sets trust_store_found.  SSL_CERT_FILE and
   SSL_CERT_DIR come first.  The directory compiled into OpenSSL is not enough: in a released binary, it's the build's. */
static X509_STORE *trustStore(void) {
  static X509_STORE *store = NULL;
  const char *file = getenv("SSL_CERT_FILE"), *dir = getenv("SSL_CERT_DIR");

  if (store != NULL || (store = X509_STORE_new()) == NULL)
    return store;
#ifdef _WIN32
  /* OpenSSL's own directory is never used: any user might be able to create it. */
  if (file != NULL && X509_STORE_load_file(store, file))
    trust_store_found = 1;
  if (dir != NULL && X509_STORE_load_path(store, dir))
    trust_store_found = 1;
  if (file == NULL && dir == NULL)
    trust_store_found = X509_STORE_load_store(store, "org.openssl.winstore://");
#else
  /* Only directories that only root can write to. */
  static const char *const bundles[] = {
    "/etc/ssl/certs/ca-certificates.crt",                /* Debian, Ubuntu, Arch, Alpine, and the container image */
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", /* Fedora, RHEL */
    "/etc/pki/tls/certs/ca-bundle.crt",                  /* Older RHEL, Amazon Linux */
    "/etc/ssl/ca-bundle.pem",                            /* SUSE */
    "/etc/ssl/cert.pem",                                 /* macOS, BSD */
    NULL};

  X509_STORE_set_default_paths(store); /* Reads both variables. */
  trust_store_found = sk_X509_OBJECT_num(X509_STORE_get0_objects(store)) > 0 || hasHashedCerts(dir ? dir : X509_get_default_cert_dir());
  for (int i = 0; bundles[i] != NULL && file == NULL && dir == NULL && !trust_store_found; i++)
    trust_store_found = X509_STORE_load_file(store, bundles[i]);
#endif
  ERR_clear_error();
  return store;
}

/* Builds the chain to a root in the local trust store without checking dates.  Returns NULL if there is no such chain. */
static STACK_OF(X509) *pqcBuildChainIgnoringTime(SSL_CTX *ctx, X509 *leaf, STACK_OF(X509) *untrusted) {
  STACK_OF(X509) *chain = NULL;
  X509_STORE_CTX *store_ctx = X509_STORE_CTX_new();

  if (store_ctx != NULL && X509_STORE_CTX_init(store_ctx, SSL_CTX_get_cert_store(ctx), leaf, untrusted) == 1) {
    X509_STORE_CTX_set_flags(store_ctx, X509_V_FLAG_NO_CHECK_TIME);
    X509_STORE_CTX_set_default(store_ctx, "ssl_server"); /* The same purpose and trust checks as the handshake. */
    if (X509_verify_cert(store_ctx) == 1)
      chain = X509_STORE_CTX_get1_chain(store_ctx);
  }
  X509_STORE_CTX_free(store_ctx);
  ERR_clear_error();
  return chain;
}

/* Called when the server asks for a client certificate.  That proves the server holds its key only if it signed the key
   exchange first: always on TLSv1.3 (where this comes after its Finished), and on TLSv1.2 only with ECDHE or DHE.
   With RSA key exchange the server signs nothing, so the request proves nothing. */
static int pqcCertificateRequested(SSL *ssl, void *arg) {
  const SSL_CIPHER *cipher = SSL_get_pending_cipher(ssl);
  if (cipher == NULL)
    cipher = SSL_get_current_cipher(ssl);
  int kx = cipher ? SSL_CIPHER_get_kx_nid(cipher) : NID_undef;
  if (kx == NID_kx_ecdhe || kx == NID_kx_dhe || kx == NID_kx_any)
    *(int *)arg = 1;
  return 1;
}

/* Completes a handshake with the given offer, and records the certificate chain that such a client gets unless its leaf was already recorded.  If 'session' is set, also records what the server chose. */
static enum pqc_reply pqcFetchChainOnce(struct sslCheckOptions *options, const struct pqc_offer *offer, struct pqc_facts *facts, X509 **leaves, struct pqc_session *session) {
  SSL_CTX *ctx = NULL, *saved_ctx = options->ctx;
  SSL *ssl = NULL;
  STACK_OF(X509) *built = NULL;
  int s = 0, index = 0;
  enum pqc_reply reply = PQC_REFUSED;

  ctx = new_CTX(TLS_client_method());
  if (ctx == NULL || !SSL_CTX_set1_sigalgs_list(ctx, offer->sigalgs) || !SSL_CTX_set_cipher_list(ctx, offer->ciphers ? offer->ciphers : CIPHERSUITE_LIST_ALL) ||
      (offer->groups && !SSL_CTX_set1_groups_list(ctx, offer->groups)) || (offer->ciphersuites && !SSL_CTX_set_ciphersuites(ctx, offer->ciphersuites)) ||
      (offer->version && (!SSL_CTX_set_min_proto_version(ctx, offer->version) || !SSL_CTX_set_max_proto_version(ctx, offer->version))))
    goto done;

  /* The local trust store supplies the root, which servers normally don't send. */
  SSL_CTX_set1_cert_store(ctx, trustStore());

  /* loadCerts() works on options->ctx. */
  options->ctx = ctx;
  if (((options->clientCertsFile != 0) || (options->privateKeyFile != 0)) && !loadCerts(options))
    goto done;

  s = tcpConnect(options);
  if (s == 0) {
    reply = PQC_SILENT;
    goto done;
  }

  ssl = new_SSL(ctx);
  if (ssl == NULL)
    goto done;
  SSL_set_fd(ssl, s);
  limitBio(SSL_get_rbio(ssl));
  SSL_set_tlsext_host_name(ssl, options->sniname);
  SSL_set_options(ssl, SSL_OP_LEGACY_SERVER_CONNECT);
  int certificate_requested = 0;
  SSL_set_cert_cb(ssl, pqcCertificateRequested, &certificate_requested);
  ERR_clear_error();
  int status = SSL_connect(ssl), socket_error = sock_errno;
  int connected = status == 1;

  /* A failed handshake only counts if the server wanted a client certificate: by then it has proved it holds its key.
     Otherwise a server could send someone else's certificate chain and fail the handshake afterwards. */
  X509 *leaf = connected || certificate_requested ? SSL_get0_peer_certificate(ssl) : NULL;
  if (leaf == NULL) {
    int error = SSL_get_error(ssl, status);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)
      reply = PQC_SILENT;
    else if (error == SSL_ERROR_SYSCALL)
      reply = (socket_error == 0 || socket_error == SOCK_RESET || socket_error == SOCK_PIPE) ? PQC_CLOSED : PQC_SILENT;
    else if (ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING)
      reply = PQC_CLOSED;
    goto done;
  }
  reply = PQC_ACCEPTED;
  while (index < facts->n_chains && X509_cmp(leaf, leaves[index]) != 0)
    index++;

  if (index == facts->n_chains) {
    if (index >= PQC_MAX_CHAINS)
      goto done;
    struct pqc_chain *chain = &facts->chains[index];
    STACK_OF(X509) *certs = SSL_get0_verified_chain(ssl);
    long verify = SSL_get_verify_result(ssl);
    chain->n_certs = 0;
    chain->verify_error[0] = '\0';
    chain->trusted = verify == X509_V_OK && certs != NULL;
    if (!chain->trusted) {
      if (verify != X509_V_OK)
        snprintf(chain->verify_error, sizeof(chain->verify_error), "%s", X509_verify_cert_error_string(verify));
      certs = SSL_get_peer_cert_chain(ssl);
      /* An expired or not yet valid certificate still says which root it chains to.  Any other error means it isn't trusted. */
      if (verify == X509_V_ERR_CERT_HAS_EXPIRED || verify == X509_V_ERR_CERT_NOT_YET_VALID)
        built = pqcBuildChainIgnoringTime(ctx, leaf, certs);
      if (built != NULL) {
        certs = built;
        chain->trusted = 1; /* Reaches a trusted root; verify_error still says what is wrong. */
      }
    }
    /* A trusted chain only proves something for the name it was issued to (RFC 9525).  A mismatch keeps the chain from
       counting as post-quantum, the same as any other verification error. */
    const char *name = options->sniname[0] ? options->sniname : options->host;
    if (chain->trusted && chain->verify_error[0] == '\0' && leaf != NULL) {
      int matches = X509_check_ip_asc(leaf, name, 0);
      if (matches < 0) /* Not an IP address. */
        matches = X509_check_host(leaf, name, 0, 0, NULL);
      if (matches != 1)
        snprintf(chain->verify_error, sizeof(chain->verify_error), "the certificate is not for %.64s", name);
    }

    chain->label = offer->label;
    for (int i = 0; i < sk_X509_num(certs) && i < PQC_MAX_CERTS; i++)
      pqcDescribeCert(sk_X509_value(certs, i), &chain->certs[chain->n_certs++], i == 0);
    if (chain->n_certs == 0 || !X509_up_ref(leaf))
      goto done;
    leaves[facts->n_chains++] = leaf;
  }

  if (session != NULL) {
    session->connected = true;
    session->chain = index;
    pqcDescribeSession(ssl, session);
    session->no_ems = connected && SSL_version(ssl) == TLS1_2_VERSION && SSL_get_extms_support(ssl) == 0;
    if (connected && SSL_version(ssl) == TLS1_3_VERSION && !facts->early_data)
      facts->early_data = pqcOffersEarlyData(ssl, s);
  }

 done:
  ERR_clear_error();
  FREE_SSL(ssl);
  if (s != 0)
    close(s);
  OSSL_STACK_OF_X509_free(built);
  FREE_CTX(ctx);
  options->ctx = saved_ctx;
  return reply;
}

/* The same, but tries again if the connection was lost. */
static enum pqc_reply pqcFetchChain(struct sslCheckOptions *options, const struct pqc_offer *offer, struct pqc_facts *facts, X509 **leaves, struct pqc_session *session, struct pqc_tally *tally) {
  enum pqc_reply reply = pqcFetchChainOnce(options, offer, facts, leaves, session);
  if (reply == PQC_CLOSED || (reply == PQC_SILENT && tally->silent < 3)) {
    SLEEPMS(250);
    reply = pqcFetchChainOnce(options, offer, facts, leaves, session);
  }
  tally->closed += reply == PQC_CLOSED;
  tally->silent += reply == PQC_SILENT;
  if (session != NULL)
    session->unanswered = reply == PQC_CLOSED || reply == PQC_SILENT;
  return reply;
}

/* Asks for the HTTP headers of the front page, to find out which software or service has to be changed. */
static void pqcReadSoftware(struct sslCheckOptions *options, struct pqc_software *software) {
  static const unsigned char alpn[] = "\x08http/1.1";
  const unsigned char *chosen = NULL;
  unsigned int chosen_len = 0;
  char buf[8192], request[640];
  size_t used = 0;
  SSL *ssl = NULL;
  int s = 0;
  SSL_CTX *ctx = new_CTX(TLS_client_method());

  if (ctx == NULL || SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1) != 0)
    goto done;
  s = tcpConnect(options);
  if (s == 0 || (ssl = new_SSL(ctx)) == NULL)
    goto done;
  SSL_set_fd(ssl, s);
  limitBio(SSL_get_rbio(ssl));
  SSL_set_tlsext_host_name(ssl, options->sniname);
  if (SSL_connect(ssl) != 1)
    goto done;

  /* Don't send HTTP to something that never said it speaks it. */
  SSL_get0_alpn_selected(ssl, &chosen, &chosen_len);
  if (chosen_len == 0 && options->port != 443)
    goto done;

  for (const char *c = options->sniname; *c; c++)
    if ((unsigned char)*c < 0x21 || (unsigned char)*c == 0x7f) /* Nothing that could end the Host header early. */
      goto done;
  int len = snprintf(request, sizeof(request), "HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: sslscan\r\nConnection: close\r\n\r\n", options->sniname);
  if (len >= (int)sizeof(request) || SSL_write(ssl, request, len) <= 0)
    goto done;

  /* A server could send its reply one byte at a time, so don't rely on the socket's timeout. */
  const time_t deadline = time(NULL) + 5;
  BIO_socket_nbio(s, 1);
  while (used < sizeof(buf) - 1 && time(NULL) <= deadline) {
    int n = SSL_read(ssl, buf + used, (int)(sizeof(buf) - 1 - used));
    if (n <= 0 && SSL_get_error(ssl, n) == SSL_ERROR_WANT_READ) {
      struct timeval wait = {1, 0};
      fd_set fds;
      FD_ZERO(&fds);
      FD_SET(s, &fds);
      if (select(s + 1, &fds, NULL, NULL, &wait) < 0)
        break;
      continue;
    }
    if (n <= 0)
      break;
    used += n;
    buf[used] = '\0';
    if (strstr(buf, "\r\n\r\n"))
      break;
  }
  buf[used] = '\0';
  pqc_parse_http_headers(buf, software);

 done:
  ERR_clear_error();
  FREE_SSL(ssl);
  if (s != 0)
    close(s);
  FREE_CTX(ctx);
}

/* Repeats the browser's offer on the other addresses of the name, since they can be different servers. */
static void pqcCheckAddresses(struct sslCheckOptions *options, const struct pqc_hello *browser, int main_answered, struct pqc_facts *facts) {
  struct addrinfo hints = {0}, *found = NULL;
  const struct sockaddr_in saved4 = options->serverAddress;
  const struct sockaddr_in6 saved6 = options->serverAddress6;
  const int saved_timeout = options->connect_timeout;
  const short saved_type = options->h_addrtype;
  char saved_ip[sizeof(options->addrstr)], error[BUFFERSIZE];
  memcpy(saved_ip, options->addrstr, sizeof(saved_ip));

  hints.ai_socktype = SOCK_STREAM;
  hints.ai_family = options->ipv4 && options->ipv6 ? AF_UNSPEC : options->ipv4 ? AF_INET : AF_INET6;
  if (getaddrinfo(options->host, NULL, &hints, &found) != 0)
    return;

  snprintf(facts->addresses[0].ip, sizeof(facts->addresses[0].ip), "%s", options->addrstr);
  facts->addresses[0].answered = main_answered;
  facts->addresses[0].group = facts->browser_group;
  facts->n_addresses = 1;
  if (options->connect_timeout > 5)
    options->connect_timeout = 5;

  for (struct addrinfo *ai = found; ai != NULL && facts->n_addresses < PQC_MAX_ADDRESSES; ai = ai->ai_next) {
    struct pqc_address *a = &facts->addresses[facts->n_addresses];
    struct pqc_server_hello sh;
    struct pqc_tally tally = {0, 0};
    int known = false;

    if (ai->ai_family == AF_INET) {
      memcpy(&options->serverAddress, ai->ai_addr, sizeof(options->serverAddress));
      options->serverAddress.sin_port = htons(options->port);
      inet_ntop(AF_INET, &options->serverAddress.sin_addr, options->addrstr, sizeof(options->addrstr));
    } else if (ai->ai_family == AF_INET6) {
      memcpy(&options->serverAddress6, ai->ai_addr, sizeof(options->serverAddress6));
      options->serverAddress6.sin6_port = htons(options->port);
      inet_ntop(AF_INET6, &options->serverAddress6.sin6_addr, options->addrstr, sizeof(options->addrstr));
    } else
      continue;
    options->h_addrtype = ai->ai_family;

    for (int i = 0; i < facts->n_addresses; i++)
      known |= strcmp(facts->addresses[i].ip, options->addrstr) == 0;
    if (known)
      continue;

    snprintf(a->ip, sizeof(a->ip), "%s", options->addrstr);
    facts->n_addresses++;

    /* Connect without tcpConnect() first: it reports an error if this machine has no IPv6, for example. */
    int s = socket(ai->ai_family, SOCK_STREAM, 0);
    int reachable = s >= 0 && tcpConnectSocket(s, options, error, sizeof(error)) >= 0;
    if (s >= 0)
      close(s);
    if (reachable && pqcProbe(options, browser, &tally, &sh)) {
      a->answered = true;
      a->group = sh.is_tls13 ? sh.group : 0;
    }
  }
  if (facts->n_addresses == 1)
    facts->n_addresses = 0;

  freeaddrinfo(found);
  options->serverAddress = saved4;
  options->serverAddress6 = saved6;
  options->connect_timeout = saved_timeout;
  options->h_addrtype = saved_type;
  memcpy(options->addrstr, saved_ip, sizeof(saved_ip));
}

/* Completes a TLSv1.3 handshake offering only 'group'.  Returns 1 if it completed with that group, 0 if it did not, and
   -1 if it can't be tried here.  Only a completed handshake proves the server did the key exchange: its Finished
   message is keyed by the shared secret, while a ServerHello alone is just a claim. */
static int pqcCompletesHandshake(struct sslCheckOptions *options, uint16_t group) {
  const char *name = pqc_group_name(group);
  SSL_CTX *ctx = new_CTX(TLS_client_method()), *saved_ctx = options->ctx;
  SSL *ssl = NULL;
  int s = 0, ret = -1;

  if (ctx == NULL || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) || !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) ||
      !SSL_CTX_set1_groups_list(ctx, name))
    goto done;
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL); /* Only the key exchange is being tested. */
  options->ctx = ctx;
  if (((options->clientCertsFile != 0) || (options->privateKeyFile != 0)) && !loadCerts(options))
    goto done;
  if ((s = tcpConnect(options)) == 0 || (ssl = new_SSL(ctx)) == NULL)
    goto done;
  SSL_set_fd(ssl, s);
  limitBio(SSL_get_rbio(ssl));
  SSL_set_tlsext_host_name(ssl, options->sniname);
  ERR_clear_error();
  const char *got = SSL_connect(ssl) == 1 ? SSL_get0_group_name(ssl) : NULL;
  ret = got != NULL && strcasecmp(got, name) == 0;

 done:
  options->ctx = saved_ctx;
  if (ssl != NULL)
    SSL_free(ssl);
  if (s != 0)
    CLOSE(s);
  if (ctx != NULL)
    SSL_CTX_free(ctx);
  ERR_clear_error();
  return ret;
}

/* Removes the post-quantum groups that the server chooses in a ServerHello but can't complete a handshake with, while
   a classical one completes.  If nothing completes, nothing can be concluded and the groups stay. */
static void pqcProveGroups(struct sslCheckOptions *options, struct pqc_facts *facts) {
  uint16_t failed[PQC_MAX_GROUPS];
  int n_failed = 0, control = -1;

  for (int i = 0; i < facts->n_groups; i++) {
    uint16_t g = facts->groups[i];
    if (!pqc_group_is_standard_pq(g))
      continue;
    int r = pqcCompletesHandshake(options, g);
    if (r == 0) { /* Once more, in case the connection was only refused this time. */
      SLEEPMS(250);
      r = pqcCompletesHandshake(options, g);
    }
    if (r == 0)
      failed[n_failed++] = g;
  }
  if (n_failed == 0)
    return;

  for (int i = 0; i < facts->n_groups && control != 1; i++)
    if (pqc_group_lookup(facts->groups[i])->kind == PQC_GROUP_CLASSICAL)
      control = pqcCompletesHandshake(options, facts->groups[i]);
  if (control != 1)
    return;

  for (int k = 0; k < n_failed && facts->n_unproven < PQC_MAX_GROUPS; k++) {
    if (pqcCompletesHandshake(options, failed[k]) != 0) /* A last try, now that the server is known to complete handshakes. */
      continue;
    facts->unproven[facts->n_unproven++] = failed[k];
    for (int i = 0; i < facts->n_groups; i++)
      if (facts->groups[i] == failed[k]) {
        memmove(&facts->groups[i], &facts->groups[i + 1], (facts->n_groups - i - 1) * sizeof(facts->groups[0]));
        facts->n_groups--;
        break;
      }
    if (facts->browser_group == failed[k])
      facts->browser_group = 0;
    for (int i = 0; i < facts->n_addresses; i++)
      if (facts->addresses[i].group == failed[k])
        facts->addresses[i].group = 0;
    if (facts->reversed_group == failed[k])
      facts->reversed_group = 0;
  }
}

/* Sends the malformed X25519MLKEM768 key shares of pqc_share_case and records how the server answers each.  Only a
   refusal the server makes counts: anything sslscan can't read, or can't send, leaves the case untested. */
static void pqcCheckShares(struct sslCheckOptions *options, bs *ciphers, struct pqc_facts *facts) {
  static const uint16_t hybrid[] = {GROUP_X25519MLKEM768};
  struct pqc_server_hello sh;

  /* First the same offer with an intact share: unless it works on its own, a refusal says nothing about the damage. */
  const struct pqc_hello intact = {hybrid, hybrid, 1, 1, ciphers, false, true, 0, false, 0};
  struct pqc_tally tally = {0, 0};
  if (!pqcProbe(options, &intact, &tally, &sh) || sh.is_hrr || !sh.is_tls13 || sh.group != GROUP_X25519MLKEM768)
    return;

  for (int i = 0; i < PQC_SHARE_CASES; i++) {
    const struct pqc_hello bad = {hybrid, hybrid, 1, 1, ciphers, false, true, 0, false, i + 1};
    struct pqc_share_check *c = &facts->share_checks[i];
    enum pqc_reply reply = pqcSendHello(options, &bad, &sh);
    if (reply == PQC_SILENT || reply == PQC_CLOSED) { /* Once more, in case of a slow server or a connection limit. */
      SLEEPMS(250);
      reply = pqcSendHello(options, &bad, &sh);
    }
    c->alert = -1;
    if (reply == PQC_ACCEPTED)
      c->reply = sh.is_hrr ? PQC_SHARE_RETRY : PQC_SHARE_ACCEPTED;
    else if (reply == PQC_REFUSED && sh.alert >= 0) {
      c->reply = PQC_SHARE_ALERT;
      c->alert = sh.alert;
    } else if (reply == PQC_CLOSED)
      c->reply = PQC_SHARE_CLOSED;
    else if (reply == PQC_SILENT)
      c->reply = PQC_SHARE_SILENT;
    else
      c->reply = PQC_SHARE_UNTESTED; /* Unreadable, or not sent. */
  }
}

/* Makes a browser's offer to the origin server of --origin, with the same SNI name, to see what a CDN can get from it. */
/* HTTP/3 (RFC 9114) runs TLS inside QUIC (RFC 9001), over UDP.  Makes a browser-like offer and records the group of a
   completed handshake: QUIC's keys come from the shared secret, so completing it proves the key exchange. */
static void pqcCheckQuic(struct sslCheckOptions *options, struct pqc_facts *facts) {
#ifdef OPENSSL_NO_QUIC
  (void)options;
  (void)facts;
  printf_error("This build of OpenSSL has no QUIC, so --quic can't be tested.");
#else
  SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
  SSL *ssl = NULL;
  BIO_ADDR *peer = BIO_ADDR_new();
  int fd = -1;

  facts->quic_tested = 1;
  /* Key shares for X25519MLKEM768 and X25519, as browsers send them, so a classical server answers without a
     HelloRetryRequest. OpenSSL before 3.5 doesn't know the '*' syntax and gets the same groups with one key share. */
  if (ctx == NULL || peer == NULL ||
      (!SSL_CTX_set1_groups_list(ctx, "*X25519MLKEM768:*X25519:P-256:P-384") && !SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256:P-384")))
    goto done;
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL); /* Only the key exchange is tested; certificates come from TCP. */
  if (options->h_addrtype == AF_INET) {
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&options->serverAddress, sizeof(options->serverAddress)) != 0 ||
        !BIO_ADDR_rawmake(peer, AF_INET, &options->serverAddress.sin_addr, sizeof(options->serverAddress.sin_addr), options->serverAddress.sin_port))
      goto done;
  } else {
    fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&options->serverAddress6, sizeof(options->serverAddress6)) != 0 ||
        !BIO_ADDR_rawmake(peer, AF_INET6, &options->serverAddress6.sin6_addr, sizeof(options->serverAddress6.sin6_addr), options->serverAddress6.sin6_port))
      goto done;
  }
  if ((ssl = SSL_new(ctx)) == NULL || !SSL_set_fd(ssl, fd) || !SSL_set1_initial_peer_addr(ssl, peer) ||
      SSL_set_alpn_protos(ssl, (const unsigned char *)"\x02h3", 3) != 0 || !SSL_set_blocking_mode(ssl, 0))
    goto done;
  SSL_set_tlsext_host_name(ssl, options->sniname);

  const time_t deadline = time(NULL) + 6;
  int status = 0;
  while ((status = SSL_connect(ssl)) != 1 && time(NULL) < deadline) {
    int error = SSL_get_error(ssl, status);
    if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
      break;
    struct timeval wait = {0, 100000}, next;
    int infinite = 1;
    if (SSL_get_event_timeout(ssl, &next, &infinite) && !infinite && (next.tv_sec < wait.tv_sec || (next.tv_sec == wait.tv_sec && next.tv_usec < wait.tv_usec)))
      wait = next;
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(fd, &readable);
    select(fd + 1, &readable, NULL, NULL, &wait);
  }
  if (status == 1) {
    const char *name = SSL_get0_group_name(ssl);
    facts->quic_answered = 1;
    pqcCopyPrintable(facts->quic_group, sizeof(facts->quic_group), name ? name : "");
    SSL_shutdown(ssl); /* Non-blocking: starts the close, doesn't wait for it. */
  }

 done:
  SSL_free(ssl);
  if (fd >= 0)
    CLOSE(fd);
  BIO_ADDR_free(peer);
  SSL_CTX_free(ctx);
  ERR_clear_error();
#endif
}

static void pqcCheckOrigin(struct sslCheckOptions *options, const struct pqc_hello *browser, struct pqc_facts *facts) {
  struct addrinfo hints = {0}, *found = NULL;
  const struct sockaddr_in saved4 = options->serverAddress;
  const struct sockaddr_in6 saved6 = options->serverAddress6;
  const short saved_type = options->h_addrtype;
  char saved_ip[sizeof(options->addrstr)];
  memcpy(saved_ip, options->addrstr, sizeof(saved_ip));

  facts->origin_tested = true;
  snprintf(facts->origin.ip, sizeof(facts->origin.ip), "%s", options->origin);
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_family = options->ipv4 && options->ipv6 ? AF_UNSPEC : options->ipv4 ? AF_INET : AF_INET6;
  if (getaddrinfo(options->origin, NULL, &hints, &found) != 0 || found == NULL)
    return;

  if (found->ai_family == AF_INET) {
    memcpy(&options->serverAddress, found->ai_addr, sizeof(options->serverAddress));
    options->serverAddress.sin_port = htons(options->port);
    inet_ntop(AF_INET, &options->serverAddress.sin_addr, options->addrstr, sizeof(options->addrstr));
  } else if (found->ai_family == AF_INET6) {
    memcpy(&options->serverAddress6, found->ai_addr, sizeof(options->serverAddress6));
    options->serverAddress6.sin6_port = htons(options->port);
    inet_ntop(AF_INET6, &options->serverAddress6.sin6_addr, options->addrstr, sizeof(options->addrstr));
  }
  if (found->ai_family == AF_INET || found->ai_family == AF_INET6) {
    struct pqc_tally tally = {0, 0};
    struct pqc_server_hello sh;
    char error[BUFFERSIZE];
    options->h_addrtype = found->ai_family;
    snprintf(facts->origin.ip, sizeof(facts->origin.ip), "%s", options->addrstr);
    /* Connect without tcpConnect() first, which reports an error: an origin that only takes the CDN's connections is common. */
    int s = socket(found->ai_family, SOCK_STREAM, 0);
    int reachable = s >= 0 && tcpConnectSocket(s, options, error, sizeof(error)) >= 0;
    if (s >= 0)
      close(s);
    if (reachable && pqcProbe(options, browser, &tally, &sh)) {
      facts->origin.answered = true;
      facts->origin.group = sh.is_tls13 ? sh.group : 0;
    }
  }

  freeaddrinfo(found);
  options->serverAddress = saved4;
  options->serverAddress6 = saved6;
  options->h_addrtype = saved_type;
  memcpy(options->addrstr, saved_ip, sizeof(saved_ip));
}

/* Writes text to the XML output with the special characters escaped. */
static void pqcXmlText(FILE *f, const char *s) {
  for (; *s; s++)
    switch (*s) {
      case '&': fputs("&amp;", f); break;
      case '<': fputs("&lt;", f); break;
      case '>': fputs("&gt;", f); break;
      case '"': fputs("&quot;", f); break;
      default: fputc(*s, f);
    }
}

static void pqcPrintProfile(struct sslCheckOptions *options, struct json *profiles, const char *id, const char *name, const struct pqc_profile *p) {
  const char *color = p->result == PQC_YES ? COL_GREEN : COL_YELLOW;
  printf("  %-44s %s%s%s%s%s\n", name, color, pqc_result_id(p->result), RESET, !p->missing[0] ? "" : p->result == PQC_NO ? " - needs: " : " - ", p->missing);
  if (options->xmlOutput) {
    fprintf(options->xmlOutput, "   <profile id=\"%s\" met=\"%s\" missing=\"", id, pqc_result_id(p->result));
    pqcXmlText(options->xmlOutput, p->missing);
    fprintf(options->xmlOutput, "\" />\n");
  }
  struct json *profile = json_add_object(profiles, id);
  json_add_string(profile, "name", name);
  json_add_string(profile, "met", pqc_result_id(p->result));
  json_add_string(profile, "missing", p->missing[0] ? p->missing : NULL);
}

/* Prints the findings, and adds them to the XML and to the JSON object 'parent'. */
static void pqcPrintFindings(struct sslCheckOptions *options, struct json *parent, const struct pqc_report *report) {
  json_add_array(parent, "findings");
  printf("\nFindings:\n");
  for (int i = 0; i < report->n_findings; i++) {
    const struct pqc_finding *f = &report->findings[i];
    static const char *tags[] = {"PASS", "INFO", "WARN", "FAIL"};
    const char *colors[] = {COL_GREEN, COL_BLUE, COL_YELLOW, COL_RED};
    printf("  %s[%s]%s %s\n", colors[f->severity], tags[f->severity], RESET, f->text);
    if (f->action) {
      printf("         -> %s%s%s%s\n", f->action, f->source ? " [" : "", f->source ? f->source : "", f->source ? "]" : "");
    }
    if (options->xmlOutput) {
      fprintf(options->xmlOutput, "   <finding id=\"%s\" severity=\"%s\" text=\"", f->id, pqc_severity_id(f->severity));
      pqcXmlText(options->xmlOutput, f->text);
      fprintf(options->xmlOutput, "\" action=\"");
      pqcXmlText(options->xmlOutput, f->action ? f->action : "");
      fprintf(options->xmlOutput, "\" source=\"");
      pqcXmlText(options->xmlOutput, f->source ? f->source : "");
      fprintf(options->xmlOutput, "\" />\n");
    }
    struct json *finding = json_add_item(parent, "findings");
    json_add_string(finding, "id", f->id);
    json_add_string(finding, "severity", pqc_severity_id(f->severity));
    json_add_string(finding, "text", f->text);
    json_add_string(finding, "action", f->action);
    json_add_string(finding, "source", f->source);
  }
}

/* How the server answered the malformed hybrid key shares. */
static void pqcPrintShareChecks(struct sslCheckOptions *options, struct json *pqc, const struct pqc_facts *facts) {
  static const char *const cases[] = {"invalid ML-KEM key", "one byte short", "all-zero X25519 key"};
  static const char *const case_ids[] = {"bad-mlkem-key", "short", "zero-x25519"};
  static const char *const replies[] = {"untested", "refused", "closed", "retry", "accepted", "silent"};
  int printed = false;

  for (int i = 0; i < PQC_SHARE_CASES; i++) {
    const struct pqc_share_check *c = &facts->share_checks[i];
    if (c->reply == PQC_SHARE_UNTESTED)
      continue;
    if (!printed) {
      printf("Malformed X25519MLKEM768 key shares:\n");
      json_add_array(pqc, "share_checks");
      printed = true;
    }
    const char *color = c->reply == PQC_SHARE_ACCEPTED ? COL_RED : c->reply == PQC_SHARE_ALERT || c->reply == PQC_SHARE_CLOSED ? COL_GREEN : COL_YELLOW;
    char how[64];
    if (c->reply == PQC_SHARE_ALERT)
      snprintf(how, sizeof(how), "refused with %s", pqc_tls_alert_name(c->alert));
    else
      snprintf(how, sizeof(how), "%s", c->reply == PQC_SHARE_ACCEPTED ? "ACCEPTED" : c->reply == PQC_SHARE_RETRY ? "asked for a retry" :
               c->reply == PQC_SHARE_CLOSED ? "refused by closing the connection" : "no answer");
    printf("  %-26s %s%s%s\n", cases[i], color, how, RESET);
    printf_xml("   <pqc-share-check case=\"%s\" reply=\"%s\" alert=\"%s\" />\n", case_ids[i], replies[c->reply], c->alert >= 0 ? pqc_tls_alert_name(c->alert) : "");
    struct json *check = json_add_item(pqc, "share_checks");
    json_add_string(check, "case", case_ids[i]);
    json_add_string(check, "reply", replies[c->reply]);
    json_add_string(check, "alert", c->alert >= 0 ? pqc_tls_alert_name(c->alert) : NULL);
  }
}

/* The deadlines of the --policy, and how far the server is from each. */
static void pqcPrintPolicy(struct sslCheckOptions *options, struct json *pqc, const struct pqc_report *report) {
  const struct pqc_policy *pol = report->policy;
  if (pol == NULL)
    return;
  printf("\nDeadlines (%s; change with --policy):\n", pol->name);
  printf_xml("   <pqc-policy id=\"%s\" name=\"%s\">\n", pol->id, pol->name);
  struct json *policy = json_add_object(pqc, "policy");
  json_add_string(policy, "id", pol->id);
  json_add_string(policy, "name", pol->name);
  json_add_string(policy, "source", pol->source);
  json_add_array(policy, "requirements");
  for (int i = 0; i < PQC_POLICY_RULES && pol->rules[i].profile; i++) {
    const struct pqc_policy_rule *r = &pol->rules[i];
    const struct pqc_profile *p = NULL;
    for (int k = 0; k < pqc_profile_count(); k++)
      if (strcmp(pqc_profile_id(k), r->profile) == 0)
        p = pqc_profile_result(report, k);
    if (p == NULL)
      continue;
    long days = report->policy_days[i];
    const char *status = p->result == PQC_YES ? "met" : p->result == PQC_UNKNOWN ? "unknown" : days <= 0 ? "overdue" : "due";
    const char *color = p->result == PQC_YES ? COL_GREEN : days <= 0 ? COL_RED : days <= 365 ? COL_YELLOW : "";
    char left[48] = "";
    if (p->result != PQC_YES)
      snprintf(left, sizeof(left), days <= 0 ? " (%ld days overdue)" : " (%ld days left)", days <= 0 ? -days : days);
    printf("  %-24s %-40s %s%s%s%s\n", r->profile, r->when, color, status, left, RESET);
    printf_xml("    <requirement profile=\"%s\" when=\"%s\" status=\"%s\" days-left=\"%ld\" />\n", r->profile, r->when, status, days);
    struct json *req = json_add_item(policy, "requirements");
    json_add_string(req, "profile", r->profile);
    json_add_string(req, "when", r->when);
    json_add_string(req, "status", status);
    json_add_int(req, "days_left", days);
  }
  printf_xml("   </pqc-policy>\n");
}

static void pqcPrintReport(struct sslCheckOptions *options, const struct pqc_facts *facts, const struct pqc_report *report) {
  printf("\n  %sPost-Quantum Readiness:%s\n", COL_BLUE, RESET);
  printf_xml("  <pqc verdict=\"%s\" browser-group=\"%s\">\n", pqc_verdict_id(report->verdict), pqc_group_name(facts->browser_group));
  struct json *pqc = json_add_object(options->json, "pqc");
  json_add_string(pqc, "verdict", pqc_verdict_id(report->verdict));
  json_add_string(pqc, "summary", pqc_verdict_text(report->verdict));
  json_add_string(pqc, "browser_group", facts->browser_group ? pqc_group_name(facts->browser_group) : NULL);
  json_add_string(pqc, "server", facts->software.server[0] ? facts->software.server : NULL);
  json_add_string(pqc, "platform", facts->software.platform);
  json_add_array(pqc, "groups");
  json_add_array(pqc, "addresses");
  json_add_array(pqc, "chains");
  json_add_array(pqc, "findings");

  printf("TLSv1.3 key exchange groups:\n");
  for (int i = 0; i < facts->n_groups; i++) {
    const struct pqc_group *g = pqc_group_lookup(facts->groups[i]);
    static const char *kinds[] = {"classical", "hybrid post-quantum", "pure post-quantum", "obsolete draft", "draft hybrid post-quantum"};
    static const char *kind_ids[] = {"classical", "hybrid", "pure", "obsolete", "draft"};
    const char *color = pqc_group_is_standard_pq(g->id) ? COL_GREEN : (g->kind == PQC_GROUP_OBSOLETE ? COL_RED : "");
    printf("  %s%-26s%s %s\n", color, g->name, RESET, kinds[g->kind]);
    printf_xml("   <pqc-group id=\"0x%04x\" name=\"%s\" kind=\"%s\" />\n", g->id, g->name, kind_ids[g->kind]);
    struct json *group = json_add_item(pqc, "groups");
    json_add_string(group, "name", g->name);
    json_add_format(group, "id", "0x%04x", g->id);
    json_add_string(group, "kind", kind_ids[g->kind]);
  }
  if (facts->n_groups == 0)
    printf("  none\n");
  for (int i = 0; i < facts->n_unproven; i++) {
    printf("  %s%-26s%s chosen, but no handshake with it completes\n", COL_RED, pqc_group_name(facts->unproven[i]), RESET);
    printf_xml("   <pqc-group id=\"0x%04x\" name=\"%s\" kind=\"unproven\" />\n", facts->unproven[i], pqc_group_name(facts->unproven[i]));
    struct json *group = json_add_item(pqc, "groups");
    json_add_string(group, "name", pqc_group_name(facts->unproven[i]));
    json_add_format(group, "id", "0x%04x", facts->unproven[i]);
    json_add_string(group, "kind", "unproven");
  }

  if (facts->n_addresses > 0)
    printf("What a browser gets from each address:\n");
  for (int i = 0; i < facts->n_addresses; i++) {
    const struct pqc_address *a = &facts->addresses[i];
    const char *got = !a->answered ? "no connection" : a->group ? pqc_group_name(a->group) : "no TLSv1.3";
    printf("  %-40s %s%s%s\n", a->ip, pqc_group_is_standard_pq(a->group) ? COL_GREEN : "", got, RESET);
    printf_xml("   <pqc-address ip=\"%s\" answered=\"%d\" group=\"%s\" />\n", a->ip, a->answered, pqc_group_name(a->group));
    struct json *address = json_add_item(pqc, "addresses");
    json_add_string(address, "ip", a->ip);
    json_add_bool(address, "answered", a->answered);
    json_add_string(address, "group", a->group ? pqc_group_name(a->group) : NULL);
  }

  if (facts->software.server[0]) {
    printf("Server header: %s\n", facts->software.server);
    if (options->xmlOutput) {
      fprintf(options->xmlOutput, "   <pqc-software server=\"");
      pqcXmlText(options->xmlOutput, facts->software.server);
      fprintf(options->xmlOutput, "\" />\n");
    }
  }

  pqcPrintShareChecks(options, pqc, facts);

  if (facts->origin_tested) {
    const struct pqc_address *o = &facts->origin;
    const char *got = !o->answered ? "no connection" : o->group ? pqc_group_name(o->group) : "no TLSv1.3";
    printf("What a browser gets from the origin server:\n  %-40s %s%s%s\n", o->ip, pqc_group_is_standard_pq(o->group) ? COL_GREEN : COL_YELLOW, got, RESET);
    printf_xml("   <pqc-origin ip=\"%s\" answered=\"%d\" group=\"%s\" />\n", o->ip, o->answered, pqc_group_name(o->group));
    struct json *origin = json_add_object(pqc, "origin");
    json_add_string(origin, "ip", o->ip);
    json_add_bool(origin, "answered", o->answered);
    json_add_string(origin, "group", o->group ? pqc_group_name(o->group) : NULL);
  }

  if (facts->quic_tested) {
    const struct pqc_group *g = pqc_group_by_name(facts->quic_group);
    int pq = g != NULL && pqc_group_is_standard_pq(g->id);
    printf("What a browser gets over HTTP/3 (QUIC):\n  %s%s%s\n", pq ? COL_GREEN : COL_YELLOW, facts->quic_answered ? facts->quic_group : "no QUIC handshake", RESET);
    printf_xml("   <pqc-quic answered=\"%d\" group=\"%s\" />\n", facts->quic_answered, facts->quic_group);
    struct json *quic = json_add_object(pqc, "quic");
    json_add_bool(quic, "answered", facts->quic_answered);
    json_add_string(quic, "group", facts->quic_answered ? facts->quic_group : NULL);
  }

  for (int c = 0; c < facts->n_chains; c++) {
    const struct pqc_chain *chain = &facts->chains[c];
    printf("Certificate chain (%s%s%s%s):\n", chain->label, chain->trusted ? "" : "; not trusted by the local store, shown as served",
           chain->verify_error[0] ? "; does not verify: " : "", chain->verify_error);
    if (options->xmlOutput) {
      fprintf(options->xmlOutput, "   <pqc-chain client=\"%s\" trusted=\"%d\"", chain->label, chain->trusted);
      if (chain->verify_error[0]) {
        fprintf(options->xmlOutput, " verify-error=\"");
        pqcXmlText(options->xmlOutput, chain->verify_error);
        fprintf(options->xmlOutput, "\"");
      }
      fprintf(options->xmlOutput, ">\n");
    }
    struct json *json_chain = json_add_item(pqc, "chains");
    json_add_string(json_chain, "client", chain->label);
    json_add_bool(json_chain, "trusted", chain->trusted);
    json_add_string(json_chain, "verify_error", chain->verify_error[0] ? chain->verify_error : NULL);
    for (int i = 0; i < chain->n_certs; i++) {
      const struct pqc_cert *cert = &chain->certs[i];
      const char *color = (i > 0 && cert->is_p256) ? COL_RED : "";
      printf("  %d %s%-12s%s signed with %-26s %s\n", i, color, cert->key_name, RESET, cert->sig_name, cert->subject);
      if (options->xmlOutput) {
        fprintf(options->xmlOutput, "    <pqc-cert depth=\"%d\" key=\"%s\" signature=\"%s\" subject=\"", i, cert->key_name, cert->sig_name);
        pqcXmlText(options->xmlOutput, cert->subject);
        fprintf(options->xmlOutput, "\" />\n");
      }
      struct json *json_cert = json_add_item(json_chain, "certificates");
      json_add_string(json_cert, "subject", cert->subject);
      json_add_string(json_cert, "key", cert->key_name);
      json_add_string(json_cert, "signature", cert->sig_name);
    }
    printf_xml("   </pqc-chain>\n");
  }

  pqcPrintFindings(options, pqc, report);

  struct json *profiles = json_add_object(pqc, "profiles");
  printf("\nMeets published guidance:\n");
  for (int i = 0; i < pqc_profile_count(); i++)
    pqcPrintProfile(options, profiles, pqc_profile_id(i), pqc_profile_name(i), pqc_profile_result(report, i));

  pqcPrintPolicy(options, pqc, report);

  const char *color = report->verdict == PQC_NOT_READY ? COL_RED : (report->verdict == PQC_ACTION_REQUIRED || report->verdict == PQC_INCONCLUSIVE ? COL_YELLOW : COL_GREEN);
  printf("\nVerdict: %s%s%s\n\n", color, pqc_verdict_text(report->verdict), RESET);
  printf_xml("  </pqc>\n");
}

/* Assesses how ready the server is for post-quantum cryptography. */
int testPQC(struct sslCheckOptions *options) {
  static const uint16_t all_groups[] = {
    GROUP_X25519MLKEM768, GROUP_SECP256R1MLKEM768, GROUP_SECP384R1MLKEM1024, GROUP_MLKEM512, GROUP_MLKEM768, GROUP_MLKEM1024,
    GROUP_X25519KYBER768, GROUP_SECP256R1KYBER768, GROUP_SECP256R1MLKEM512, GROUP_MLKEM512X25519, GROUP_CURVESM2MLKEM768, GROUP_MLKEM1024X448,
    GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1, GROUP_SECP521R1,
    GROUP_X448, GROUP_FFDHE2048, GROUP_FFDHE3072, GROUP_FFDHE4096};
  /* What current browsers offer, in their order. */
  static const uint16_t browser_groups[] = {GROUP_X25519MLKEM768, GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1};
  static const uint16_t browser_shares[] = {GROUP_X25519MLKEM768, GROUP_X25519};
  /* The same capabilities and more, but with post-quantum last, to see if the server has a preference of its own. */
  static const uint16_t reversed_groups[] = {
    GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1, GROUP_SECP256R1MLKEM768, GROUP_SECP384R1MLKEM1024, GROUP_MLKEM768, GROUP_MLKEM1024, GROUP_X25519MLKEM768};
  static const uint16_t reversed_shares[] = {GROUP_X25519, GROUP_X25519MLKEM768};
#define COUNT(a) ((int)(sizeof(a) / sizeof((a)[0])))

  struct pqc_facts *facts = calloc(1, sizeof(*facts));
  struct pqc_report *report = calloc(1, sizeof(*report));
  X509 *leaves[PQC_MAX_CHAINS] = {NULL};
  struct pqc_server_hello sh;
  bs *ciphers = NULL;

  if (facts == NULL || report == NULL) {
    fprintf(stderr, "Failed to allocate memory for the post-quantum assessment.\n");
    exit(-1);
  }

  facts->now = time(NULL);
  facts->ssl_legacy = options->ssl_legacy_supported;
  facts->tls10 = options->tls10_supported;
  facts->tls11 = options->tls11_supported;
  facts->tls12 = options->tls12_supported;
  facts->tls13 = options->tls13_supported;

  /* The server has been reached before, so don't wait long if it now ignores connections. */
  const int saved_timeout = options->connect_timeout;
  if (options->connect_timeout > 10)
    options->connect_timeout = 10;

  struct pqc_tally tally = {0, 0};
  bs *tls13_ciphers = makeCiphersuiteListTLS13All(), *browser_ciphers = NULL;

  /* Browsers offer TLSv1.2 as well, and their first message no longer fits in one packet. */
  bs_new(&browser_ciphers);
  static const uint16_t browser_suites[] = {0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035};
  for (int i = 0; i < COUNT(browser_suites); i++)
    bs_append_ushort(browser_ciphers, browser_suites[i]);
  const struct pqc_hello browser = {browser_groups, browser_shares, COUNT(browser_groups), COUNT(browser_shares), browser_ciphers, true, true, 1600, true};
  const struct pqc_hello without_pq = {browser_groups + 1, browser_shares + 1, COUNT(browser_groups) - 1, COUNT(browser_shares) - 1, browser_ciphers, true, true, 0, true};

  struct pqc_tally browser_tally = {0, 0};
  int browser_answered = pqcProbe(options, &browser, &browser_tally, &sh);
  if (browser_answered && sh.is_tls13) {
    facts->browser_group = sh.group;
    facts->tls13 = true; /* In case the earlier version test was dropped. */
  } else if (!browser_answered && pqcProbe(options, &without_pq, &tally, &sh)) {
    facts->tls13 |= sh.is_tls13;
    /* Try once more, so that a passing problem isn't reported. */
    browser_answered = pqcProbe(options, &browser, &browser_tally, &sh);
    if (browser_answered && sh.is_tls13)
      facts->browser_group = sh.group;
    facts->browser_offer_fails = !browser_answered;
  } else if (!browser_answered) {
    tally.silent += browser_tally.silent;
    tally.closed += browser_tally.closed;
  }

  if (facts->tls13) {
    for (int i = 0; i < COUNT(all_groups); i++) {
      const struct pqc_hello one = {&all_groups[i], &all_groups[i], 1, 1, tls13_ciphers, false, true, 0, false};
      if ((pqcProbe(options, &one, &tally, &sh) && !sh.is_hrr) || all_groups[i] == facts->browser_group)
        facts->groups[facts->n_groups++] = all_groups[i];
    }

    const struct pqc_hello reversed = {reversed_groups, reversed_shares, COUNT(reversed_groups), COUNT(reversed_shares), tls13_ciphers, false, true, 0, false};
    if (pqcProbe(options, &reversed, &tally, &sh))
      facts->reversed_group = sh.group;

    /* Some clients list the hybrid but send only an X25519 share, to keep their first message small. */
    if (pqc_group_is_standard_pq(facts->browser_group)) {
      static const uint16_t hrr_groups[] = {GROUP_X25519MLKEM768, GROUP_X25519}, hrr_shares[] = {GROUP_X25519};
      const struct pqc_hello no_pq_share = {hrr_groups, hrr_shares, COUNT(hrr_groups), COUNT(hrr_shares), tls13_ciphers, false, true, 0, false};
      if (pqcProbe(options, &no_pq_share, &tally, &sh) && sh.is_tls13)
        facts->hrr_upgrade = sh.is_hrr && sh.group == GROUP_X25519MLKEM768 ? 1 : (sh.group == GROUP_X25519 ? -1 : 0);
    }

    /* Malformed hybrid key shares, offered alone so that nothing but rejecting them is correct. */
    for (int i = 0; i < facts->n_groups; i++)
      if (facts->groups[i] == GROUP_X25519MLKEM768)
        pqcCheckShares(options, tls13_ciphers, facts);

    /* Use a group the server is known to accept, so that only the cipher suite is being tested. */
    if (facts->n_groups > 0) {
      bs_new(&ciphers);
      bs_append_ushort(ciphers, 0x1303); /* TLS_CHACHA20_POLY1305_SHA256 */
      const struct pqc_hello chacha = {facts->groups, facts->groups, 1, 1, ciphers, false, true, 0, false};
      facts->chacha20 = pqcProbe(options, &chacha, &tally, &sh) && sh.cipher == 0x1303;
      bs_free(&ciphers);
    }
  }

  if (facts->tls10 || facts->tls11 || facts->tls12) {
    static const char *const broken[] = {"_NULL_", "EXPORT", "RC4", "DES"}, *const rsa[] = {"TLS_RSA_WITH_AES"}, *const dhe[] = {"TLS_DHE_RSA_WITH_AES", "TLS_DHE_RSA_WITH_CHACHA20"};
    /* A server needs a group it knows to choose an ECDHE suite. */
    struct pqc_hello old = {browser_groups + 1, NULL, COUNT(browser_groups) - 1, 0, NULL, true, false, 0, false};
    old.ciphers = ciphers = pqcCiphersNamed(broken, COUNT(broken));
    if (pqcProbe(options, &old, &tally, &sh))
      for (size_t i = 0; i < sizeof(missing_ciphersuites) / sizeof(missing_ciphersuites[0]); i++)
        if (missing_ciphersuites[i].id == sh.cipher)
          facts->weak_cipher = missing_ciphersuites[i].protocol_name;
    bs_free(&ciphers);
    if (facts->tls12) {
      old.ciphers = ciphers = pqcCiphersNamed(rsa, COUNT(rsa));
      facts->rsa_transport = pqcProbe(options, &old, &tally, &sh);
      bs_free(&ciphers);
      old.ciphers = ciphers = pqcCiphersNamed(dhe, COUNT(dhe));
      facts->dhe = pqcProbe(options, &old, &tally, &sh);
      bs_free(&ciphers);
    }
  }

  pqcCheckAddresses(options, &browser, browser_answered, facts);
  if (options->origin[0])
    pqcCheckOrigin(options, &browser, facts);
  if (options->quic)
    pqcCheckQuic(options, facts);
  facts->policy = options->policy;
  if (!options->rdp && !options->starttls_ftp && !options->starttls_imap && !options->starttls_irc && !options->starttls_ldap && !options->starttls_pop3 &&
      !options->starttls_smtp && !options->starttls_mysql && !options->starttls_xmpp && !options->starttls_psql)
    pqcReadSoftware(options, &facts->software);
  bs_free(&tls13_ciphers);

  trustStore();
  if (!trust_store_found)
    printf_error("No CA certificates found, so every certificate chain will show as not trusted. Set SSL_CERT_FILE to a file with CA certificates.");

  /* Servers can hold several certificates and choose by the client's signature algorithms. */
#define SIGALGS_CNSA1 "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384"
#define SIGALGS_RARE "ed25519:ed448:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512"
#define SIGALGS_OTHER "ecdsa_secp521r1_sha512:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:" SIGALGS_RARE
  static const struct pqc_offer offers[] = {
    {.label = "browsers", .sigalgs = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512"},
    {.label = "ML-DSA clients", .sigalgs = "mldsa87:mldsa65:mldsa44"},
    {.label = "ECDSA-only clients", .sigalgs = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512"},
    {.label = "RSA-only clients", .sigalgs = "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512"},
    {.label = "EdDSA and RSA-PSS clients", .sigalgs = SIGALGS_RARE}};
  for (int i = 0; i < COUNT(offers); i++) {
    enum pqc_reply reply = pqcFetchChain(options, &offers[i], facts, leaves, NULL, &tally);
    /* The server did accept a browser's offer before, so this can't be its way to refuse. */
    if (i == 0 && browser_answered && (reply == PQC_CLOSED || reply == PQC_SILENT))
      facts->browser_chain_lost = true;
  }

  /* CNSA algorithms have to be chosen when a client prefers them, not just be available, so offer them first with others behind them. */
  static const struct pqc_offer cnsa1_tls13 = {
    "CNSA 1.0 clients", SIGALGS_CNSA1 ":" SIGALGS_OTHER, "P-384:ffdhe3072:ffdhe4096:X25519:P-256", NULL,
    "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256", TLS1_3_VERSION};
  static const struct pqc_offer cnsa1_tls12 = {
    "CNSA 1.0 clients", SIGALGS_CNSA1 ":" SIGALGS_OTHER, "P-384:ffdhe3072:ffdhe4096:X25519:P-256",
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384:AES256-GCM-SHA384:ALL", NULL, TLS1_2_VERSION};
  static const struct pqc_offer cnsa2 = {
    "CNSA 2.0 clients", "mldsa87:mldsa65:mldsa44:" SIGALGS_CNSA1 ":" SIGALGS_OTHER, "MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:P-384:X25519:P-256", NULL,
    "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256", TLS1_3_VERSION};
  if (facts->tls13) {
    pqcFetchChain(options, &cnsa2, facts, leaves, &facts->cnsa2, &tally);
    pqcFetchChain(options, &cnsa1_tls13, facts, leaves, &facts->cnsa1_tls13, &tally);
  }
  static const struct pqc_offer p256_tls12 = {
    "TLSv1.2 clients", SIGALGS_CNSA1 ":" SIGALGS_OTHER, "P-256:X25519:P-384", "ECDHE+AESGCM:ECDHE", NULL, TLS1_2_VERSION};
  if (facts->tls12) {
    pqcFetchChain(options, &cnsa1_tls12, facts, leaves, &facts->cnsa1_tls12, &tally);
    pqcFetchChain(options, &p256_tls12, facts, leaves, &facts->p256_tls12, &tally);
  }

  /* Some servers refuse by closing the connection.  If the server still talks to an ordinary client, that is what happened. */
  int still_talks = true;
  if (tally.closed > 0) {
    struct pqc_tally last = {0, 0};
    still_talks = pqcProbe(options, browser_answered ? &browser : &without_pq, &last, &sh) || last.closed + last.silent == 0;
  }
  facts->unanswered = tally.silent + (still_talks ? 0 : tally.closed);
  if (facts->browser_chain_lost && facts->unanswered == 0)
    facts->unanswered = 1;
  if (facts->unanswered == 0)
    facts->cnsa2.unanswered = facts->cnsa1_tls13.unanswered = facts->cnsa1_tls12.unanswered = false;
  bs_free(&browser_ciphers);

  /* Last, complete a real handshake with each post-quantum group, since a ServerHello only claims it. */
  if (facts->tls13)
    pqcProveGroups(options, facts);

  options->connect_timeout = saved_timeout;
  pqc_assess(facts, report);
  pqcPrintReport(options, facts, report);
  if (options->gate != NULL) {
    char why[1024];
    if (pqc_gate_check(options->gate, report, why, sizeof(why)))
      gateFailed(options, why);
  }

  for (int i = 0; i < PQC_MAX_CHAINS; i++)
    X509_free(leaves[i]);
  FREE(facts);
  FREE(report);
  return true;
}

/* Reads the server's identification line, skipping any lines before it (RFC 4253, section 4.2). */
static int sshReadBanner(int s, char *banner, size_t len, time_t deadline, char *raw) {
  for (int lines = 0; lines < 32; lines++) {
    char line[256];
    size_t n = 0;
    unsigned char c = 0;
    while (n < sizeof(line) - 1) {
      if (!pqcReadBytes(s, &c, 1, deadline))
        return false;
      if (c == '\n')
        break;
      line[n++] = (char)c;
    }
    if (c != '\n')
      return false;
    if (n > 0 && line[n - 1] == '\r')
      n--;
    line[n] = '\0';
    if (strncmp(line, "SSH-", 4) == 0) {
      pqcCopyPrintable(banner, len, line);
      if (raw != NULL) /* As sent, without CR LF: it goes into the exchange hash.  At least 256 bytes. */
        memcpy(raw, line, n + 1);
      return strncmp(line, "SSH-2.0-", 8) == 0 || strncmp(line, "SSH-1.99-", 9) == 0;
    }
  }
  return false;
}

/* Reads the server's first binary packet, which must be its KEXINIT.  There is no encryption or MAC yet. */
static int sshReadKexinit(int s, struct pqc_ssh *ssh, time_t deadline, bs *raw) {
  unsigned char header[4], *packet = NULL;
  int ok = false;
  if (!pqcReadBytes(s, header, sizeof(header), deadline))
    return false;
  size_t len = (size_t)header[0] << 24 | (size_t)header[1] << 16 | (size_t)header[2] << 8 | header[3];
  if (len < 5 || len > PQC_SSH_MAX_PACKET || (packet = malloc(len)) == NULL) /* RFC 4253, section 6.1. */
    return false;
  if (pqcReadBytes(s, packet, len, deadline) && (size_t)packet[0] + 1 < len)
    ok = pqc_ssh_parse_kexinit(packet + 1, len - 1 - packet[0], ssh);
  if (ok && raw != NULL) /* The payload goes into the exchange hash. */
    bs_append_bytes(raw, packet + 1, len - 1 - packet[0]);
  free(packet);
  return ok;
}

static void sshPrintList(struct sslCheckOptions *options, struct json *parent, const char *title, const char *key, const char *xml, const char *list, const char *(*kind)(const char *)) {
  char name[128];
  struct json *items = json_add_array(parent, key);
  printf("%s:\n", title);
  for (const char *p = list; *p;) {
    size_t n = strcspn(p, ",");
    if (n > 0 && n < sizeof(name)) {
      memcpy(name, p, n);
      name[n] = '\0';
      const char *k = kind ? kind(name) : "";
      if (strcmp(k, "marker") != 0) {
        const char *color = strcmp(k, "mlkem") == 0 || strcmp(k, "pq") == 0 ? COL_GREEN : strcmp(k, "weak") == 0 ? COL_RED : (k[0] && strcmp(k, "classical") != 0) ? COL_YELLOW : "";
        printf("  %s%-40s%s %s\n", color, name, RESET, k);
        if (options->xmlOutput) { /* The names come from the server. */
          fprintf(options->xmlOutput, "   <%s name=\"", xml);
          pqcXmlText(options->xmlOutput, name);
          fprintf(options->xmlOutput, "\"%s%s%s />\n", k[0] ? " kind=\"" : "", k, k[0] ? "\"" : "");
        }
        if (k[0]) {
          struct json *item = json_add_item(parent, key);
          json_add_string(item, "name", name);
          json_add_string(item, "kind", k);
        } else
          json_add_string(items, NULL, name);
      }
    }
    p += n;
    if (*p == ',')
      p++;
  }
}

/* Reads what an SSH server offers before key exchange, and assesses it for post-quantum readiness. */
/* SSH key exchange, far enough to check the server's signature over the exchange hash (RFC 4253, section 8). */
static void sshPutU32(bs *b, uint32_t u) {
  unsigned char be[4] = {(unsigned char)(u >> 24), (unsigned char)(u >> 16), (unsigned char)(u >> 8), (unsigned char)u};
  bs_append_bytes(b, be, 4);
}

static void sshPutString(bs *b, const void *p, size_t len) {
  sshPutU32(b, (uint32_t)len);
  if (len > 0)
    bs_append_bytes(b, (unsigned char *)p, len);
}

/* Whether a comma-separated name-list has 'name'. */
static int sshListHas(const char *list, const char *name) {
  size_t len = strlen(name);
  for (const char *p = list; *p;) {
    size_t n = strcspn(p, ",");
    if (n == len && strncmp(p, name, n) == 0)
      return true;
    p += n + (p[n] == ',');
  }
  return false;
}

static int sshSendPacket(int s, bs *payload) {
  size_t len = bs_get_len(payload), pad = 8 - (len + 5) % 8;
  unsigned char padding[16] = {0}, pad_len;
  bs *packet = NULL;
  if (pad < 4)
    pad += 8;
  pad_len = (unsigned char)pad;
  bs_new(&packet);
  sshPutU32(packet, (uint32_t)(len + 1 + pad));
  bs_append_bytes(packet, &pad_len, 1);
  bs_append_bs(packet, payload);
  bs_append_bytes(packet, padding, pad);
  size_t total = bs_get_len(packet), sent = 0;
  while (sent < total) { /* send() may take only part of it. */
    int n = send(s, (const char *)bs_get_bytes(packet) + sent, total - sent, 0);
    if (n <= 0)
      break;
    sent += (size_t)n;
  }
  int ok = sent == total;
  bs_free(&packet);
  return ok;
}

/* Reads one unencrypted packet and returns its payload, which the caller frees.  Skips SSH_MSG_IGNORE and SSH_MSG_DEBUG. */
static unsigned char *sshReadPacket(int s, size_t *len, time_t deadline) {
  for (int skipped = 0; skipped < 16; skipped++) {
    unsigned char header[4], *packet;
    if (!pqcReadBytes(s, header, sizeof(header), deadline))
      return NULL;
    size_t n = (size_t)header[0] << 24 | (size_t)header[1] << 16 | (size_t)header[2] << 8 | header[3];
    if (n < 5 || n > PQC_SSH_MAX_PACKET || (packet = malloc(n)) == NULL)
      return NULL;
    if (!pqcReadBytes(s, packet, n, deadline) || (size_t)packet[0] + 1 >= n) {
      free(packet);
      return NULL;
    }
    size_t payload_len = n - 1 - packet[0];
    memmove(packet, packet + 1, payload_len);
    if (packet[0] != 2 && packet[0] != 4) {
      *len = payload_len;
      return packet;
    }
    free(packet);
  }
  return NULL;
}

/* Makes an EVP_PKEY from OSSL_PARAMs, for the host keys. */
static EVP_PKEY *sshKeyFromParams(const char *type, OSSL_PARAM_BLD *bld) {
  OSSL_PARAM *params = bld ? OSSL_PARAM_BLD_to_param(bld) : NULL;
  EVP_PKEY_CTX *ctx = params ? EVP_PKEY_CTX_new_from_name(NULL, type, NULL) : NULL;
  EVP_PKEY *key = NULL;
  if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1 || EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1)
    key = NULL;
  EVP_PKEY_CTX_free(ctx);
  OSSL_PARAM_free(params);
  return key;
}

/* An mpint (RFC 4251, section 5) that must not be negative. */
static BIGNUM *sshBignum(const unsigned char *p, size_t len) {
  return len > 0 && (p[0] & 0x80) ? NULL : BN_bin2bn(p, (int)len, NULL);
}

/* ssh-mldsa44-ed25519 (draft-miller-sshm-mldsa44-ed25519-composite-sigs): ML-DSA-44 with the label as
   its context, and Ed25519, each over M' = Prefix || Label || len(ctx) || ctx || SHA512(M), with an empty ctx.  Both
   must verify. */
#define SSH_MLDSA44_PK 1312
#define SSH_MLDSA44_SIG 2420
static int sshVerifyMldsa44Ed25519(const unsigned char *pk, size_t pk_len, const unsigned char *sig, size_t sig_len, const unsigned char *m, size_t m_len) {
  static const char prefix[] = "CompositeAlgorithmSignatures2025", label[] = "COMPSIG-MLDSA44-Ed25519-SHA512";
  unsigned char mp[sizeof(prefix) - 1 + sizeof(label) - 1 + 1 + 64];
  size_t pos = 0;
  unsigned int digest_len = 0;
  int ok = false;

  if (pk_len != SSH_MLDSA44_PK + 32 || sig_len != SSH_MLDSA44_SIG + 64)
    return false;
  memcpy(mp, prefix, sizeof(prefix) - 1);
  pos += sizeof(prefix) - 1;
  memcpy(mp + pos, label, sizeof(label) - 1);
  pos += sizeof(label) - 1;
  mp[pos++] = 0; /* An empty context. */
  if (EVP_Digest(m, m_len, mp + pos, &digest_len, EVP_sha512(), NULL) != 1 || digest_len != 64)
    return false;
  pos += 64;

  EVP_PKEY *mldsa = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-DSA-44", NULL, pk, SSH_MLDSA44_PK);
  EVP_PKEY *ed25519 = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pk + SSH_MLDSA44_PK, 32);
  EVP_MD_CTX *a = EVP_MD_CTX_new(), *b = EVP_MD_CTX_new();
  OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)label, sizeof(label) - 1), OSSL_PARAM_construct_end()};
  ok = mldsa != NULL && ed25519 != NULL && a != NULL && b != NULL &&
       EVP_DigestVerifyInit_ex(a, NULL, NULL, NULL, NULL, mldsa, params) == 1 && EVP_DigestVerify(a, sig, SSH_MLDSA44_SIG, mp, pos) == 1 &&
       EVP_DigestVerifyInit(b, NULL, NULL, NULL, ed25519) == 1 && EVP_DigestVerify(b, sig + SSH_MLDSA44_SIG, 64, mp, pos) == 1;
  EVP_MD_CTX_free(a);
  EVP_MD_CTX_free(b);
  EVP_PKEY_free(mldsa);
  EVP_PKEY_free(ed25519);
  return ok;
}

/* Checks the server's signature over the exchange hash 'h' with host key K_S, for host key algorithm 'alg'
   (RFC 8709, RFC 5656, RFC 8332).  The host key itself isn't trusted: only its signature over the shared secret matters here. */
static int sshVerifySignature(const char *alg, const unsigned char *ks, size_t ks_len, const struct pqc_ssh_kex_reply *reply, const unsigned char *h, size_t h_len) {
  const unsigned char *type, *a = NULL, *b = NULL, *sig = reply->sig;
  size_t type_len, a_len = 0, b_len = 0, pos = 0, sig_len = reply->sig_len;
  const EVP_MD *md = NULL;
  EVP_PKEY *key = NULL;
  unsigned char *der = NULL;
  int ok = false;

  if (strcmp(reply->sig_alg, alg) != 0 || !pqc_ssh_get_string(ks, ks_len, &pos, &type, &type_len))
    return false;
#define TYPE_IS(name) (type_len == strlen(name) && memcmp(type, name, type_len) == 0)
  if (strcmp(alg, "ssh-ed25519") == 0) {
    if (TYPE_IS("ssh-ed25519") && pqc_ssh_get_string(ks, ks_len, &pos, &a, &a_len) && pos == ks_len && a_len == 32 && sig_len == 64)
      key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, a, 32);
  } else if (strncmp(alg, "ecdsa-sha2-nistp", 16) == 0) {
    const char *bits = alg + 16, *group = NULL;
    if (strcmp(bits, "256") == 0) { group = "P-256"; md = EVP_sha256(); }
    else if (strcmp(bits, "384") == 0) { group = "P-384"; md = EVP_sha384(); }
    else if (strcmp(bits, "521") == 0) { group = "P-521"; md = EVP_sha512(); }
    const unsigned char *curve, *r, *s;
    size_t curve_len, r_len, s_len, sig_pos = 0;
    if (group != NULL && TYPE_IS(alg) && pqc_ssh_get_string(ks, ks_len, &pos, &curve, &curve_len) && curve_len == 8 &&
        memcmp(curve, alg + 11, 8) == 0 && pqc_ssh_get_string(ks, ks_len, &pos, &a, &a_len) && pos == ks_len &&
        pqc_ssh_get_string(sig, sig_len, &sig_pos, &r, &r_len) && pqc_ssh_get_string(sig, sig_len, &sig_pos, &s, &s_len) && sig_pos == sig_len) {
      OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
      if (bld != NULL && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, group, 0) &&
          OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, a, a_len))
        key = sshKeyFromParams("EC", bld);
      OSSL_PARAM_BLD_free(bld);
      /* The signature is two mpints; OpenSSL wants DER. */
      ECDSA_SIG *ecdsa = ECDSA_SIG_new();
      BIGNUM *br = sshBignum(r, r_len), *bs_ = sshBignum(s, s_len);
      int der_len = -1;
      if (ecdsa != NULL && br != NULL && bs_ != NULL && ECDSA_SIG_set0(ecdsa, br, bs_) == 1) {
        br = bs_ = NULL;
        der_len = i2d_ECDSA_SIG(ecdsa, &der);
      }
      BN_free(br);
      BN_free(bs_);
      ECDSA_SIG_free(ecdsa);
      if (der_len <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
      } else {
        sig = der;
        sig_len = (size_t)der_len;
      }
    }
  } else if (strcmp(alg, PQC_SSH_PROVED_HOST_KEY) == 0 || strcmp(alg, PQC_SSH_PROVED_HOST_KEY_OLD) == 0) {
    int composite = TYPE_IS(alg) && pqc_ssh_get_string(ks, ks_len, &pos, &a, &a_len) && pos == ks_len &&
                    sshVerifyMldsa44Ed25519(a, a_len, sig, sig_len, h, h_len);
    ERR_clear_error();
    return composite;
  } else if (strcmp(alg, "rsa-sha2-256") == 0 || strcmp(alg, "rsa-sha2-512") == 0) {
    md = alg[8] == '2' ? EVP_sha256() : EVP_sha512();
    if (TYPE_IS("ssh-rsa") && pqc_ssh_get_string(ks, ks_len, &pos, &a, &a_len) && pqc_ssh_get_string(ks, ks_len, &pos, &b, &b_len) && pos == ks_len) {
      BIGNUM *e = sshBignum(a, a_len), *n = sshBignum(b, b_len);
      OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
      if (e != NULL && n != NULL && BN_num_bits(n) >= 1024 && bld != NULL && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) &&
          OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e))
        key = sshKeyFromParams("RSA", bld);
      OSSL_PARAM_BLD_free(bld);
      BN_free(e);
      BN_free(n);
    }
  }
#undef TYPE_IS

  EVP_MD_CTX *ctx = key != NULL ? EVP_MD_CTX_new() : NULL;
  ok = ctx != NULL && EVP_DigestVerifyInit(ctx, NULL, md, NULL, key) == 1 && EVP_DigestVerify(ctx, sig, sig_len, h, h_len) == 1;
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
  OPENSSL_free(der);
  ERR_clear_error();
  return ok;
}

/* The key exchanges sshProveKex can run: the hybrids of RFC 10042, and classical ones to compare with (RFC 8731,
   RFC 5656). */
struct sshKex {
  const char *name;
  const char *kem;         /* "ML-KEM-768" or "ML-KEM-1024"; NULL for a classical exchange. */
  size_t ek_len, ct_len;   /* The client's encapsulation key and the server's ciphertext. */
  const char *curve;       /* "X25519", "P-256" or "P-384". */
  size_t secret_len;       /* The classical shared secret: 32 bytes, or 48 for P-384.  Also the size of a coordinate. */
  int sha384;              /* The exchange's HASH: SHA-384, or else SHA-256. */
};

static const struct sshKex sshKexes[] = {
  {"mlkem768x25519-sha256", "ML-KEM-768", 1184, 1088, "X25519", 32, 0},
  {"mlkem768nistp256-sha256", "ML-KEM-768", 1184, 1088, "P-256", 32, 0},
  {"mlkem1024nistp384-sha384", "ML-KEM-1024", 1568, 1568, "P-384", 48, 1},
  {"curve25519-sha256", NULL, 0, 0, "X25519", 32, 0},
  {"curve25519-sha256@libssh.org", NULL, 0, 0, "X25519", 32, 0},
  {"ecdh-sha2-nistp256", NULL, 0, 0, "P-256", 32, 0},
  {"ecdh-sha2-nistp384", NULL, 0, 0, "P-384", 48, 1},
};

/* Whether 'len' bytes can be the server's public value on this curve: 32 bytes for X25519 (RFC 8731); for the NIST
   curves an uncompressed or compressed point (RFC 5656, and RFC 10042 allows compression). */
static int sshPointLength(const struct sshKex *kex, size_t len) {
  if (strcmp(kex->curve, "X25519") == 0)
    return len == 32;
  return len == 1 + 2 * kex->secret_len || len == 1 + kex->secret_len;
}

/* ECDH or X25519 with the server's public value.  'out' gets the secret as a fixed-length big-endian x-coordinate
   (RFC 10042, section 2.4).  OpenSSL refuses points off the curve and an all-zero X25519 result (RFC 7748, section 6.1). */
static int sshEcdh(EVP_PKEY *mine, const struct sshKex *kex, const unsigned char *peer, size_t peer_len, unsigned char *out) {
  EVP_PKEY *theirs = NULL;
  if (!sshPointLength(kex, peer_len))
    return false;
  if (strcmp(kex->curve, "X25519") == 0)
    theirs = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer, peer_len);
  else {
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    if (bld != NULL && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, kex->curve, 0) &&
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, peer, peer_len))
      theirs = sshKeyFromParams("EC", bld);
    OSSL_PARAM_BLD_free(bld);
  }
  EVP_PKEY_CTX *ctx = theirs ? EVP_PKEY_CTX_new_from_pkey(NULL, mine, NULL) : NULL;
  size_t len = kex->secret_len;
  int ok = ctx != NULL && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, theirs) == 1 &&
           EVP_PKEY_derive(ctx, out, &len) == 1 && len == kex->secret_len;
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(theirs);
  return ok;
}

/* Runs key exchange 'name' (one of sshKexes) up to the server's signed reply, and checks the signature.  The exchange hash covers the shared secret, so a valid signature proves the
   server completed the exchange.  Returns 1 if it did, 0 if it did not (with the reason in 'why'), and -1 if it can't be
   tried: no host key algorithm in common, or the exchange can't be made here.  On 1, 'host_key' gets the algorithm. */
static int sshProveKex(struct sslCheckOptions *options, const char *name, const char *only_host_key, const char *server_host_keys, char *host_key, size_t host_key_len, char *why, size_t why_len) {
  /* Classical host keys first, so that a key exchange is judged on its own; the post-quantum one is used only when
     the server has nothing else. */
  static const char *const host_keys[] = {"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256",
                                          PQC_SSH_PROVED_HOST_KEY, PQC_SSH_PROVED_HOST_KEY_OLD};
  static const char hello[] = "SSH-2.0-sslscan";
  const struct sshKex *kex = NULL;
  const char *alg = NULL, *fail = "the connection ended before the server's reply";
  struct pqc_ssh *server = calloc(1, sizeof(*server));
  bs *i_c = NULL, *i_s = NULL, *q_c = NULL, *msg = NULL, *hash_input = NULL;
  EVP_PKEY *kem = NULL, *ecdh = NULL;
  /* shared: the ML-KEM secret (32 bytes) then the classical one (up to 48).  k: a hash, or the classical secret as an
     mpint (up to 49 bytes). */
  unsigned char *reply_payload = NULL, *ek = NULL, *point = NULL, cookie[16], shared[32 + 48], k[64], h[EVP_MAX_MD_SIZE];
  char v_s[256] = "", banner[256];
  size_t ek_len = 0, point_len = 0, reply_len = 0, k_len = 0;
  time_t deadline = time(NULL) + 3600; /* Set before connecting. */
  int s = 0, ret = -1;

  for (size_t i = 0; i < sizeof(sshKexes) / sizeof(sshKexes[0]) && kex == NULL; i++)
    if (strcmp(sshKexes[i].name, name) == 0)
      kex = &sshKexes[i];
  if (only_host_key != NULL)
    alg = sshListHas(server_host_keys, only_host_key) ? only_host_key : NULL;
  for (size_t i = 0; i < sizeof(host_keys) / sizeof(host_keys[0]) && alg == NULL && only_host_key == NULL; i++)
    if (sshListHas(server_host_keys, host_keys[i]))
      alg = host_keys[i];
  bs_new(&i_c); bs_new(&i_s); bs_new(&q_c); bs_new(&msg); bs_new(&hash_input);
  if (server == NULL || kex == NULL || alg == NULL || RAND_bytes(cookie, sizeof(cookie)) != 1)
    goto done;
  /* The client's value: for a hybrid, the ML-KEM encapsulation key, then the classical public key (RFC 10042, section
     2.1).  NIST curve points are sent uncompressed. */
  if (strcmp(kex->curve, "X25519") == 0)
    ecdh = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
  else
    ecdh = EVP_PKEY_Q_keygen(NULL, NULL, "EC", kex->curve);
  if (ecdh == NULL || (point_len = EVP_PKEY_get1_encoded_public_key(ecdh, &point)) == 0 ||
      point_len != (strcmp(kex->curve, "X25519") == 0 ? 32 : 1 + 2 * kex->secret_len))
    goto done;
  if (kex->kem != NULL) {
    if ((kem = EVP_PKEY_Q_keygen(NULL, NULL, kex->kem)) == NULL || (ek_len = EVP_PKEY_get1_encoded_public_key(kem, &ek)) != kex->ek_len)
      goto done;
    bs_append_bytes(q_c, ek, ek_len);
  }
  bs_append_bytes(q_c, point, point_len);

  /* Our KEXINIT offers only this key exchange and one host key algorithm, so the server has no choice to make. */
  unsigned char kexinit = 20, zero[5] = {0};
  bs_append_bytes(i_c, &kexinit, 1);
  bs_append_bytes(i_c, cookie, sizeof(cookie));
  const char *lists[] = {kex->name, alg, "aes128-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
    "aes128-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
    "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512",
    "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512", "none", "none", "", ""};
  for (size_t i = 0; i < sizeof(lists) / sizeof(lists[0]); i++)
    sshPutString(i_c, lists[i], strlen(lists[i]));
  bs_append_bytes(i_c, zero, 5); /* first_kex_packet_follows, reserved. */

  ret = 0;
  deadline = time(NULL) + 10;
  char line[sizeof(hello) + 2];
  snprintf(line, sizeof(line), "%s\r\n", hello);
  if ((s = tcpConnect(options)) == 0) {
    fail = "no connection";
    goto done;
  }
  if (send(s, line, strlen(line), 0) != (int)strlen(line) || !sshReadBanner(s, banner, sizeof(banner), deadline, v_s) ||
      !sshReadKexinit(s, server, deadline, i_s) || !sshSendPacket(s, i_c))
    goto done;
  unsigned char init = 30;
  bs_append_bytes(msg, &init, 1);
  sshPutString(msg, bs_get_bytes(q_c), bs_get_len(q_c));
  if (!sshSendPacket(s, msg))
    goto done;

  struct pqc_ssh_kex_reply reply;
  if ((reply_payload = sshReadPacket(s, &reply_len, deadline)) == NULL)
    goto done;
  if (reply_payload[0] == 1) {
    fail = "the server disconnected instead of replying";
    goto done;
  }
  if (!pqc_ssh_parse_kex_reply(reply_payload, reply_len, &reply)) {
    fail = "the server's reply is malformed";
    goto done;
  }
  /* The server's value: for a hybrid, the ML-KEM ciphertext, then the classical public key. */
  const EVP_MD *md = kex->sha384 ? EVP_sha384() : EVP_sha256();
  if (reply.server_value_len < kex->ct_len || !sshPointLength(kex, reply.server_value_len - kex->ct_len)) {
    fail = "the server's key exchange value has the wrong length";
    goto done;
  }

  /* The shared secret K: for a hybrid, HASH of the ML-KEM secret then the classical one, as a string (RFC 10042,
     section 2.4); for a classical exchange, the classical secret as an mpint. */
  unsigned char *classical = shared + (kex->kem != NULL ? 32 : 0);
  if (!sshEcdh(ecdh, kex, reply.server_value + kex->ct_len, reply.server_value_len - kex->ct_len, classical)) {
    fail = "the server's public key is invalid";
    goto done;
  }
  if (kex->kem != NULL) {
    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, kem, NULL);
    size_t ss_len = 32;
    int decapsulated = dctx != NULL && EVP_PKEY_decapsulate_init(dctx, NULL) == 1 &&
                       EVP_PKEY_decapsulate(dctx, shared, &ss_len, reply.server_value, kex->ct_len) == 1 && ss_len == 32;
    EVP_PKEY_CTX_free(dctx);
    unsigned int md_len = 0;
    if (!decapsulated || EVP_Digest(shared, 32 + kex->secret_len, k, &md_len, md, NULL) != 1 || md_len != (unsigned int)EVP_MD_get_size(md)) {
      ret = -1;
      goto done;
    }
    k_len = md_len;
  } else {
    size_t skip = 0;
    while (skip < kex->secret_len - 1 && classical[skip] == 0)
      skip++;
    if (classical[skip] & 0x80)
      k[k_len++] = 0;
    memcpy(k + k_len, classical + skip, kex->secret_len - skip);
    k_len += kex->secret_len - skip;
  }

  /* H = HASH(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K), each as a string (an mpint is a string too). */
  sshPutString(hash_input, hello, strlen(hello));
  sshPutString(hash_input, v_s, strlen(v_s));
  sshPutString(hash_input, bs_get_bytes(i_c), bs_get_len(i_c));
  sshPutString(hash_input, bs_get_bytes(i_s), bs_get_len(i_s));
  sshPutString(hash_input, reply.host_key, reply.host_key_len);
  sshPutString(hash_input, bs_get_bytes(q_c), bs_get_len(q_c));
  sshPutString(hash_input, reply.server_value, reply.server_value_len);
  sshPutString(hash_input, k, k_len);
  unsigned int h_len = 0;
  if (EVP_Digest(bs_get_bytes(hash_input), bs_get_len(hash_input), h, &h_len, md, NULL) != 1) {
    ret = -1;
    goto done;
  }
  if (!sshVerifySignature(alg, reply.host_key, reply.host_key_len, &reply, h, h_len)) {
    fail = "the host key's signature doesn't match the exchange";
    goto done;
  }
  snprintf(host_key, host_key_len, "%s", alg);
  ret = 1;

 done:
  if (ret == 0 && time(NULL) >= deadline)
    ret = -1; /* A slow server is not a failed exchange. */
  if (ret == 0)
    snprintf(why, why_len, "%s", fail);
  if (s != 0)
    CLOSE(s);
  OPENSSL_cleanse(shared, sizeof(shared));
  OPENSSL_cleanse(k, sizeof(k));
  free(reply_payload);
  OPENSSL_free(ek);
  OPENSSL_free(point);
  EVP_PKEY_free(kem);
  EVP_PKEY_free(ecdh);
  bs_free(&i_c); bs_free(&i_s); bs_free(&q_c); bs_free(&msg); bs_free(&hash_input);
  free(server);
  ERR_clear_error();
  return ret;
}

/* Proves each RFC 10042 key exchange the server offers.  One only fails if a classical exchange completes and it still
   doesn't, so that a busy or rate-limited server isn't blamed. */
static void sshProve(struct sslCheckOptions *options, struct pqc_ssh *ssh) {
  static const char *const classical[] = {"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384"};
  char why[128] = "", control_why[128], key[64];
  const char *control_kex = NULL; /* The classical key exchange that completed. */
  int control = -2; /* Not tried yet. */
  for (int i = 0; i < PQC_SSH_PROVED_KEX; i++) {
    const char *name = pqc_ssh_proved_kex[i];
    struct pqc_ssh_proof_result *proof = &ssh->proofs[i];
    if (!sshListHas(ssh->kex, name))
      continue;
    int r = sshProveKex(options, name, NULL, ssh->host_keys, proof->host_key, sizeof(proof->host_key), why, sizeof(why));
    if (r == 0) {
      SLEEPMS(250);
      r = sshProveKex(options, name, NULL, ssh->host_keys, proof->host_key, sizeof(proof->host_key), why, sizeof(why));
    }
    if (r == 0) {
      if (control == -2) {
        control = -1;
        for (size_t j = 0; j < sizeof(classical) / sizeof(classical[0]) && control == -1; j++)
          if (sshListHas(ssh->kex, classical[j]) &&
              (control = sshProveKex(options, classical[j], NULL, ssh->host_keys, key, sizeof(key), control_why, sizeof(control_why))) == 1)
            control_kex = classical[j];
      }
      if (control == 1) { /* A last try, now that the server is known to complete exchanges. */
        r = sshProveKex(options, name, NULL, ssh->host_keys, proof->host_key, sizeof(proof->host_key), why, sizeof(why));
        if (r == 0) {
          proof->result = PQC_SSH_PROOF_FAILED;
          snprintf(proof->error, sizeof(proof->error), "%s", why);
        }
      }
    }
    if (r == 1)
      proof->result = PQC_SSH_PROOF_PROVEN;
    else if (proof->result != PQC_SSH_PROOF_FAILED)
      proof->result = PQC_SSH_PROOF_UNVERIFIED; /* The offer stays a claim. */
  }

  /* The post-quantum host key: a complete key exchange signed by it.  It only fails if the same key exchange completes
     with a classical host key. */
  struct pqc_ssh_proof_result *hk = &ssh->host_key_proof;
  const char *pq_key = pqc_ssh_proved_host_key(ssh->host_keys);
  if (pq_key == NULL)
    return;
  const char *known = NULL; /* A key exchange known to complete, with the host key it used. */
  const char *known_key = NULL;
  for (int i = 0; i < PQC_SSH_PROVED_KEX && known == NULL; i++)
    if (ssh->proofs[i].result == PQC_SSH_PROOF_PROVEN) {
      known = pqc_ssh_proved_kex[i];
      known_key = ssh->proofs[i].host_key;
    }
  if (known == NULL && control == -2) {
    control = -1;
    for (size_t j = 0; j < sizeof(classical) / sizeof(classical[0]) && control == -1; j++)
      if (sshListHas(ssh->kex, classical[j]) &&
          (control = sshProveKex(options, classical[j], NULL, ssh->host_keys, key, sizeof(key), control_why, sizeof(control_why))) == 1)
        control_kex = classical[j];
  }
  if (known == NULL && control == 1) {
    known = control_kex;
    known_key = key;
  }
  if (known == NULL) {
    hk->result = PQC_SSH_PROOF_UNVERIFIED;
    return;
  }
  if (strcmp(known_key, pq_key) == 0) { /* The server only has this host key, and it already signed. */
    hk->result = PQC_SSH_PROOF_PROVEN;
    snprintf(hk->host_key, sizeof(hk->host_key), "%s", pq_key);
    return;
  }
  int r = sshProveKex(options, known, pq_key, ssh->host_keys, hk->host_key, sizeof(hk->host_key), why, sizeof(why));
  if (r == 0) {
    SLEEPMS(250);
    r = sshProveKex(options, known, pq_key, ssh->host_keys, hk->host_key, sizeof(hk->host_key), why, sizeof(why));
  }
  if (r == 1)
    hk->result = PQC_SSH_PROOF_PROVEN;
  else if (r == 0) {
    hk->result = PQC_SSH_PROOF_FAILED;
    snprintf(hk->error, sizeof(hk->error), "%s", why);
  } else
    hk->result = PQC_SSH_PROOF_UNVERIFIED;
}

int testSSH(struct sslCheckOptions *options) {
  struct pqc_ssh *ssh = calloc(1, sizeof(*ssh));
  struct pqc_report *report = calloc(1, sizeof(*report));
  static const char hello[] = "SSH-2.0-sslscan\r\n";
  int s = 0, ok = false;

  if (ssh == NULL || report == NULL) {
    fprintf(stderr, "Failed to allocate memory for the SSH assessment.\n");
    exit(-1);
  }
  printf("Testing SSH server %s%s%s on port %s%d%s\n\n", COL_GREEN, options->host, RESET, COL_GREEN, options->port, RESET);
  if (options->xmlOutput) {
    fprintf(options->xmlOutput, " <sshtest host=\"");
    pqcXmlText(options->xmlOutput, options->host);
    fprintf(options->xmlOutput, "\" port=\"%d\">\n", options->port);
  }

  const time_t deadline = time(NULL) + 15;
  if ((s = tcpConnect(options)) != 0 && send(s, hello, sizeof(hello) - 1, 0) == (int)sizeof(hello) - 1 &&
      sshReadBanner(s, ssh->banner, sizeof(ssh->banner), deadline, NULL))
    ok = sshReadKexinit(s, ssh, deadline, NULL);
  if (s != 0)
    close(s);

  struct json *json = json_add_object(options->json, "ssh");
  if (!ok) {
    /* The banner comes from the server, so it stays out of the error's CDATA section. */
    printf_error("%s:%d did not answer as an SSH server.", options->host, options->port);
    if (ssh->banner[0])
      printf("Server: %s\n", ssh->banner);
    json_add_string(json, "banner", ssh->banner[0] ? ssh->banner : NULL);
    json_add_string(json, "verdict", pqc_verdict_id(PQC_INCONCLUSIVE));
    if (options->xmlOutput) {
      fprintf(options->xmlOutput, "  <ssh verdict=\"%s\"", pqc_verdict_id(PQC_INCONCLUSIVE));
      if (ssh->banner[0]) {
        fprintf(options->xmlOutput, " banner=\"");
        pqcXmlText(options->xmlOutput, ssh->banner);
        fprintf(options->xmlOutput, "\"");
      }
      fprintf(options->xmlOutput, " />\n </sshtest>\n");
    }
    if (options->gate != NULL && (options->gate->unreachable || (options->gate->verdicts & (1u << PQC_INCONCLUSIVE))))
      gateFailed(options, "no SSH answer");
    FREE(ssh);
    FREE(report);
    return false;
  }

  sshProve(options, ssh);
  pqc_ssh_assess(ssh, report);
  printf("  %sSSH Post-Quantum Readiness:%s\n", COL_BLUE, RESET);
  printf("Server: %s\n", ssh->banner);
  if (options->xmlOutput) {
    fprintf(options->xmlOutput, "  <ssh verdict=\"%s\" banner=\"", pqc_verdict_id(report->verdict));
    pqcXmlText(options->xmlOutput, ssh->banner);
    fprintf(options->xmlOutput, "\">\n");
  }
  json_add_string(json, "banner", ssh->banner);
  json_add_string(json, "verdict", pqc_verdict_id(report->verdict));
  sshPrintList(options, json, "Key exchange", "key_exchange", "ssh-kex", ssh->kex, pqc_ssh_kex_kind_id);
  for (int i = 0; i < PQC_SSH_PROVED_KEX; i++) {
    static const char *const results[] = {"untested", "proven", "failed", "unverified"};
    const struct pqc_ssh_proof_result *proof = &ssh->proofs[i];
    const char *name = pqc_ssh_proved_kex[i];
    if (!sshListHas(ssh->kex, name))
      continue;
    struct json *item = json_add_item(json, "kex_proofs");
    json_add_string(item, "kex", name);
    json_add_string(item, "result", results[proof->result]);
    json_add_string(item, "host_key", proof->host_key[0] ? proof->host_key : NULL);
    json_add_string(item, "error", proof->error[0] ? proof->error : NULL);
    printf_xml("   <ssh-kex-proof kex=\"%s\" result=\"%s\"", name, results[proof->result]);
    if (proof->host_key[0]) {
      printf_xml(" host-key=\"%s\"", proof->host_key);
    }
    if (proof->error[0] && options->xmlOutput) {
      fprintf(options->xmlOutput, " error=\"");
      pqcXmlText(options->xmlOutput, proof->error);
      fprintf(options->xmlOutput, "\"");
    }
    printf_xml(" />\n");
    if (proof->result == PQC_SSH_PROOF_PROVEN) {
      printf("  %s%s%s completes: the %s host key signed the exchange\n", COL_GREEN, name, RESET, proof->host_key);
    } else if (proof->result == PQC_SSH_PROOF_FAILED) {
      printf("  %s%s%s is offered, but doesn't complete: %s\n", COL_RED, name, RESET, proof->error);
    } else {
      printf("  %s could not be tested with a complete exchange\n", name);
    }
  }
  sshPrintList(options, json, "Host keys", "host_keys", "ssh-host-key", ssh->host_keys, pqc_ssh_host_key_kind_id);
  const char *pq_key = pqc_ssh_proved_host_key(ssh->host_keys);
  if (pq_key != NULL) {
    static const char *const results[] = {"untested", "proven", "failed", "unverified"};
    const struct pqc_ssh_proof_result *hk = &ssh->host_key_proof;
    struct json *proof = json_add_object(json, "host_key_proof");
    json_add_string(proof, "host_key", pq_key);
    json_add_string(proof, "result", results[hk->result]);
    json_add_string(proof, "error", hk->error[0] ? hk->error : NULL);
    printf_xml("   <ssh-host-key-proof host-key=\"%s\" result=\"%s\"", pq_key, results[hk->result]);
    if (hk->error[0] && options->xmlOutput) {
      fprintf(options->xmlOutput, " error=\"");
      pqcXmlText(options->xmlOutput, hk->error);
      fprintf(options->xmlOutput, "\"");
    }
    printf_xml(" />\n");
    if (hk->result == PQC_SSH_PROOF_PROVEN) {
      printf("  %s%s%s signed a complete key exchange\n", COL_GREEN, pq_key, RESET);
    } else if (hk->result == PQC_SSH_PROOF_FAILED) {
      printf("  %s%s%s is offered, but its signature doesn't verify: %s\n", COL_RED, pq_key, RESET, hk->error);
    } else {
      printf("  %s could not be tested with a complete key exchange\n", pq_key);
    }
  }
  sshPrintList(options, json, "Ciphers", "ciphers", "ssh-cipher", ssh->ciphers, NULL);
  sshPrintList(options, json, "MACs", "macs", "ssh-mac", ssh->macs, NULL);
  pqcPrintFindings(options, json, report);

  static const char *summaries[] = {
    "Inconclusive", "Not ready: no post-quantum key exchange", "Action required",
    "Key exchange is post-quantum; host keys are still classical", "Post-quantum key exchange and host keys"};
  const char *color = report->verdict == PQC_NOT_READY ? COL_RED : COL_GREEN;
  printf("\nVerdict: %s%s%s\n\n", color, summaries[report->verdict], RESET);
  json_add_string(json, "summary", summaries[report->verdict]);
  printf_xml("  </ssh>\n </sshtest>\n");

  if (options->gate != NULL) {
    struct pqc_gate gate = *options->gate;
    char why[1024];
    gate.n_profiles = 0; /* Guidance ids are about TLS. */
    if (pqc_gate_check(&gate, report, why, sizeof(why)))
      gateFailed(options, why);
  }
  FREE(ssh);
  FREE(report);
  return true;
}

/* IKEv2 (RFC 7296).  Appends the public value for a key exchange method, in its IKEv2 encoding.  Returns false if it can't be made.
   With 'keep', the key is kept there for the shared secret; the caller frees it. */
static int ikeAppendKeyData(bs *out, uint16_t method, EVP_PKEY **keep) {
  const char *curve = NULL, *modp = NULL;
  int mlkem = 0;
  switch (method) {
    case 14: modp = "modp_2048"; break;
    case 15: modp = "modp_3072"; break;
    case 16: modp = "modp_4096"; break;
    case 19: curve = "P-256"; break;
    case 20: curve = "P-384"; break;
    case 21: curve = "P-521"; break;
    case 31: curve = "X25519"; break;
    case 32: curve = "X448"; break;
    case IKE_KE_MLKEM512: mlkem = 512; break;
    case IKE_KE_MLKEM768: mlkem = 768; break;
    case IKE_KE_MLKEM1024: mlkem = 1024; break;
    default: return false;
  }
  if (mlkem && keep == NULL)
    return bs_append_mlkem(mlkem, out);

  EVP_PKEY *pkey = NULL;
  if (mlkem) {
    char name[16];
    snprintf(name, sizeof(name), "ML-KEM-%d", mlkem);
    pkey = EVP_PKEY_Q_keygen(NULL, NULL, name);
  } else if (modp != NULL) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_group_name(ctx, modp) <= 0 || EVP_PKEY_generate(ctx, &pkey) <= 0)
      pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
  } else
    pkey = curve[0] == 'X' ? EVP_PKEY_Q_keygen(NULL, NULL, curve) : EVP_EC_gen(curve);

  unsigned char *pub = NULL;
  size_t len = pkey ? EVP_PKEY_get1_encoded_public_key(pkey, &pub) : 0;
  if (len == 0 || keep == NULL)
    EVP_PKEY_free(pkey);
  else
    *keep = pkey;
  if (len == 0)
    return false;
  /* NIST curves are x | y, without the 0x04 that marks an uncompressed point (RFC 5903). */
  int skip = (curve != NULL && curve[0] == 'P' && pub[0] == 0x04) ? 1 : 0;
  bs_append_bytes(out, pub + skip, len - skip);
  OPENSSL_free(pub);
  return true;
}

/* Appends a generic payload header and body.  'next' is the type of the payload after this one. */
static void ikeAppendPayload(bs *out, int next, bs *body) {
  bs_append_bytes(out, (unsigned char []) {(unsigned char)next, 0}, 2);
  bs_append_ushort(out, 4 + bs_get_len(body));
  bs_append_bs(out, body);
}

static void ikeAppendTransform(bs *out, int last, int type, uint16_t id, int key_bits) {
  bs_append_bytes(out, (unsigned char []) {last ? 0 : 3, 0}, 2);
  bs_append_ushort(out, key_bits ? 12 : 8);
  bs_append_bytes(out, (unsigned char []) {(unsigned char)type, 0}, 2);
  bs_append_ushort(out, id);
  if (key_bits) {
    bs_append_ushort(out, 0x800e); /* Key Length, type/value */
    bs_append_ushort(out, key_bits);
  }
}

/* One IKE proposal.  AEAD ciphers have no integrity transform, so they need a proposal of their own (RFC 7296, section 3.3). */
static void ikeAppendProposal(bs *out, int number, int last, int aead, int addke) {
  static const uint16_t prfs[] = {6, 5, 7};
  static const uint16_t integs[] = {13, 12, 14};
  static const uint16_t kes[] = {31, 19, 20, 21, 14, 15, 16, 32, IKE_KE_MLKEM768, IKE_KE_MLKEM1024, IKE_KE_MLKEM512};
  static const uint16_t addkes[] = {IKE_KE_MLKEM768, IKE_KE_MLKEM1024, IKE_KE_MLKEM512, 0};
  bs *t = NULL;
  int n = 0;
  const int total = 2 + 3 + (aead ? 0 : 3) + 11 + (addke ? 4 : 0);

  bs_new_size(&t, 512);
  ikeAppendTransform(t, ++n == total, 1, aead ? 20 : 12, 256); /* AES-GCM-16 or AES-CBC */
  ikeAppendTransform(t, ++n == total, 1, aead ? 20 : 12, 128);
  for (int i = 0; i < 3; i++)
    ikeAppendTransform(t, ++n == total, 2, prfs[i], 0);
  for (int i = 0; !aead && i < 3; i++)
    ikeAppendTransform(t, ++n == total, 3, integs[i], 0);
  for (int i = 0; i < 11; i++)
    ikeAppendTransform(t, ++n == total, 4, kes[i], 0);
  for (int i = 0; addke && i < 4; i++)
    ikeAppendTransform(t, ++n == total, 6, addkes[i], 0); /* ADDKE1, RFC 9370 */

  bs_append_bytes(out, (unsigned char []) {last ? 0 : 2, 0}, 2);
  bs_append_ushort(out, 8 + bs_get_len(t));
  bs_append_bytes(out, (unsigned char []) {(unsigned char)number, 1 /* IKE */, 0 /* no SPI */, (unsigned char)total}, 4);
  bs_append_bs(out, t);
  bs_free(&t);
}

/* The one proposal of the transforms a responder chose, to run an exchange with them again. */
static void ikeAppendChosen(bs *out, const struct pqc_ike_reply *c) {
  bs *t = NULL;
  int n = 0, total = 3 + (c->integ != 0);
  for (int i = 0; i < IKE_ADDKE_MAX; i++)
    total += c->addke[i] != 0;

  bs_new_size(&t, 256);
  ikeAppendTransform(t, ++n == total, 1, c->encr, c->encr_bits);
  ikeAppendTransform(t, ++n == total, 2, c->prf, 0);
  if (c->integ)
    ikeAppendTransform(t, ++n == total, 3, c->integ, 0);
  ikeAppendTransform(t, ++n == total, 4, c->ke, 0);
  for (int i = 0; i < IKE_ADDKE_MAX; i++)
    if (c->addke[i])
      ikeAppendTransform(t, ++n == total, 6 + i, c->addke[i], 0);
  bs_append_bytes(out, (unsigned char []) {0, 0}, 2);
  bs_append_ushort(out, 8 + bs_get_len(t));
  bs_append_bytes(out, (unsigned char []) {1, 1 /* IKE */, 0 /* no SPI */, (unsigned char)total}, 4);
  bs_append_bs(out, t);
  bs_free(&t);
}

static void ikeAppendNotify(bs *body, uint16_t type, const unsigned char *data, size_t len) {
  bs_append_bytes(body, (unsigned char []) {0, 0}, 2); /* No protocol, no SPI. */
  bs_append_ushort(body, type);
  if (len)
    bs_append_bytes(body, (unsigned char *)data, len);
}

/* Builds an IKE_SA_INIT request.  Returns NULL if the key share for 'method' can't be made.  With 'chosen', it offers only
   that proposal, keeps the private key in '*key' and the nonce in 'nonce' (32 bytes), and doesn't offer fragmentation. */
static bs *ikeMakeRequest(const unsigned char spi[8], uint16_t method, const struct pqc_ike_reply *cookie,
                          const struct pqc_ike_reply *chosen, EVP_PKEY **key, unsigned char *nonce_out) {
  bs *msg = NULL, *body = NULL;
  int first = 33; /* SA */

  bs_new_size(&msg, 4096);
  bs_append_bytes(msg, (unsigned char *)spi, 8);
  bs_append_bytes(msg, (unsigned char []) {0, 0, 0, 0, 0, 0, 0, 0}, 8);
  if (cookie != NULL && cookie->cookie_len)
    first = 41;
  /* Next payload, version 2.0, IKE_SA_INIT, initiator; message ID 0; the length is set at the end. */
  bs_append_bytes(msg, (unsigned char []) {(unsigned char)first, 0x20, 34, 0x08, 0, 0, 0, 0, 0, 0, 0, 0}, 12);

  if (first == 41) {
    bs_new(&body);
    ikeAppendNotify(body, IKE_NOTIFY_COOKIE, cookie->cookie, cookie->cookie_len);
    ikeAppendPayload(msg, 33, body);
    bs_free(&body);
  }

  bs_new_size(&body, 2048);
  if (chosen != NULL)
    ikeAppendChosen(body, chosen);
  else {
    ikeAppendProposal(body, 1, false, true, true);
    ikeAppendProposal(body, 2, false, false, true);
    ikeAppendProposal(body, 3, false, true, false);
    ikeAppendProposal(body, 4, true, false, false);
  }
  ikeAppendPayload(msg, 34, body); /* Then KE */
  bs_free(&body);

  bs_new_size(&body, 2048);
  bs_append_ushort(body, method);
  bs_append_ushort(body, 0);
  if (!ikeAppendKeyData(body, method, chosen != NULL ? key : NULL)) {
    bs_free(&body);
    bs_free(&msg);
    return NULL;
  }
  ikeAppendPayload(msg, 40, body); /* Then Nonce */
  bs_free(&body);

  unsigned char nonce[32];
  if (RAND_bytes(nonce, sizeof(nonce)) != 1) {
    bs_free(&msg);
    if (key != NULL) {
      EVP_PKEY_free(*key);
      *key = NULL;
    }
    return NULL;
  }
  if (nonce_out != NULL)
    memcpy(nonce_out, nonce, sizeof(nonce));
  bs_new(&body);
  bs_append_bytes(body, nonce, sizeof(nonce));
  ikeAppendPayload(msg, 41, body);
  bs_free(&body);

  bs_new(&body);
  ikeAppendNotify(body, IKE_NOTIFY_INTERMEDIATE_EXCHANGE_SUPPORTED, NULL, 0);
  ikeAppendPayload(msg, chosen != NULL ? 0 : 41, body);
  bs_free(&body);

  /* Not when proving: responses must come whole, as this code doesn't reassemble fragments. */
  if (chosen == NULL) {
    bs_new(&body);
    ikeAppendNotify(body, 16430 /* IKEV2_FRAGMENTATION_SUPPORTED, RFC 7383 */, NULL, 0);
    ikeAppendPayload(msg, 0, body);
    bs_free(&body);
  }

  size_t len = bs_get_len(msg);
  for (int i = 0; i < 4; i++)
    bs_set_byte(msg, 24 + i, (unsigned char)(len >> (24 - 8 * i)));
  return msg;
}

/* A UDP socket connected to the responder, with a 3 second receive timeout, or -1. */
static int ikeSocket(struct sslCheckOptions *options) {
  int family = options->h_addrtype;
  int s = socket(family, SOCK_DGRAM, 0);
  if (s < 0)
    return -1;
#ifdef _WIN32
  DWORD timeout = 3000;
#else
  struct timeval timeout = {3, 0};
#endif
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout));
  if (family == AF_INET6 ? connect(s, (struct sockaddr *)&options->serverAddress6, sizeof(options->serverAddress6)) != 0
                         : connect(s, (struct sockaddr *)&options->serverAddress, sizeof(options->serverAddress)) != 0) {
    close(s);
    return -1;
  }
  return s;
}

struct ikeKeys;
static long ikeOpen(const struct ikeKeys *k, const unsigned char *m, size_t len, size_t sk_pos, unsigned char *out, size_t out_size);

/* What a response must be.  With 'reply', an IKE_SA_INIT response, parsed into it.  Otherwise a protected response that
   decrypts with 'keys' (or with 'old', the keys from before the last key exchange, which sets 'old_keys'); its payloads go
   to 'plain' and their length to 'plain_len', and 'first' is the type of the first one.  Anything that doesn't decrypt is
   ignored, as RFC 7296 section 2.21 asks: unauthenticated datagrams can't end the exchange. */
struct ikeWant {
  const unsigned char *spi_i, *spi_r;
  int exchange;
  uint32_t message_id;
  struct pqc_ike_reply *reply;
  const struct ikeKeys *keys, *old;
  unsigned char *plain;
  size_t plain_size;
  long plain_len;
  int first, old_keys;
};

/* Sends 'request' up to three times, and returns the length of the first datagram in 'buf' that is the response 'want'
   describes, or 0.  Anything else that arrives is ignored. */
static size_t ikeSendReceive(int s, const bs *request, unsigned char *buf, size_t size, struct ikeWant *want) {
  for (int attempt = 0; attempt < 3; attempt++) {
    if (send(s, (const char *)bs_get_bytes((bs *)request), bs_get_len((bs *)request), 0) <= 0)
      return 0;
    const time_t deadline = time(NULL) + 3;
    while (time(NULL) <= deadline) {
      int n = (int)recv(s, (char *)buf, size, 0);
      if (n <= 0)
        break;
      if (want->reply != NULL) {
        if (pqc_ike_parse_response(buf, (size_t)n, want->spi_i, want->reply))
          return (size_t)n;
        continue;
      }
      size_t sk_pos = 0;
      if (!pqc_ike_find_encrypted(buf, (size_t)n, want->spi_i, want->spi_r, want->exchange, want->message_id, &sk_pos))
        continue;
      /* The IKE length, which pqc_ike_find_encrypted checked: bytes after it are not part of the message. */
      size_t end = (size_t)buf[24] << 24 | (size_t)buf[25] << 16 | (size_t)buf[26] << 8 | buf[27];
      want->first = buf[sk_pos];
      if ((want->plain_len = ikeOpen(want->keys, buf, end, sk_pos, want->plain, want->plain_size)) >= 0)
        return end;
      if (want->old != NULL && (want->plain_len = ikeOpen(want->old, buf, end, sk_pos, want->plain, want->plain_size)) >= 0) {
        want->old_keys = 1;
        return end;
      }
    }
  }
  return 0;
}

/* Sends a request and waits for the response with the same SPI.  Returns 1 with 'reply' filled in, or 0 if nothing usable came. */
static int ikeExchange(struct sslCheckOptions *options, const bs *request, const unsigned char spi[8], struct pqc_ike_reply *out) {
  static unsigned char buf[65536];
  static struct pqc_ike_reply reply;
  struct ikeWant want = {spi, NULL, 34, 0, &reply, NULL, NULL, NULL, 0, 0, 0, 0};
  int s = ikeSocket(options);
  if (s < 0)
    return false;
  size_t n = ikeSendReceive(s, request, buf, sizeof(buf), &want);
  close(s);
  if (n)
    *out = reply;
  return n != 0;
}

/* The keys of an IKE SA (RFC 7296 section 2.14), for the transforms sslscan offers. */
struct ikeKeys {
  const char *prf_md, *integ_md;
  char cipher[16];
  size_t prf_len, integ_key_len, icv_len, enc_key_len; /* enc_key_len includes the 4 byte salt of AES-GCM (RFC 5282). */
  int aead;
  unsigned char d[64], ai[64], ar[64], ei[36], er[36];
};

static int ikeKeysInit(struct ikeKeys *k, const struct pqc_ike_reply *c) {
  memset(k, 0, sizeof(*k));
  switch (c->prf) {
    case 5: k->prf_md = "SHA256"; k->prf_len = 32; break;
    case 6: k->prf_md = "SHA384"; k->prf_len = 48; break;
    case 7: k->prf_md = "SHA512"; k->prf_len = 64; break;
    default: return false;
  }
  if (c->encr_bits != 128 && c->encr_bits != 192 && c->encr_bits != 256)
    return false;
  k->aead = c->encr == 20;
  if (c->encr != 12 && c->encr != 20)
    return false;
  snprintf(k->cipher, sizeof(k->cipher), "AES-%u-%s", c->encr_bits, k->aead ? "GCM" : "CBC");
  k->enc_key_len = c->encr_bits / 8 + (k->aead ? 4 : 0);
  if (k->aead)
    return c->integ == 0;
  switch (c->integ) {
    case 12: k->integ_md = "SHA256"; k->integ_key_len = 32; k->icv_len = 16; break;
    case 13: k->integ_md = "SHA384"; k->integ_key_len = 48; k->icv_len = 24; break;
    case 14: k->integ_md = "SHA512"; k->integ_key_len = 64; k->icv_len = 32; break;
    default: return false;
  }
  return true;
}

static int ikeHmac(const char *md, const unsigned char *key, size_t key_len, const unsigned char *data, size_t len, unsigned char out[64]) {
  size_t out_len = 0;
  return EVP_Q_mac(NULL, "HMAC", NULL, md, NULL, key, key_len, data, len, out, 64, &out_len) != NULL;
}

/* SKEYSEED = prf(key, data), then the keys are the start of prf+(SKEYSEED, Ni | Nr | SPIi | SPIr) (RFC 7296 section 2.14;
   RFC 9370 section 2.2.2 for each additional key exchange).  'key' may be k->d. */
static int ikeDeriveKeys(struct ikeKeys *k, const unsigned char *key, size_t key_len, const unsigned char *data, size_t data_len,
                         const unsigned char *seed, size_t seed_len) {
  unsigned char skeyseed[64], keys[64 * 5 + 64], t[64 + 2 * IKE_NONCE_MAX + 16 + 1];
  size_t need = k->prf_len + 2 * k->integ_key_len + 2 * k->enc_key_len, have = 0, t_len = 0;
  int ok = seed_len <= 2 * IKE_NONCE_MAX + 16 && ikeHmac(k->prf_md, key, key_len, data, data_len, skeyseed);
  /* T1 = prf(K, S | 0x01), Tn = prf(K, Tn-1 | S | n) */
  for (unsigned char n = 1; ok && have < need; n++) {
    memcpy(t + t_len, seed, seed_len);
    t[t_len + seed_len] = n;
    ok = ikeHmac(k->prf_md, skeyseed, k->prf_len, t, t_len + seed_len + 1, keys + have);
    memcpy(t, keys + have, k->prf_len);
    t_len = k->prf_len;
    have += k->prf_len;
  }
  if (ok) {
    unsigned char *p = keys;
    memcpy(k->d, p, k->prf_len); p += k->prf_len;
    memcpy(k->ai, p, k->integ_key_len); p += k->integ_key_len;
    memcpy(k->ar, p, k->integ_key_len); p += k->integ_key_len;
    memcpy(k->ei, p, k->enc_key_len); p += k->enc_key_len;
    memcpy(k->er, p, k->enc_key_len);
  }
  OPENSSL_cleanse(skeyseed, sizeof(skeyseed));
  OPENSSL_cleanse(keys, sizeof(keys));
  OPENSSL_cleanse(t, sizeof(t));
  return ok;
}

/* AES-CBC or AES-GCM of 'len' bytes, without padding.  'iv' is 16 bytes for CBC and the 12 byte nonce for GCM. */
static int ikeCipher(const struct ikeKeys *k, int encrypt, const unsigned char *key, const unsigned char *iv, const unsigned char *aad, size_t aad_len,
                     const unsigned char *in, size_t len, unsigned char *out, unsigned char tag[16]) {
  EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, k->cipher, NULL);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int n = 0, ok = cipher != NULL && ctx != NULL && EVP_CipherInit_ex2(ctx, cipher, key, iv, encrypt, NULL) == 1 && EVP_CIPHER_CTX_set_padding(ctx, 0) == 1;
  if (ok && k->aead) {
    ok = (aad_len == 0 || EVP_CipherUpdate(ctx, NULL, &n, aad, (int)aad_len) == 1) &&
         (encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1);
  }
  ok = ok && EVP_CipherUpdate(ctx, out, &n, in, (int)len) == 1 && (size_t)n == len && EVP_CipherFinal_ex(ctx, out + n, &n) == 1 && n == 0;
  if (ok && k->aead && encrypt)
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
  EVP_CIPHER_CTX_free(ctx);
  EVP_CIPHER_free(cipher);
  return ok;
}

/* Builds a request from the initiator, with the payloads 'inner' (starting with type 'first') in an Encrypted payload
   (RFC 7296 section 3.14; RFC 5282 for AES-GCM).  Returns NULL on failure. */
static bs *ikeSeal(const struct ikeKeys *k, const unsigned char spi_i[8], const unsigned char spi_r[8], int exchange, uint32_t message_id,
                   int first, const bs *inner) {
  size_t in_len = bs_get_len((bs *)inner);
  size_t pad = k->aead ? 0 : (16 - (in_len + 1) % 16) % 16;
  size_t pt_len = in_len + pad + 1, iv_len = k->aead ? 8 : 16, icv_len = k->aead ? 16 : k->icv_len;
  size_t total = 28 + 4 + iv_len + pt_len + icv_len;
  unsigned char *m = calloc(1, total), *pt = calloc(1, pt_len);
  bs *out = NULL;
  if (m == NULL || pt == NULL)
    goto done;

  memcpy(m, spi_i, 8);
  memcpy(m + 8, spi_r, 8);
  m[16] = 46; /* SK */
  m[17] = 0x20;
  m[18] = (unsigned char)exchange;
  m[19] = 0x08; /* Initiator, request */
  for (int i = 0; i < 4; i++) {
    m[20 + i] = (unsigned char)(message_id >> (24 - 8 * i));
    m[24 + i] = (unsigned char)(total >> (24 - 8 * i));
  }
  m[28] = (unsigned char)first;
  m[30] = (unsigned char)((total - 28) >> 8);
  m[31] = (unsigned char)(total - 28);
  unsigned char *iv = m + 32, *ct = iv + iv_len, *icv = ct + pt_len;
  if (RAND_bytes(iv, (int)iv_len) != 1)
    goto done;
  memcpy(pt, bs_get_bytes((bs *)inner), in_len);
  pt[pt_len - 1] = (unsigned char)pad; /* The padding bytes are zeros. */

  if (k->aead) {
    unsigned char nonce[12];
    memcpy(nonce, k->ei + k->enc_key_len - 4, 4); /* Salt, then the IV. */
    memcpy(nonce + 4, iv, 8);
    int sealed = ikeCipher(k, 1, k->ei, nonce, m, 32, pt, pt_len, ct, icv);
    OPENSSL_cleanse(nonce, sizeof(nonce));
    if (!sealed)
      goto done;
  } else {
    unsigned char mac[64];
    if (!ikeCipher(k, 1, k->ei, iv, NULL, 0, pt, pt_len, ct, NULL) || !ikeHmac(k->integ_md, k->ai, k->integ_key_len, m, total - icv_len, mac))
      goto done;
    memcpy(icv, mac, icv_len);
  }
  bs_new_size(&out, total);
  bs_append_bytes(out, m, total);
 done:
  if (pt != NULL)
    OPENSSL_cleanse(pt, pt_len);
  free(pt);
  free(m);
  return out;
}

/* Checks and decrypts the Encrypted payload of a response, at 'sk_pos', with the responder's keys.  Returns the length of
   the decrypted payloads in 'out' (padding removed), or -1 if the response is not protected with these keys. */
static long ikeOpen(const struct ikeKeys *k, const unsigned char *m, size_t len, size_t sk_pos, unsigned char *out, size_t out_size) {
  const unsigned char *body = m + sk_pos + 4;
  size_t body_len = len - sk_pos - 4, iv_len = k->aead ? 8 : 16, icv_len = k->aead ? 16 : k->icv_len;
  if (body_len < iv_len + 1 + icv_len)
    return -1;
  size_t ct_len = body_len - iv_len - icv_len;
  if (ct_len > out_size || (!k->aead && ct_len % 16 != 0))
    return -1;
  unsigned char tag[16];
  int ok;
  if (k->aead) {
    unsigned char nonce[12];
    memcpy(nonce, k->er + k->enc_key_len - 4, 4);
    memcpy(nonce + 4, body, 8);
    memcpy(tag, body + body_len - 16, 16);
    ok = ikeCipher(k, 0, k->er, nonce, m, sk_pos + 4, body + iv_len, ct_len, out, tag);
    OPENSSL_cleanse(nonce, sizeof(nonce));
  } else {
    unsigned char mac[64];
    ok = ikeHmac(k->integ_md, k->ar, k->integ_key_len, m, len - icv_len, mac) && CRYPTO_memcmp(mac, m + len - icv_len, icv_len) == 0 &&
         ikeCipher(k, 0, k->er, body, NULL, 0, body + iv_len, ct_len, out, NULL);
  }
  if (!ok || (size_t)out[ct_len - 1] + 1 > ct_len)
    return -1;
  return (long)(ct_len - 1 - out[ct_len - 1]);
}

/* The shared secret of our key 'ours' and the responder's value: a Diffie-Hellman result, or the ML-KEM shared secret of
   the responder's ciphertext.  Returns its length, or 0. */
static size_t ikeSharedSecret(EVP_PKEY *ours, uint16_t method, const unsigned char *peer, size_t peer_len, unsigned char *out, size_t out_size) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, ours, NULL);
  EVP_PKEY *theirs = NULL;
  size_t len = out_size;
  int ok = ctx != NULL;

  if (method == IKE_KE_MLKEM512 || method == IKE_KE_MLKEM768 || method == IKE_KE_MLKEM1024) {
    ok = ok && EVP_PKEY_decapsulate_init(ctx, NULL) == 1 && EVP_PKEY_decapsulate(ctx, out, &len, peer, peer_len) == 1;
  } else {
    if (method == 31 || method == 32)
      theirs = EVP_PKEY_new_raw_public_key_ex(NULL, method == 31 ? "X25519" : "X448", NULL, peer, peer_len);
    else if (method == 19 || method == 20 || method == 21) {
      unsigned char point[1 + 2 * 66];
      if (peer_len <= sizeof(point) - 1 && (theirs = EVP_PKEY_new()) != NULL) {
        point[0] = 0x04; /* RFC 5903 sends x | y, without the uncompressed point marker. */
        memcpy(point + 1, peer, peer_len);
        if (EVP_PKEY_copy_parameters(theirs, ours) != 1 || EVP_PKEY_set1_encoded_public_key(theirs, point, peer_len + 1) != 1) {
          EVP_PKEY_free(theirs);
          theirs = NULL;
        }
      }
    } else if ((theirs = EVP_PKEY_new()) != NULL &&
               (EVP_PKEY_copy_parameters(theirs, ours) != 1 || EVP_PKEY_set1_encoded_public_key(theirs, peer, peer_len) != 1)) {
      EVP_PKEY_free(theirs);
      theirs = NULL;
    }
    ok = ok && theirs != NULL && EVP_PKEY_derive_init(ctx) == 1 && (method < 14 || method > 16 || EVP_PKEY_CTX_set_dh_pad(ctx, 1) == 1) &&
         EVP_PKEY_derive_set_peer(ctx, theirs) == 1 && EVP_PKEY_derive(ctx, NULL, &len) == 1 && len <= out_size && EVP_PKEY_derive(ctx, out, &len) == 1;
  }
  EVP_PKEY_free(theirs);
  EVP_PKEY_CTX_free(ctx);
  return ok ? len : 0;
}

/* With --ike-prove: runs the exchanges up to IKE_AUTH again with the proposal the responder chose, and checks that its
   IKE_AUTH response is protected with keys that include the ML-KEM shared secret.  The IKE_AUTH request has a made-up
   identity and an AUTH value that can't be right, so nothing is ever authenticated, and the gateway logs a failed attempt.
   Returns an enum pqc_ssh_proof value; 'why' says what went wrong, and 'notify' gets the response's first notification. */
static int ikeProve(struct sslCheckOptions *options, const struct pqc_ike_reply *chosen, char *why, size_t why_len, int *notify) {
  static unsigned char buf[65536], plain[65536];
  static struct pqc_ike_reply reply;
  unsigned char spi[8], ni[32], secret[1024], seed[32 + IKE_NONCE_MAX + 16];
  unsigned char *key0 = NULL;
  struct ikeKeys k, before;
  EVP_PKEY *key = NULL;
  bs *request = NULL, *inner = NULL;
  size_t n = 0, secret_len = 0, seed_len = 0;
  uint16_t mlkem = 0;
  int result = PQC_SSH_PROOF_UNVERIFIED, s = -1;
  uint32_t id = 1;

  *notify = 0;
  why[0] = '\0';
  memset(&before, 0, sizeof(before));
  for (int i = 1; i < IKE_ADDKE_MAX; i++)
    if (chosen->addke[i]) {
      snprintf(why, why_len, "sslscan only runs one additional key exchange");
      return PQC_SSH_PROOF_UNVERIFIED;
    }
  if (!ikeKeysInit(&k, chosen) || RAND_bytes(spi, sizeof(spi)) != 1 || (s = ikeSocket(options)) < 0) {
    snprintf(why, why_len, "could not start an exchange with the chosen proposal");
    return PQC_SSH_PROOF_UNVERIFIED;
  }

  /* IKE_SA_INIT, with a cookie if the responder asks for one. */
  struct pqc_ike_reply cookie;
  memset(&cookie, 0, sizeof(cookie));
  for (int round = 0; round < 2; round++) {
    EVP_PKEY_free(key);
    key = NULL;
    request = ikeMakeRequest(spi, chosen->ke, &cookie, chosen, &key, ni);
    struct ikeWant want = {spi, NULL, 34, 0, &reply, NULL, NULL, NULL, 0, 0, 0, 0};
    n = request != NULL && key != NULL ? ikeSendReceive(s, request, buf, sizeof(buf), &want) : 0;
    bs_free(&request);
    if (n && !reply.has_sa && reply.cookie_len && round == 0)
      cookie = reply;
    else
      break;
  }
  if (!n || !reply.has_sa) {
    snprintf(why, why_len, "the responder did not accept its own choice again%s", n ? "" : ": no answer");
    goto done;
  }
  if (reply.encr != chosen->encr || reply.encr_bits != chosen->encr_bits || reply.prf != chosen->prf || reply.integ != chosen->integ ||
      reply.ke != chosen->ke || memcmp(reply.addke, chosen->addke, sizeof(reply.addke)) != 0 || reply.ke_group != chosen->ke || reply.nonce_len == 0) {
    snprintf(why, why_len, "the responder chose differently the second time");
    goto done;
  }

  /* SKEYSEED = prf(Ni | Nr, g^ir) */
  memcpy(seed, ni, 32);
  memcpy(seed + 32, reply.nonce, reply.nonce_len);
  memcpy(seed + 32 + reply.nonce_len, spi, 8);
  memcpy(seed + 40 + reply.nonce_len, reply.spi_r, 8);
  seed_len = 48 + reply.nonce_len;
  secret_len = ikeSharedSecret(key, chosen->ke, reply.ke_data, reply.ke_data_len, secret, sizeof(secret));
  if (secret_len == 0) {
    snprintf(why, why_len, "the responder's %s value is not valid", pqc_ike_transform_name(4, chosen->ke));
    result = (chosen->ke >= IKE_KE_MLKEM512 && chosen->ke <= IKE_KE_MLKEM1024) ? PQC_SSH_PROOF_FAILED : PQC_SSH_PROOF_UNVERIFIED;
    goto done;
  }
  if ((key0 = malloc(32 + reply.nonce_len)) == NULL)
    goto done;
  memcpy(key0, seed, 32 + reply.nonce_len);
  if (!ikeDeriveKeys(&k, key0, 32 + reply.nonce_len, secret, secret_len, seed, seed_len))
    goto done;
  if (chosen->ke >= IKE_KE_MLKEM512 && chosen->ke <= IKE_KE_MLKEM1024)
    mlkem = chosen->ke;
  before = k;

  /* IKE_INTERMEDIATE: the additional key exchange, protected with the keys so far (RFC 9242, RFC 9370). */
  if (chosen->addke[0]) {
    EVP_PKEY_free(key);
    key = NULL;
    bs_new_size(&inner, 2048);
    bs_append_bytes(inner, (unsigned char []) {0, 0, 0, 0}, 4);
    bs_append_ushort(inner, chosen->addke[0]);
    bs_append_ushort(inner, 0);
    if (!ikeAppendKeyData(inner, chosen->addke[0], &key)) {
      snprintf(why, why_len, "could not make a %s key", pqc_ike_transform_name(4, chosen->addke[0]));
      goto done;
    }
    bs_set_byte(inner, 2, (unsigned char)(bs_get_len(inner) >> 8));
    bs_set_byte(inner, 3, (unsigned char)bs_get_len(inner));
    request = ikeSeal(&k, spi, reply.spi_r, 43, id, 34, inner);
    bs_free(&inner);
    struct ikeWant want = {spi, reply.spi_r, 43, id, NULL, &k, NULL, plain, sizeof(plain), 0, 0, 0};
    n = request != NULL ? ikeSendReceive(s, request, buf, sizeof(buf), &want) : 0;
    bs_free(&request);
    if (!n) {
      snprintf(why, why_len, "no answer to IKE_INTERMEDIATE that is protected with the keys of IKE_SA_INIT");
      goto done;
    }
    long p_len = want.plain_len;
    const unsigned char *ke = NULL, *nt = NULL;
    size_t ke_len = 0, nt_len = 0;
    int first = want.first;
    if (pqc_ike_inner_payload(plain, (size_t)p_len, first, 34, &ke, &ke_len) != 1 || ke_len < 5 ||
        ((unsigned)ke[0] << 8 | ke[1]) != chosen->addke[0]) {
      if (pqc_ike_inner_payload(plain, (size_t)p_len, first, 41, &nt, &nt_len) == 1 && nt_len >= 4)
        snprintf(why, why_len, "it answered the %s exchange with notification %u", pqc_ike_transform_name(4, chosen->addke[0]), (unsigned)nt[2] << 8 | nt[3]);
      else
        snprintf(why, why_len, "it answered the %s exchange without a key exchange payload for it", pqc_ike_transform_name(4, chosen->addke[0]));
      result = PQC_SSH_PROOF_FAILED;
      goto done;
    }
    unsigned char ss[1024 + 32 + IKE_NONCE_MAX];
    size_t ss_len = ikeSharedSecret(key, chosen->addke[0], ke + 4, ke_len - 4, ss, 1024);
    if (ss_len == 0) {
      snprintf(why, why_len, "its %s ciphertext is not valid", pqc_ike_transform_name(4, chosen->addke[0]));
      result = PQC_SSH_PROOF_FAILED;
      goto done;
    }
    /* SKEYSEED(1) = prf(SK_d(0), SK(1) | Ni | Nr) */
    memcpy(ss + ss_len, seed, 32 + reply.nonce_len);
    int derived = ikeDeriveKeys(&k, before.d, before.prf_len, ss, ss_len + 32 + reply.nonce_len, seed, seed_len);
    OPENSSL_cleanse(ss, sizeof(ss));
    if (!derived)
      goto done;
    mlkem = chosen->addke[0];
    id++;
  }

  /* IKE_AUTH, with an identity and AUTH value that can't match anything (RFC 7296 sections 3.5 and 3.8). */
  static const char identity[] = "sslscan-pq-key-exchange-test.invalid";
  unsigned char auth[64];
  if (RAND_bytes(auth, (int)k.prf_len) != 1)
    goto done;
  bs_new_size(&inner, 256);
  bs_append_bytes(inner, (unsigned char []) {39, 0}, 2); /* IDi, then AUTH */
  bs_append_ushort(inner, 8 + sizeof(identity) - 1);
  bs_append_bytes(inner, (unsigned char []) {2 /* ID_FQDN */, 0, 0, 0}, 4);
  bs_append_bytes(inner, (unsigned char *)identity, sizeof(identity) - 1);
  bs_append_bytes(inner, (unsigned char []) {0, 0}, 2);
  bs_append_ushort(inner, 8 + k.prf_len);
  bs_append_bytes(inner, (unsigned char []) {2 /* Shared Key MIC */, 0, 0, 0}, 4);
  bs_append_bytes(inner, auth, k.prf_len);
  request = ikeSeal(&k, spi, reply.spi_r, 35, id, 35, inner);
  bs_free(&inner);
  /* A response protected with the keys from before ML-KEM is authenticated too: the responder left ML-KEM out. */
  struct ikeWant want = {spi, reply.spi_r, 35, id, NULL, &k, chosen->addke[0] ? &before : NULL, plain, sizeof(plain), 0, 0, 0};
  n = request != NULL ? ikeSendReceive(s, request, buf, sizeof(buf), &want) : 0;
  bs_free(&request);
  if (!n) {
    snprintf(why, why_len, "no protected answer to IKE_AUTH");
    goto done;
  }
  if (want.old_keys) {
    snprintf(why, why_len, "the IKE_AUTH response uses the keys from before %s", pqc_ike_transform_name(4, mlkem));
    result = PQC_SSH_PROOF_FAILED;
    goto done;
  }
  long p_len = want.plain_len;
  const unsigned char *nt = NULL;
  size_t nt_len = 0;
  if (pqc_ike_inner_payload(plain, (size_t)p_len, want.first, 41, &nt, &nt_len) == 1 && nt_len >= 4)
    *notify = (int)((unsigned)nt[2] << 8 | nt[3]);
  result = PQC_SSH_PROOF_PROVEN;

 done:
  if (result == PQC_SSH_PROOF_UNVERIFIED && why[0] == '\0')
    snprintf(why, why_len, "the exchange could not be run");
  if (key0 != NULL) {
    OPENSSL_cleanse(key0, 32 + reply.nonce_len);
    free(key0);
  }
  bs_free(&inner);
  bs_free(&request);
  EVP_PKEY_free(key);
  OPENSSL_cleanse(secret, sizeof(secret));
  OPENSSL_cleanse(plain, sizeof(plain));
  OPENSSL_cleanse(&k, sizeof(k));
  OPENSSL_cleanse(&before, sizeof(before));
  if (s >= 0)
    close(s);
  return result;
}

static void ikePrintTransform(struct sslCheckOptions *options, struct json *json, const char *title, const char *key, int type, uint16_t id, int bits) {
  const char *name = pqc_ike_transform_name(type, id);
  char text[48];
  if (bits)
    snprintf(text, sizeof(text), "%s-%d", name, bits);
  else
    snprintf(text, sizeof(text), "%s", name);
  int pq = (type == 4 || type >= 6) && (id == IKE_KE_MLKEM512 || id == IKE_KE_MLKEM768 || id == IKE_KE_MLKEM1024);
  printf("  %-28s %s%s%s (%u)\n", title, pq ? COL_GREEN : "", text, RESET, id);
  printf_xml("   <ike-transform type=\"%s\" id=\"%u\" name=\"%s\" />\n", key, id, text);
  json_add_string(json, key, text);
}

/* Assesses the post-quantum key exchange of an IKEv2 responder (IPsec VPN). */
int testIKE(struct sslCheckOptions *options) {
  struct pqc_report *report = calloc(1, sizeof(*report));
  struct pqc_ike_reply reply;
  struct addrinfo hints = {0}, *found = NULL;
  int answered = false;

  if (report == NULL) {
    fprintf(stderr, "Failed to allocate memory for the IKEv2 assessment.\n");
    exit(-1);
  }
  memset(&reply, 0, sizeof(reply));
  printf("Testing IKEv2 responder %s%s%s on UDP port %s%d%s\n\n", COL_GREEN, options->host, RESET, COL_GREEN, options->port, RESET);
  if (options->xmlOutput) {
    fprintf(options->xmlOutput, " <iketest host=\"");
    pqcXmlText(options->xmlOutput, options->host);
    fprintf(options->xmlOutput, "\" port=\"%d\">\n", options->port);
  }

  hints.ai_socktype = SOCK_DGRAM;
  hints.ai_family = options->ipv4 && options->ipv6 ? AF_UNSPEC : options->ipv4 ? AF_INET : AF_INET6;
  int resolved = getaddrinfo(options->host, NULL, &hints, &found) == 0;
  if (!resolved)
    printf_error("Could not resolve hostname %s.", options->host);

  for (struct addrinfo *ai = found; ai != NULL && !answered; ai = ai->ai_next) {
    if (ai->ai_family == AF_INET) {
      memcpy(&options->serverAddress, ai->ai_addr, sizeof(options->serverAddress));
      options->serverAddress.sin_port = htons(options->port);
      inet_ntop(AF_INET, &options->serverAddress.sin_addr, options->addrstr, sizeof(options->addrstr));
    } else if (ai->ai_family == AF_INET6) {
      memcpy(&options->serverAddress6, ai->ai_addr, sizeof(options->serverAddress6));
      options->serverAddress6.sin6_port = htons(options->port);
      inet_ntop(AF_INET6, &options->serverAddress6.sin6_addr, options->addrstr, sizeof(options->addrstr));
    } else
      continue;
    options->h_addrtype = ai->ai_family;

    unsigned char spi[8];
    if (RAND_bytes(spi, sizeof(spi)) != 1)
      break;
    uint16_t method = 31; /* Curve25519 */
    struct pqc_ike_reply cookie;
    memset(&cookie, 0, sizeof(cookie));
    /* A responder may first ask for a cookie, and then for a key share of another group (RFC 7296, section 2.6 and 1.2). */
    for (int round = 0; round < 4; round++) {
      bs *request = ikeMakeRequest(spi, method, &cookie, NULL, NULL, NULL);
      if (request == NULL)
        break;
      int got = ikeExchange(options, request, spi, &reply);
      bs_free(&request);
      if (!got) {
        /* Keep the last valid reply, which asked for a cookie or another group: no proposal was chosen. */
        reply.has_sa = false;
        break;
      }
      answered = true;
      if (!reply.has_sa && reply.cookie_len && round == 0)
        cookie = reply;
      else if (!reply.has_sa && reply.error == IKE_NOTIFY_INVALID_KE_PAYLOAD && reply.invalid_ke_group != method && reply.invalid_ke_group != 0)
        method = reply.invalid_ke_group;
      else
        break;
    }
  }
  if (found != NULL)
    freeaddrinfo(found);

  struct json *json = json_add_object(options->json, "ike");
  if (!answered) {
    if (resolved)
      printf_error("%s:%d did not answer IKEv2 on UDP.", options->host, options->port);
    json_add_string(json, "verdict", pqc_verdict_id(PQC_INCONCLUSIVE));
    printf_xml("  <ike verdict=\"%s\" />\n </iketest>\n", pqc_verdict_id(PQC_INCONCLUSIVE));
    if (options->gate != NULL && (options->gate->unreachable || (options->gate->verdicts & (1u << PQC_INCONCLUSIVE))))
      gateFailed(options, "no IKEv2 answer");
    FREE(report);
    return false;
  }
  json_add_bool(options->json, "connected", true);
  printf("%sAnswered from %s%s\n\n", COL_GREEN, options->addrstr, RESET);

  uint16_t mlkem = reply.addke[0] >= IKE_KE_MLKEM512 && reply.addke[0] <= IKE_KE_MLKEM1024 ? reply.addke[0]
                 : reply.ke >= IKE_KE_MLKEM512 && reply.ke <= IKE_KE_MLKEM1024 ? reply.ke : 0;
  if (options->ike_prove && reply.has_sa && mlkem) {
    static struct pqc_ike_reply chosen;
    chosen = reply; /* ikeProve writes into 'reply' while it reads 'chosen'. */
    reply.proof = ikeProve(options, &chosen, reply.proof_error, sizeof(reply.proof_error), &reply.proof_notify);
    reply.proof_kex = mlkem;
  }

  pqc_ike_assess(&reply, report);
  printf("  %sIKEv2 Post-Quantum Readiness:%s\n", COL_BLUE, RESET);
  printf_xml("  <ike verdict=\"%s\" intermediate=\"%d\">\n", pqc_verdict_id(report->verdict), reply.intermediate);
  json_add_string(json, "verdict", pqc_verdict_id(report->verdict));
  json_add_bool(json, "intermediate", reply.intermediate);
  if (reply.has_sa) {
    printf("Chosen proposal:\n");
    ikePrintTransform(options, json, "Encryption", "encryption", 1, reply.encr, reply.encr_bits);
    ikePrintTransform(options, json, "PRF", "prf", 2, reply.prf, 0);
    if (reply.integ)
      ikePrintTransform(options, json, "Integrity", "integrity", 3, reply.integ, 0);
    ikePrintTransform(options, json, "Key exchange", "key_exchange", 4, reply.ke, 0);
    json_add_array(json, "additional_key_exchanges");
    for (int i = 0; i < IKE_ADDKE_MAX; i++)
      if (reply.addke[i]) {
        char title[32], key[16];
        snprintf(title, sizeof(title), "Additional key exchange %d", i + 1);
        snprintf(key, sizeof(key), "addke%d", i + 1);
        printf("  %-28s %s%s%s (%u)\n", title, COL_GREEN, pqc_ike_transform_name(6 + i, reply.addke[i]), RESET, reply.addke[i]);
        printf_xml("   <ike-transform type=\"%s\" id=\"%u\" name=\"%s\" />\n", key, reply.addke[i], pqc_ike_transform_name(6 + i, reply.addke[i]));
        struct json *a = json_add_item(json, "additional_key_exchanges");
        json_add_int(a, "number", i + 1);
        json_add_string(a, "name", pqc_ike_transform_name(6 + i, reply.addke[i]));
      }
  }
  printf("IKE_INTERMEDIATE (needed for additional key exchanges): %s\n", reply.intermediate ? "supported" : "not announced");
  if (reply.proof != PQC_SSH_PROOF_UNTESTED) {
    static const char *const results[] = {"untested", "proven", "failed", "unverified"};
    const char *kex = pqc_ike_transform_name(4, reply.proof_kex);
    struct json *proof = json_add_object(json, "kex_proof");
    json_add_string(proof, "kex", kex);
    json_add_string(proof, "result", results[reply.proof]);
    if (reply.proof_notify)
      json_add_int(proof, "notify", reply.proof_notify);
    json_add_string(proof, "error", reply.proof_error[0] ? reply.proof_error : NULL);
    printf_xml("   <ike-kex-proof kex=\"%s\" result=\"%s\" notify=\"%d\"", kex, results[reply.proof], reply.proof_notify);
    if (reply.proof_error[0] && options->xmlOutput) {
      fprintf(options->xmlOutput, " error=\"");
      pqcXmlText(options->xmlOutput, reply.proof_error);
      fprintf(options->xmlOutput, "\"");
    }
    printf_xml(" />\n");
    if (reply.proof == PQC_SSH_PROOF_PROVEN) {
      printf("%s%s%s completes: the IKE_AUTH response was protected with keys from it", COL_GREEN, kex, RESET);
      if (reply.proof_notify == IKE_NOTIFY_AUTHENTICATION_FAILED) {
        printf(" (it refused the test identity, as expected)\n");
      } else {
        printf(" (notification %d)\n", reply.proof_notify);
      }
    } else if (reply.proof == PQC_SSH_PROOF_FAILED) {
      printf("%s%s%s is chosen, but doesn't complete: %s\n", COL_RED, kex, RESET, reply.proof_error);
    } else {
      printf("%s could not be verified with a complete exchange: %s\n", kex, reply.proof_error);
    }
  }
  pqcPrintFindings(options, json, report);

  static const char *summaries[] = {
    "Inconclusive", "Not ready: no post-quantum key exchange", "Action required",
    "Key exchange is post-quantum; authentication was not tested", "Post-quantum"};
  const char *color = report->verdict == PQC_NOT_READY ? COL_RED : report->verdict == PQC_INCONCLUSIVE ? COL_YELLOW : COL_GREEN;
  printf("\nVerdict: %s%s%s\n\n", color, summaries[report->verdict], RESET);
  json_add_string(json, "summary", summaries[report->verdict]);
  printf_xml("  </ike>\n </iketest>\n");

  if (options->gate != NULL) {
    struct pqc_gate gate = *options->gate;
    char why[1024];
    gate.n_profiles = 0; /* Guidance ids are about TLS. */
    gate.overdue = 0;
    if (pqc_gate_check(&gate, report, why, sizeof(why)))
      gateFailed(options, why);
  }
  FREE(report);
  return true;
}

/* MinGW doesn't have a memmem() implementation. */
#ifdef _WIN32

/* Implementation taken from: https://sourceforge.net/p/mingw/msys2-runtime/ci/f21dc72d306bd98e55a08461a9530c4b0ce1dffe/tree/newlib/libc/string/memmem.c#l80 */
/* Copyright (C) 2008 Eric Blake
 * Permission to use, copy, modify, and distribute this software
 * is freely granted, provided that this notice is preserved.*/
void *memmem(const void *haystack_start, size_t haystack_len, const void *needle, size_t needle_len) {
  const unsigned char *haystack = (const unsigned char *) haystack_start;
  //const unsigned char *needle = (const unsigned char *) needle_start;

  if (needle_len == 0)
    return (void *)haystack;

  while (needle_len <= haystack_len)
    {
      if (!memcmp (haystack, needle, needle_len))
        return (void *) haystack;
      haystack++;
      haystack_len--;
    }
  return NULL;
}
#endif

/* vim :set ts=4 sw=4 sts=4 et : */
