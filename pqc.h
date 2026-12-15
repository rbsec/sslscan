/*
 * Post-quantum readiness assessment.
 *
 * This module holds policy only: it takes facts that sslscan.c collected from a
 * server and turns them into findings, profile results and a verdict.  It does
 * no I/O and does not depend on OpenSSL, so it can be unit tested on its own
 * (see tests/test_pqc.c).
 */
#ifndef PQC_H
#define PQC_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* 2027-03-15 00:00:00 UTC: Chrome stops trusting chains with a P-256 CA key. */
#define PQC_CHROME_P256_DEADLINE ((time_t)1805068800)

#define PQC_MAX_GROUPS 32
#define PQC_MAX_CERTS 10
#define PQC_MAX_CHAINS 8
#define PQC_MAX_FINDINGS 32
#define PQC_MAX_ADDRESSES 8

/* TLS NamedGroup values used by the assessment (IANA TLS Supported Groups). */
#define GROUP_SECP256R1 0x0017
#define GROUP_SECP384R1 0x0018
#define GROUP_SECP521R1 0x0019
#define GROUP_X25519 0x001d
#define GROUP_X448 0x001e
#define GROUP_FFDHE2048 0x0100
#define GROUP_FFDHE3072 0x0101
#define GROUP_FFDHE4096 0x0102
#define GROUP_MLKEM512 0x0200
#define GROUP_MLKEM768 0x0201
#define GROUP_MLKEM1024 0x0202
#define GROUP_SECP256R1MLKEM768 0x11eb
#define GROUP_X25519MLKEM768 0x11ec
#define GROUP_SECP384R1MLKEM1024 0x11ed
#define GROUP_SECP256R1MLKEM512 0x11e9
#define GROUP_MLKEM512X25519 0x11ea
#define GROUP_CURVESM2MLKEM768 0x11ee
#define GROUP_MLKEM1024X448 0x11ef
#define GROUP_X25519KYBER768 0x6399
#define GROUP_SECP256R1KYBER768 0x639a

enum pqc_group_kind {
  PQC_GROUP_CLASSICAL,
  PQC_GROUP_HYBRID,   /* RFC 10024 hybrids. */
  PQC_GROUP_PURE,     /* Pure ML-KEM. */
  PQC_GROUP_OBSOLETE, /* Pre-standard Kyber; current clients no longer offer it. */
  PQC_GROUP_DRAFT,    /* ML-KEM hybrids registered with IANA but only defined in Internet-Drafts. */
};

struct pqc_group {
  uint16_t id;
  const char *name;
  enum pqc_group_kind kind;
};

enum pqc_key_type { PQC_KEY_OTHER, PQC_KEY_RSA, PQC_KEY_EC, PQC_KEY_EDDSA, PQC_KEY_MLDSA, PQC_KEY_SLHDSA, PQC_KEY_COMPOSITE };

struct pqc_cert {
  char subject[128];
  char key_name[48];      /* For display: "RSA 2048", "EC P-256", "ML-DSA-65"... */
  enum pqc_key_type key_type;
  int key_bits;           /* RSA modulus or EC field size; 44/65/87 for ML-DSA and composite ML-DSA. */
  int is_p256;            /* NIST P-256 specifically, not just any 256-bit curve. */
  int is_nist_curve;      /* P-256, P-384 or P-521. */
  char sig_name[64];
  int sig_hash_bits;      /* Digest used by the issuer's signature, or 0 if n/a. */
  int sig_is_pq;
  int self_signed;
  int usage_ok;           /* Key usage, basic constraints and key IDs follow the CNSA certificate profiles. */
  int eku_ok;             /* Has an extended key usage, and not anyExtendedKeyUsage. */
  int has_revocation;     /* Has a CRL distribution point or an OCSP responder. */
  time_t not_before;      /* 0 if unknown. */
  time_t not_after;       /* 0 if unknown. */
};

struct pqc_chain {
  const char *label;      /* Which kind of client gets this chain. */
  int trusted;            /* Built to a root in the local trust store. */
  char verify_error[96];  /* Why the chain does not verify, or empty. */
  int n_certs;            /* certs[0] is the leaf. */
  struct pqc_cert certs[PQC_MAX_CERTS];
};

/* What the server chose for a client that lists one CNSA suite first and other algorithms after it. */
struct pqc_session {
  int connected;          /* The server got as far as sending a certificate. */
  uint16_t cipher;
  uint16_t group;         /* 0 if unknown or not applicable. */
  int dh_bits;            /* TLSv1.2 finite-field DH only. */
  int sig_hash_bits;      /* Digest of the server's handshake signature, or 0 if n/a. */
  int chain;              /* Index into pqc_facts.chains. */
  int unanswered;         /* The connection was lost, so nothing is known. */
  int no_ems;             /* TLSv1.2 without Extended Master Secret. */
};

/* The result of a browser's offer on a single IP address. */
struct pqc_address {
  char ip[64];
  int answered;           /* Sent a ServerHello. */
  uint16_t group;         /* TLSv1.3 group, or 0 if it chose an older version. */
};

/* Read from the headers of an HTTP response. */
struct pqc_software {
  char server[128];       /* The Server header, made safe to print. */
  const char *platform;   /* The CDN or hosting platform that answered, or NULL. */
  int openssl_major, openssl_minor; /* From the Server header; 0 if not given. */
};

/* Deliberately malformed X25519MLKEM768 key shares.  RFC 10024 has servers check the ML-KEM public key and the
   length of the share and abort the handshake; RFC 8446 has them abort on an all-zero X25519 shared secret. */
enum pqc_share_case { PQC_SHARE_BAD_MLKEM, PQC_SHARE_SHORT, PQC_SHARE_ZERO_X25519, PQC_SHARE_CASES };
enum pqc_share_reply {
  PQC_SHARE_UNTESTED,
  PQC_SHARE_ALERT,    /* Refused with an alert. */
  PQC_SHARE_CLOSED,   /* Refused by closing the connection. */
  PQC_SHARE_RETRY,    /* A HelloRetryRequest: the share was treated as missing. */
  PQC_SHARE_ACCEPTED, /* A ServerHello: the share was used. */
  PQC_SHARE_SILENT,   /* No answer before the timeout. */
};
struct pqc_share_check {
  enum pqc_share_reply reply;
  int alert;              /* The TLS alert description for PQC_SHARE_ALERT, otherwise -1. */
};

/* A deadline: a guidance profile that has to be met by a date. */
struct pqc_policy_rule {
  const char *profile;    /* A profile id, such as "cnsa-2.0". */
  const char *when;       /* For display, such as "by 31 December 2030". */
  time_t overdue_at;      /* The first moment the rule is missed. */
};

/* The rulebook that --policy selects: whose deadlines the server is held to. */
#define PQC_POLICY_RULES 2
struct pqc_policy {
  const char *id, *name, *source;
  struct pqc_policy_rule rules[PQC_POLICY_RULES]; /* Unused ones have a NULL profile. */
};

struct pqc_facts {
  int ssl_legacy;         /* SSLv2 or SSLv3. */
  int tls10, tls11, tls12, tls13;
  int n_groups;
  uint16_t groups[PQC_MAX_GROUPS]; /* TLSv1.3 groups the server accepted. */
  uint16_t browser_group; /* Group negotiated with a current browser's offer; 0 if none. */
  uint16_t reversed_group;/* Group negotiated when the client lists classical groups first; 0 if none. */
  int hrr_upgrade;        /* A client that lists X25519MLKEM768 but sends only an X25519 key share is asked to retry with it: 1 yes, -1 no, 0 not known. */
  int chacha20;           /* TLS_CHACHA20_POLY1305_SHA256 accepted. */
  int early_data;         /* The server offers 0-RTT. */
  int unanswered;         /* Tests that got no answer, even when repeated. */
  int browser_offer_fails; /* A browser's offer fails, but works without its post-quantum part. */
  int rsa_transport, dhe; /* TLSv1.2 key exchange that RFC 10015 forbids. */
  const char *weak_cipher; /* What the server chose when offered only broken ciphers, or NULL. */
  int n_addresses;        /* 0 if the name has only one. */
  struct pqc_address addresses[PQC_MAX_ADDRESSES];
  struct pqc_software software;
  struct pqc_session cnsa1_tls12, cnsa1_tls13, cnsa2;
  struct pqc_session p256_tls12; /* The same for a TLSv1.2 client that prefers P-256. */
  int browser_chain_lost; /* The chain that browsers get could not be read, so chains[0] is another one. */
  int n_chains;           /* Otherwise chains[0] is what a browser gets, when there is one. */
  struct pqc_chain chains[PQC_MAX_CHAINS];
  struct pqc_share_check share_checks[PQC_SHARE_CASES];
  int n_unproven;         /* Post-quantum groups chosen in a ServerHello, but with which no handshake completes. */
  uint16_t unproven[PQC_MAX_GROUPS];
  int origin_tested;      /* --origin was given. */
  int quic_tested;        /* --quic was given. */
  int quic_answered;      /* A QUIC handshake completed. */
  char quic_group[32];    /* The group it used, as OpenSSL names it. */
  struct pqc_address origin; /* What a browser gets from the origin server. */
  const struct pqc_policy *policy; /* NULL for the default. */
  time_t now;
};

enum pqc_severity { PQC_PASS, PQC_INFO, PQC_WARN, PQC_FAIL };

struct pqc_finding {
  const char *id;
  enum pqc_severity severity;
  char text[320];
  const char *action;     /* NULL if there is nothing to do. */
  const char *source;     /* Guidance the action comes from, or NULL. */
};

enum pqc_verdict {
  PQC_INCONCLUSIVE,    /* Post-quantum key exchange can't be ruled out, or the certificates could not be read. */
  PQC_NOT_READY,       /* Traffic recorded today can be decrypted by a future quantum computer. */
  PQC_ACTION_REQUIRED, /* Post-quantum key exchange works, but something needs fixing now. */
  PQC_KEX_READY,       /* Key exchange done; authentication is still classical. */
  PQC_FULL,            /* Key exchange and the whole certificate chain are post-quantum. */
};

enum pqc_result { PQC_NO, PQC_YES, PQC_UNKNOWN };

struct pqc_profile {
  enum pqc_result result;
  char missing[1024];     /* What is missing for PQC_NO, or why the result is PQC_UNKNOWN. */
};

struct pqc_report {
  int n_findings;
  struct pqc_finding findings[PQC_MAX_FINDINGS];
  struct pqc_profile ncsc;       /* NCSC post-quantum TLS 1.3 key exchange. */
  struct pqc_profile chrome2027; /* No P-256 CA key in the chain. */
  struct pqc_profile eu_kex;     /* EU Agreed Cryptographic Mechanisms, BSI and ANSSI: hybrid key exchange. */
  struct pqc_profile asd2030;    /* Australia's ISM: what stays approved after 2030. */
  struct pqc_profile nist_kex;   /* NIST-approved post-quantum key establishment (FIPS 203). */
  struct pqc_profile nist_sig;   /* NIST-approved post-quantum signatures (FIPS 204 and 205). */
  struct pqc_profile cnsa1;      /* CNSA 1.0: NSA's interim classical baseline. */
  struct pqc_profile cnsa2;      /* CNSA 2.0: National Security Systems target. */
  const struct pqc_policy *policy; /* The policy that was applied. */
  long policy_days[PQC_POLICY_RULES]; /* Days until each rule is due; negative once overdue. */
  enum pqc_verdict verdict;
};

/* What a ServerHello or HelloRetryRequest selected. */
struct pqc_server_hello {
  int is_tls13;
  int is_hrr;
  uint16_t cipher;
  uint16_t group; /* 0 if there was no key_share extension. */
  int alert;      /* The description of an alert sent instead, or -1. */
};

/* What an SSH server sent before key exchange: its identification and the lists in its KEXINIT. */
/* The largest SSH packet sslscan reads (RFC 4253, section 6.1).  Each list below can hold a whole one. */
#define PQC_SSH_MAX_PACKET 35000

/* The key exchanges whose completion sslscan checks: the three of RFC 10042. */
#define PQC_SSH_PROVED_KEX 3
extern const char *const pqc_ssh_proved_kex[PQC_SSH_PROVED_KEX];
/* The post-quantum host key whose signature sslscan checks: its name since OpenSSH 10.6, and the one that 10.4 and 10.5
   used while it was experimental.  The key and signature formats are the same. */
#define PQC_SSH_PROVED_HOST_KEY "ssh-mldsa44-ed25519"
#define PQC_SSH_PROVED_HOST_KEY_OLD "ssh-mldsa44-ed25519@openssh.com"

struct pqc_ssh {
  char banner[256];       /* Made safe to print. */
  char kex[PQC_SSH_MAX_PACKET];
  char host_keys[PQC_SSH_MAX_PACKET];
  char ciphers[PQC_SSH_MAX_PACKET]; /* Server to client. */
  char macs[PQC_SSH_MAX_PACKET];    /* Server to client. */
  struct pqc_ssh_proof_result {
    int result;             /* enum pqc_ssh_proof. */
    char host_key[64];      /* The host key algorithm that signed it. */
    char error[128];        /* Why it failed. */
  } proofs[PQC_SSH_PROVED_KEX]; /* In the order of pqc_ssh_proved_kex. */
  struct pqc_ssh_proof_result host_key_proof; /* For pqc_ssh_proved_host_key(host_keys); its host_key is that name once proven. */
};

/* Whether a complete key exchange was signed by the server's host key. */
enum pqc_ssh_proof { PQC_SSH_PROOF_UNTESTED, PQC_SSH_PROOF_PROVEN, PQC_SSH_PROOF_FAILED,
                     PQC_SSH_PROOF_UNVERIFIED /* Tried, but no exchange completed either way. */ };

/* SSH_MSG_KEX_ECDH_REPLY (RFC 5656, section 4), which RFC 10042 and RFC 8731 reuse.  Pointers are into the payload. */
struct pqc_ssh_kex_reply {
  const unsigned char *host_key, *server_value, *sig;
  size_t host_key_len, server_value_len, sig_len;
  char sig_alg[64];         /* The signature's algorithm name. */
};

/* IKEv2 (RFC 7296).  Transform IDs are from the IANA IKEv2 registry (November 2026). */
#define IKE_ADDKE_MAX 7         /* ADDKE1 to ADDKE7, RFC 9370. */
#define IKE_KE_MLKEM512 35      /* draft-ietf-ipsecme-ikev2-mlkem */
#define IKE_KE_MLKEM768 36
#define IKE_KE_MLKEM1024 37
#define IKE_NOTIFY_NO_PROPOSAL_CHOSEN 14
#define IKE_NOTIFY_INVALID_KE_PAYLOAD 17
#define IKE_NOTIFY_COOKIE 16390
#define IKE_NOTIFY_INTERMEDIATE_EXCHANGE_SUPPORTED 16438 /* RFC 9242 */
#define IKE_COOKIE_MAX 64
#define IKE_NONCE_MAX 256       /* RFC 7296: 16 to 256 bytes. */
#define IKE_KE_DATA_MAX 1600    /* Large enough for an ML-KEM-1024 ciphertext (1568) and MODP-8192 (1024). */
#define IKE_NOTIFY_AUTHENTICATION_FAILED 24

/* What an IKE_SA_INIT response holds. */
struct pqc_ike_reply {
  int has_sa;             /* The responder chose a proposal. */
  uint16_t encr, encr_bits, prf, integ, ke;
  uint16_t addke[IKE_ADDKE_MAX]; /* 0 (NONE) if not chosen. */
  int error;              /* The first error notification (types below 16384), or 0. */
  uint16_t invalid_ke_group; /* The group an INVALID_KE_PAYLOAD asks for. */
  unsigned char cookie[IKE_COOKIE_MAX];
  size_t cookie_len;      /* 0 if there was no COOKIE. */
  int intermediate;       /* INTERMEDIATE_EXCHANGE_SUPPORTED, needed for additional key exchanges. */
  unsigned char spi_r[8];  /* The responder's SPI. */
  unsigned char nonce[IKE_NONCE_MAX];
  size_t nonce_len;       /* 0 if there was no Nonce payload. */
  uint16_t ke_group;      /* The responder's KE payload, if any. */
  unsigned char ke_data[IKE_KE_DATA_MAX];
  size_t ke_data_len;
  /* Set by the scanner, with --ike-prove: did a complete exchange with the ML-KEM key exchange work? */
  int proof;              /* enum pqc_ssh_proof */
  uint16_t proof_kex;     /* The ML-KEM key exchange the proof was about. */
  int proof_notify;       /* The first notification in the protected IKE_AUTH response, or 0. */
  char proof_error[128];
};

/* Conditions for --fail-on.  The ids point into static tables. */
#define PQC_GATE_MAX 32
struct pqc_gate {
  unsigned verdicts;      /* Bit (1 << verdict) set for each verdict that fails. */
  int unreachable;        /* Fail when a host can't be scanned. */
  int min_severity;       /* Fail on a finding at least this severe, or -1. */
  int overdue;            /* Fail when a deadline of the --policy has passed. */
  int regressed;          /* Fail when a host got worse since the --baseline scan. */
  int removed;            /* Fail when a host of the --baseline scan is not in this one. */
  int n_profiles, n_findings;
  const char *profiles[PQC_GATE_MAX];
  const char *findings[PQC_GATE_MAX];
};

const struct pqc_group *pqc_group_lookup(uint16_t id);
const char *pqc_group_name(uint16_t id);
const struct pqc_group *pqc_group_by_name(const char *name);
int pqc_composite_mldsa(const char *oid, char *name, size_t len);
int pqc_group_is_standard_pq(uint16_t id);
int pqc_parse_server_hello(const unsigned char *record, size_t len, struct pqc_server_hello *out);
void pqc_parse_http_headers(const char *response, struct pqc_software *out);
void pqc_assess(const struct pqc_facts *facts, struct pqc_report *report);
const char *pqc_verdict_id(enum pqc_verdict verdict);
const char *pqc_verdict_text(enum pqc_verdict verdict);
const char *pqc_severity_id(enum pqc_severity severity);
const char *pqc_result_id(enum pqc_result result);
int pqc_ssh_parse_kexinit(const unsigned char *payload, size_t len, struct pqc_ssh *out);
void pqc_ssh_assess(const struct pqc_ssh *ssh, struct pqc_report *report);
int pqc_ssh_get_string(const unsigned char *p, size_t len, size_t *pos, const unsigned char **out, size_t *out_len);
int pqc_ssh_parse_kex_reply(const unsigned char *payload, size_t len, struct pqc_ssh_kex_reply *out);
const char *pqc_ssh_proved_host_key(const char *host_keys);
const char *pqc_ssh_kex_kind_id(const char *name);
const char *pqc_ssh_host_key_kind_id(const char *name);
int pqc_finding_id_known(const char *id);
const char *pqc_finding_title(const char *id);
const struct pqc_policy *pqc_policy_lookup(const char *id);
const struct pqc_policy *pqc_policy_default(void);
const char *pqc_policy_ids(void);
int pqc_profile_count(void);
const char *pqc_profile_id(int i);
const char *pqc_profile_name(int i);
const struct pqc_profile *pqc_profile_result(const struct pqc_report *report, int i);
const char *pqc_tls_alert_name(int alert);
int pqc_ike_parse_response(const unsigned char *msg, size_t len, const unsigned char spi[8], struct pqc_ike_reply *out);
void pqc_ike_assess(const struct pqc_ike_reply *ike, struct pqc_report *report);
const char *pqc_ike_transform_name(int type, uint16_t id);
int pqc_ike_find_encrypted(const unsigned char *msg, size_t len, const unsigned char spi_i[8], const unsigned char spi_r[8],
                           int exchange, uint32_t message_id, size_t *sk_pos);
int pqc_ike_inner_payload(const unsigned char *p, size_t len, int first, int type, const unsigned char **body, size_t *body_len);
int pqc_gate_parse(const char *spec, struct pqc_gate *gate, char *err, size_t len);
int pqc_gate_needs_pqc(const struct pqc_gate *gate);
int pqc_gate_check(const struct pqc_gate *gate, const struct pqc_report *report, char *why, size_t len);

#endif
