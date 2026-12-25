/*
 * TLS 1.2 variant spoken by Synaptics Tudor sensors
 *
 * Copyright (C) 2024 Francesco Circhetta, Vojtěch Pluskal
 * Copyright (C) 2026 Jonas Veit
 *
 * Condensed from the synatlsmoc driver by the authors above:
 *   https://github.com/vojtapl/libfprint
 *   https://github.com/vojtapl/synaTudorMiS
 * which is based on the synaTudor reverse engineering work of Popax21:
 *   https://github.com/Popax21/synaTudor
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#define FP_COMPONENT "synatudor"

#include "drivers_api.h"
#include "fpi-byte-reader.h"
#include "fpi-byte-utils.h"
#include "synatudor-tls.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

/* The sensor only speaks TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384 over P-256.
 * OpenSSL dropped the static ECDH suites and the sensor deviates from the
 * standard, so the messages are assembled here and OpenSSL is only used for
 * the cryptography. The deviations are marked with "nonstandard". */

#define RECORD_HEADER_LEN 5
#define KEY_LEN 32
#define IV_LEN 4
#define NONCE_LEN 8
#define TAG_LEN 16
#define RANDOM_LEN 32
#define MASTER_LEN 48
#define VERIFY_LEN 12
#define HASH_LEN 32

enum {
  RECORD_CHANGE_CIPHER_SPEC = 0x14,
  RECORD_ALERT = SYNATUDOR_TLS_ALERT,
  RECORD_HANDSHAKE = 0x16,
};

enum {
  MSG_CLIENT_HELLO = 1,
  MSG_SERVER_HELLO = 2,
  MSG_CERTIFICATE = 11,
  MSG_CERTIFICATE_REQUEST = 13,
  MSG_SERVER_HELLO_DONE = 14,
  MSG_CERTIFICATE_VERIFY = 15,
  MSG_CLIENT_KEY_EXCHANGE = 16,
  MSG_FINISHED = 20,
};

typedef enum {
  STATE_START,
  STATE_WAIT_SERVER_HELLO,
  STATE_WAIT_CERTIFICATE_REQUEST,
  STATE_WAIT_SERVER_HELLO_DONE,
  STATE_WAIT_CHANGE_CIPHER_SPEC,
  STATE_WAIT_FINISHED,
  STATE_ESTABLISHED,
} TlsState;

typedef struct
{
  gboolean encrypted;
  guint8   key[KEY_LEN];
  guint8   iv[IV_LEN];
  guint64  seq;
} Direction;

struct _SynatudorTls
{
  EVP_PKEY   *host_key;
  GBytes     *host_cert;
  EVP_PKEY   *sensor_key;

  TlsState    state;
  GByteArray *transcript;
  guint8      randoms[2 * RANDOM_LEN]; /* client, server */
  guint8      master[MASTER_LEN];

  Direction   tx;
  Direction   rx;
};

G_DEFINE_AUTOPTR_CLEANUP_FUNC (EVP_CIPHER_CTX, EVP_CIPHER_CTX_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (EVP_KDF, EVP_KDF_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (EVP_KDF_CTX, EVP_KDF_CTX_free)

static GError *
proto_error (const char *msg)
{
  return fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO, "TLS: %s", msg);
}

GError *
synatudor_openssl_error (const char *what)
{
  char buf[256];

  ERR_error_string_n (ERR_get_error (), buf, sizeof (buf));
  ERR_clear_error ();
  return fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL, "%s failed: %s", what, buf);
}

/* The replay of a recorded test needs the same data each time. The sensor would
* not accept such a session, as the signature is invalid, see client_reply(). */
static gboolean
random_bytes (guint8 *data, gsize len)
{
  if (fpi_device_emulation_mode_enabled (NULL))
    {
      memset (data, 0, len);
      return TRUE;
    }

  return RAND_bytes (data, len) > 0;
}

SynatudorTls *
synatudor_tls_new (EVP_PKEY *host_key, GBytes *host_cert, EVP_PKEY *sensor_key)
{
  SynatudorTls *self = g_new0 (SynatudorTls, 1);

  EVP_PKEY_up_ref (host_key);
  self->host_key = host_key;
  self->host_cert = g_bytes_ref (host_cert);
  EVP_PKEY_up_ref (sensor_key);
  self->sensor_key = sensor_key;
  self->transcript = g_byte_array_new ();

  return self;
}

void
synatudor_tls_free (SynatudorTls *self)
{
  EVP_PKEY_free (self->host_key);
  EVP_PKEY_free (self->sensor_key);
  g_bytes_unref (self->host_cert);
  g_byte_array_unref (self->transcript);
  OPENSSL_cleanse (self, sizeof (*self));
  g_free (self);
}

gboolean
synatudor_tls_is_established (SynatudorTls *self)
{
  return self && self->state == STATE_ESTABLISHED;
}

gboolean
synatudor_tls_prf (const char   *digest,
                   const guint8 *secret,
                   gsize         secret_len,
                   const char   *label,
                   const guint8 *seed,
                   gsize         seed_len,
                   guint8       *out,
                   gsize         out_len,
                   GError      **error)
{
  g_autoptr(EVP_KDF) kdf = EVP_KDF_fetch (NULL, "TLS1-PRF", NULL);
  g_autoptr(EVP_KDF_CTX) ctx = kdf ? EVP_KDF_CTX_new (kdf) : NULL;
  /* Repeated seeds are concatenated */
  OSSL_PARAM params[] = {
    OSSL_PARAM_construct_utf8_string (OSSL_KDF_PARAM_DIGEST, (char *) digest, 0),
    OSSL_PARAM_construct_octet_string (OSSL_KDF_PARAM_SECRET, (void *) secret, secret_len),
    OSSL_PARAM_construct_octet_string (OSSL_KDF_PARAM_SEED, (void *) label, strlen (label)),
    OSSL_PARAM_construct_octet_string (OSSL_KDF_PARAM_SEED, (void *) seed, seed_len),
    OSSL_PARAM_construct_end (),
  };

  if (!ctx || EVP_KDF_derive (ctx, out, out_len, params) <= 0)
    {
      g_propagate_error (error, synatudor_openssl_error ("TLS key derivation"));
      return FALSE;
    }

  return TRUE;
}

/* Encrypts or decrypts len bytes from in to out. The tag is written when
 * encrypting and checked when decrypting. */
static gboolean
gcm_crypt (Direction    *dir,
           gboolean      encrypt,
           guint8        type,
           const guint8 *nonce,
           const guint8 *in,
           gsize         len,
           guint8       *out,
           guint8       *tag)
{
  g_autoptr(EVP_CIPHER_CTX) ctx = EVP_CIPHER_CTX_new ();
  guint8 iv[IV_LEN + NONCE_LEN];
  guint8 aad[13];
  int n;

  memcpy (iv, dir->iv, IV_LEN);
  memcpy (iv + IV_LEN, nonce, NONCE_LEN);

  FP_WRITE_UINT64_BE (aad, dir->seq);
  aad[8] = type;
  FP_WRITE_UINT16_BE (aad + 9, 0x0303);
  FP_WRITE_UINT16_BE (aad + 11, len);

  if (!ctx ||
      EVP_CipherInit_ex (ctx, EVP_aes_256_gcm (), NULL, dir->key, iv, encrypt) <= 0 ||
      EVP_CipherUpdate (ctx, NULL, &n, aad, sizeof (aad)) <= 0 ||
      EVP_CipherUpdate (ctx, out, &n, in, len) <= 0 ||
      (!encrypt && EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag) <= 0) ||
      EVP_CipherFinal_ex (ctx, out + n, &n) <= 0 ||
      (encrypt && EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) <= 0))
    return FALSE;

  dir->seq++;
  return TRUE;
}

static gboolean
append_record (SynatudorTls *self,
               GByteArray   *out,
               guint8        type,
               const guint8 *data,
               gsize         len,
               GError      **error)
{
  gsize body_len = len + (self->tx.encrypted ? NONCE_LEN + TAG_LEN : 0);
  guint8 header[RECORD_HEADER_LEN] = { type, 0x03, 0x03 };
  guint8 *body;
  gsize start;

  g_return_val_if_fail (body_len <= G_MAXUINT16, FALSE);

  FP_WRITE_UINT16_BE (header + 3, body_len);
  g_byte_array_append (out, header, sizeof (header));
  start = out->len;
  g_byte_array_set_size (out, start + body_len);
  body = out->data + start;

  if (!self->tx.encrypted)
    {
      memcpy (body, data, len);
      return TRUE;
    }

  if (!random_bytes (body, NONCE_LEN) ||
      !gcm_crypt (&self->tx, TRUE, type, body, data, len,
                  body + NONCE_LEN, body + NONCE_LEN + len))
    {
      g_propagate_error (error, synatudor_openssl_error ("TLS encryption"));
      return FALSE;
    }

  return TRUE;
}

/* Reads the next record. Returns NULL and sets the error if it is invalid. */
static GBytes *
read_record (SynatudorTls *self, FpiByteReader *reader, guint8 *type, GError **error)
{
  g_autofree guint8 *plain = NULL;
  const guint8 *body;
  guint16 version, len;

  if (!fpi_byte_reader_get_uint8 (reader, type) ||
      !fpi_byte_reader_get_uint16_be (reader, &version) ||
      !fpi_byte_reader_get_uint16_be (reader, &len) ||
      !fpi_byte_reader_get_data (reader, len, &body) ||
      version != 0x0303)
    {
      g_propagate_error (error, proto_error ("invalid record"));
      return NULL;
    }

  if (!self->rx.encrypted)
    return g_bytes_new (body, len);

  if (len < NONCE_LEN + TAG_LEN)
    {
      g_propagate_error (error, proto_error ("encrypted record is too short"));
      return NULL;
    }

  len -= NONCE_LEN + TAG_LEN;
  plain = g_malloc (len + 1);
  if (!gcm_crypt (&self->rx, FALSE, *type, body, body + NONCE_LEN, len, plain,
                  (guint8 *) body + NONCE_LEN + len))
    {
      ERR_clear_error ();
      g_propagate_error (error, proto_error ("could not decrypt record"));
      return NULL;
    }

  return g_bytes_new_take (g_steal_pointer (&plain), len);
}

static GError *
alert_error (GBytes *alert)
{
  gsize len;
  const guint8 *data = g_bytes_get_data (alert, &len);

  if (len < 2)
    return proto_error ("invalid alert");

  return fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                   "TLS: sensor sent alert %d (level %d)",
                                   data[1], data[0]);
}

/* nonstandard: Finished messages are never added to the handshake hash */
static void
append_message (SynatudorTls *self,
                GByteArray   *out,
                guint8        type,
                const guint8 *body,
                gsize         len)
{
  guint8 header[4] = { type, len >> 16, len >> 8, len };

  if (type != MSG_FINISHED)
    {
      g_byte_array_append (self->transcript, header, sizeof (header));
      g_byte_array_append (self->transcript, body, len);
    }

  if (out)
    {
      g_byte_array_append (out, header, sizeof (header));
      g_byte_array_append (out, body, len);
    }
}

static gboolean
finished_data (SynatudorTls *self, const char *label, guint8 *verify, GError **error)
{
  guint8 hash[HASH_LEN];

  /* nonstandard: SHA-256 is used here, but SHA-384 for the PRF */
  if (EVP_Digest (self->transcript->data, self->transcript->len, hash, NULL,
                  EVP_sha256 (), NULL) <= 0)
    {
      g_propagate_error (error, synatudor_openssl_error ("TLS handshake hash"));
      return FALSE;
    }

  return synatudor_tls_prf ("SHA384", self->master, MASTER_LEN, label,
                            hash, sizeof (hash), verify, VERIFY_LEN, error);
}

GBytes *
synatudor_tls_client_hello (SynatudorTls *self, GError **error)
{
  static const guint8 tail[] = {
    7, 0, 0, 0, 0, 0, 0, 0,             /* session ID, always 7 bytes */
    0x00, 0x02, 0xc0, 0x2e,             /* cipher suites */
    0x00,                               /* nonstandard: no compression methods */
    0x00, 0x0a,                         /* nonstandard: extension length is 2 short */
    0x00, 0x04, 0x00, 0x02, 0x00, 0x17, /* P-256 */
    0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, /* uncompressed points */
  };

  g_autoptr(GByteArray) msg = g_byte_array_new ();
  g_autoptr(GByteArray) out = g_byte_array_new ();
  guint8 body[2 + RANDOM_LEN + sizeof (tail)] = { 0x03, 0x03 };

  g_return_val_if_fail (self->state == STATE_START, NULL);

  if (!random_bytes (self->randoms, RANDOM_LEN))
    {
      g_propagate_error (error, synatudor_openssl_error ("Random generator"));
      return NULL;
    }

  memcpy (body + 2, self->randoms, RANDOM_LEN);
  memcpy (body + 2 + RANDOM_LEN, tail, sizeof (tail));

  append_message (self, msg, MSG_CLIENT_HELLO, body, sizeof (body));
  if (!append_record (self, out, RECORD_HANDSHAKE, msg->data, msg->len, error))
    return NULL;

  self->state = STATE_WAIT_SERVER_HELLO;
  return g_byte_array_free_to_bytes (g_steal_pointer (&out));
}

static gboolean
derive_keys (SynatudorTls *self, EVP_PKEY *ephemeral, GError **error)
{
  g_autoptr(EVP_PKEY_CTX) ctx = EVP_PKEY_CTX_new (ephemeral, NULL);
  guint8 premaster[32];
  guint8 block[2 * KEY_LEN + 2 * IV_LEN];
  gsize len = sizeof (premaster);
  gboolean ok;

  if (!ctx ||
      EVP_PKEY_derive_init (ctx) <= 0 ||
      EVP_PKEY_derive_set_peer (ctx, self->sensor_key) <= 0 ||
      EVP_PKEY_derive (ctx, premaster, &len) <= 0)
    {
      g_propagate_error (error, synatudor_openssl_error ("TLS key agreement"));
      return FALSE;
    }

  ok = synatudor_tls_prf ("SHA384", premaster, len, "master secret",
                          self->randoms, sizeof (self->randoms),
                          self->master, MASTER_LEN, error) &&
       synatudor_tls_prf ("SHA384", self->master, MASTER_LEN, "key expansion",
                          self->randoms, sizeof (self->randoms),
                          block, sizeof (block), error);

  if (ok)
    {
      memcpy (self->tx.key, block, KEY_LEN);
      memcpy (self->rx.key, block + KEY_LEN, KEY_LEN);
      memcpy (self->tx.iv, block + 2 * KEY_LEN, IV_LEN);
      memcpy (self->rx.iv, block + 2 * KEY_LEN + IV_LEN, IV_LEN);
    }

  OPENSSL_cleanse (premaster, sizeof (premaster));
  OPENSSL_cleanse (block, sizeof (block));
  return ok;
}

/* Certificate, ClientKeyExchange, CertificateVerify, ChangeCipherSpec, Finished */
static GBytes *
client_reply (SynatudorTls *self, GError **error)
{
  g_autoptr(GByteArray) cert = g_byte_array_new ();
  g_autoptr(GByteArray) msgs = g_byte_array_new ();
  g_autoptr(GByteArray) finished = g_byte_array_new ();
  g_autoptr(GByteArray) out = g_byte_array_new ();
  g_autoptr(EVP_PKEY) ephemeral = NULL;
  g_autoptr(EVP_MD_CTX) md = EVP_MD_CTX_new ();
  unsigned char *point = NULL;
  gsize point_len;
  guint8 signature[80];
  gsize signature_len = sizeof (signature);
  guint8 verify[VERIFY_LEN];
  const guint8 one = 1;
  gsize cert_len = g_bytes_get_size (self->host_cert);
  gboolean emulation = fpi_device_emulation_mode_enabled (NULL);
  /* nonstandard: both lengths are the same and two extra bytes follow */
  guint8 cert_header[8] = {
    cert_len >> 16, cert_len >> 8, cert_len,
    cert_len >> 16, cert_len >> 8, cert_len,
  };

  if (emulation)
    {
      EVP_PKEY_up_ref (self->host_key);
      ephemeral = self->host_key;
    }
  else
    {
      ephemeral = EVP_EC_gen ("P-256");
    }

  g_byte_array_append (cert, cert_header, sizeof (cert_header));
  g_byte_array_append (cert, g_bytes_get_data (self->host_cert, NULL), cert_len);
  append_message (self, msgs, MSG_CERTIFICATE, cert->data, cert->len);

  point_len = ephemeral ? EVP_PKEY_get1_encoded_public_key (ephemeral, &point) : 0;
  if (point_len == 0)
    {
      g_propagate_error (error, synatudor_openssl_error ("TLS ephemeral key"));
      return NULL;
    }
  /* nonstandard: the point has no length prefix */
  append_message (self, msgs, MSG_CLIENT_KEY_EXCHANGE, point, point_len);
  OPENSSL_free (point);

  if (emulation)
    {
      memset (signature, 0, sizeof (signature));
    }
  else if (!md ||
           EVP_DigestSignInit (md, NULL, EVP_sha256 (), NULL, self->host_key) <= 0 ||
           EVP_DigestSign (md, signature, &signature_len,
                           self->transcript->data, self->transcript->len) <= 0)
    {
      g_propagate_error (error, synatudor_openssl_error ("TLS handshake signature"));
      return NULL;
    }
  append_message (self, msgs, MSG_CERTIFICATE_VERIFY, signature, signature_len);

  if (!derive_keys (self, ephemeral, error) ||
      !finished_data (self, "client finished", verify, error))
    return NULL;
  append_message (self, finished, MSG_FINISHED, verify, sizeof (verify));

  if (!append_record (self, out, RECORD_HANDSHAKE, msgs->data, msgs->len, error) ||
      !append_record (self, out, RECORD_CHANGE_CIPHER_SPEC, &one, 1, error))
    return NULL;

  self->tx.encrypted = TRUE;
  if (!append_record (self, out, RECORD_HANDSHAKE, finished->data, finished->len, error))
    return NULL;

  return g_byte_array_free_to_bytes (g_steal_pointer (&out));
}

static gboolean
handle_message (SynatudorTls *self,
                guint8        type,
                const guint8 *body,
                gsize         len,
                GBytes      **reply,
                GError      **error)
{
  FpiByteReader reader;
  const guint8 *random;
  guint8 session_len, compression, verify[VERIFY_LEN];
  guint16 suite;

  fpi_byte_reader_init (&reader, body, len);
  append_message (self, NULL, type, body, len);

  if (type == MSG_SERVER_HELLO && self->state == STATE_WAIT_SERVER_HELLO)
    {
      /* nonstandard: the version is 0x0383, so it is not checked */
      if (!fpi_byte_reader_skip (&reader, 2) ||
          !fpi_byte_reader_get_data (&reader, RANDOM_LEN, &random) ||
          !fpi_byte_reader_get_uint8 (&reader, &session_len) ||
          !fpi_byte_reader_skip (&reader, session_len) ||
          !fpi_byte_reader_get_uint16_be (&reader, &suite) ||
          !fpi_byte_reader_get_uint8 (&reader, &compression) ||
          suite != 0xc02e || compression != 0)
        {
          g_propagate_error (error, proto_error ("unsupported server hello"));
          return FALSE;
        }

      memcpy (self->randoms + RANDOM_LEN, random, RANDOM_LEN);
      self->state = STATE_WAIT_CERTIFICATE_REQUEST;
      return TRUE;
    }

  if (type == MSG_CERTIFICATE_REQUEST && self->state == STATE_WAIT_CERTIFICATE_REQUEST)
    {
      /* One certificate type: ecdsa_sign */
      if (len < 2 || body[0] != 1 || body[1] != 64)
        {
          g_propagate_error (error, proto_error ("unsupported certificate request"));
          return FALSE;
        }

      self->state = STATE_WAIT_SERVER_HELLO_DONE;
      return TRUE;
    }

  if (type == MSG_SERVER_HELLO_DONE && self->state == STATE_WAIT_SERVER_HELLO_DONE)
    {
      *reply = client_reply (self, error);
      self->state = STATE_WAIT_CHANGE_CIPHER_SPEC;
      return *reply != NULL;
    }

  if (type == MSG_FINISHED && self->state == STATE_WAIT_FINISHED)
    {
      if (!finished_data (self, "server finished", verify, error))
        return FALSE;

      if (len != VERIFY_LEN || CRYPTO_memcmp (verify, body, VERIFY_LEN) != 0)
        {
          g_propagate_error (error, proto_error ("sensor could not be authenticated"));
          return FALSE;
        }

      self->state = STATE_ESTABLISHED;
      return TRUE;
    }

  g_propagate_error (error, proto_error ("unexpected handshake message"));
  return FALSE;
}

/* Handles a flight from the sensor. The reply is only set if something needs to
 * be sent back. */
gboolean
synatudor_tls_handshake (SynatudorTls *self,
                         const guint8 *data,
                         gsize         len,
                         GBytes      **reply,
                         GError      **error)
{
  FpiByteReader reader;

  *reply = NULL;
  fpi_byte_reader_init (&reader, data, len);

  while (fpi_byte_reader_get_remaining (&reader) > 0)
    {
      g_autoptr(GBytes) record = NULL;
      FpiByteReader msgs;
      const guint8 *content;
      gsize content_len;
      guint8 type;

      record = read_record (self, &reader, &type, error);
      if (!record)
        return FALSE;
      content = g_bytes_get_data (record, &content_len);

      if (type == RECORD_ALERT)
        {
          g_propagate_error (error, alert_error (record));
          return FALSE;
        }

      if (type == RECORD_CHANGE_CIPHER_SPEC && self->state == STATE_WAIT_CHANGE_CIPHER_SPEC)
        {
          self->rx.encrypted = TRUE;
          self->state = STATE_WAIT_FINISHED;
          continue;
        }

      if (type != RECORD_HANDSHAKE)
        {
          g_propagate_error (error, proto_error ("unexpected record"));
          return FALSE;
        }

      fpi_byte_reader_init (&msgs, content, content_len);
      while (fpi_byte_reader_get_remaining (&msgs) > 0)
        {
          const guint8 *body;
          guint32 body_len;
          guint8 msg_type;

          if (!fpi_byte_reader_get_uint8 (&msgs, &msg_type) ||
              !fpi_byte_reader_get_uint24_be (&msgs, &body_len) ||
              !fpi_byte_reader_get_data (&msgs, body_len, &body))
            {
              g_propagate_error (error, proto_error ("invalid handshake message"));
              return FALSE;
            }

          if (!handle_message (self, msg_type, body, body_len, reply, error))
            return FALSE;
        }
    }

  if (!*reply && !synatudor_tls_is_established (self))
    {
      g_propagate_error (error, proto_error ("handshake did not complete"));
      return FALSE;
    }

  return TRUE;
}

GBytes *
synatudor_tls_wrap (SynatudorTls *self,
                    guint8        type,
                    const guint8 *data,
                    gsize         len,
                    GError      **error)
{
  g_autoptr(GByteArray) out = g_byte_array_new ();

  g_return_val_if_fail (synatudor_tls_is_established (self), NULL);

  if (!append_record (self, out, type, data, len, error))
    return NULL;

  return g_byte_array_free_to_bytes (g_steal_pointer (&out));
}

GBytes *
synatudor_tls_unwrap (SynatudorTls *self, const guint8 *data, gsize len, GError **error)
{
  g_autoptr(GByteArray) out = g_byte_array_new ();
  FpiByteReader reader;

  g_return_val_if_fail (synatudor_tls_is_established (self), NULL);

  fpi_byte_reader_init (&reader, data, len);
  while (fpi_byte_reader_get_remaining (&reader) > 0)
    {
      g_autoptr(GBytes) record = NULL;
      guint8 type;

      record = read_record (self, &reader, &type, error);
      if (!record)
        return NULL;

      if (type != SYNATUDOR_TLS_APPLICATION_DATA)
        {
          g_propagate_error (error, type == RECORD_ALERT ? alert_error (record) :
                             proto_error ("unexpected record"));
          return NULL;
        }

      g_byte_array_append (out, g_bytes_get_data (record, NULL), g_bytes_get_size (record));
    }

  return g_byte_array_free_to_bytes (g_steal_pointer (&out));
}
