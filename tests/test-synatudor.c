/*
 * Unit tests for the synatudor driver, using a simulated sensor
 *
 * Copyright (C) 2026 Jonas Veit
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

#include <glib.h>
#include <glib/gstdio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/rand.h>

#include "drivers_api.h"
#include "drivers/synatudor/synatudor-pairing.h"
#include "drivers/synatudor/synatudor-tls.h"

#define CERT_COORDS_OFFSET 4
#define CERT_SIG_OFFSET 142

/* A certificate of a real sensor with key flag, without the zero padding */
static const guint8 sensor_cert_x[32] = {
  0x32, 0x29, 0x44, 0x49, 0x1e, 0x0e, 0x65, 0x4d, 0x1f, 0x49, 0xe7, 0x23,
  0xa2, 0x33, 0x25, 0x0f, 0x09, 0x9d, 0xdb, 0x99, 0x47, 0xdb, 0xb2, 0x99,
  0x27, 0x4f, 0xe6, 0xb1, 0x6d, 0x6c, 0x88, 0x3f,
};
static const guint8 sensor_cert_y[32] = {
  0x4e, 0xbf, 0x09, 0x77, 0x46, 0x48, 0x52, 0x1e, 0xee, 0x9b, 0x75, 0x45,
  0x0b, 0x7d, 0x86, 0xb3, 0x2e, 0xa9, 0x8c, 0x11, 0xfc, 0xf3, 0xf4, 0xd5,
  0x65, 0xa2, 0x3c, 0x30, 0x4b, 0x18, 0xbd, 0x86,
};
static const guint8 sensor_cert_sig[] = {
  0x47, 0x00,
  0x30, 0x45, 0x02, 0x20, 0x04, 0x01, 0x61, 0x18, 0xe2, 0x32, 0xd4, 0xc1,
  0xb3, 0x69, 0xd3, 0x20, 0x48, 0x08, 0x36, 0x19, 0xfd, 0x7c, 0x66, 0x5b,
  0x37, 0x2e, 0x13, 0xb3, 0xcf, 0x24, 0xb7, 0xe1, 0xc8, 0xbb, 0x12, 0x29,
  0x02, 0x21, 0x00, 0xdc, 0x4b, 0x3b, 0xdd, 0xff, 0x2b, 0x50, 0x4e, 0x85,
  0xed, 0xba, 0x2d, 0x22, 0xb5, 0xe8, 0xb2, 0x1b, 0x7a, 0x89, 0x05, 0xdb,
  0x1a, 0x0c, 0x52, 0xf4, 0xd0, 0xe4, 0x5b, 0xd4, 0x06, 0x25, 0xca,
};

/* Key which has to sign the host certificates */
static const char host_ca_key[] =
  "e8a2a2b6656254d6acb0ef479cae4140c7e8e260db3f642e35d4099c01b36a86";

static void
fill_sensor_cert (guint8 *cert)
{
  const guint8 header[] = { 0x3f, 0x5f, 0x17, 0x00 };

  memset (cert, 0, SYNATUDOR_CERT_LEN);
  memcpy (cert, header, sizeof (header));
  memcpy (cert + 4, sensor_cert_x, 32);
  memcpy (cert + 72, sensor_cert_y, 32);
  memcpy (cert + CERT_SIG_OFFSET, sensor_cert_sig, sizeof (sensor_cert_sig));
}

/* Certificates as in the reply to the pairing command */
static void
fill_pair_reply (SynatudorPairing *pairing, guint8 *certs)
{
  g_autoptr(GError) error = NULL;
  g_autoptr(GBytes) request = synatudor_pairing_create_request (pairing, &error);

  g_assert_no_error (error);
  g_assert_cmpuint (g_bytes_get_size (request), ==, SYNATUDOR_CERT_LEN);
  memcpy (certs, g_bytes_get_data (request, NULL), SYNATUDOR_CERT_LEN);
  fill_sensor_cert (certs + SYNATUDOR_CERT_LEN);
}

/* Simulated sensor ======================================================== */

typedef struct
{
  EVP_PKEY   *key;
  EVP_PKEY   *host_key;
  GBytes     *host_cert;
  GByteArray *transcript;
  guint8      randoms[64];
  guint8      master[48];
  guint8      keys[72];
  guint64     rx_seq;
  guint64     tx_seq;
} Sensor;

static Sensor *
sensor_new (SynatudorPairing *pairing)
{
  Sensor *sensor = g_new0 (Sensor, 1);

  sensor->key = EVP_EC_gen ("P-256");
  sensor->host_key = pairing->host_key;
  sensor->host_cert = pairing->host_cert;
  sensor->transcript = g_byte_array_new ();
  return sensor;
}

static void
sensor_free (Sensor *sensor)
{
  EVP_PKEY_free (sensor->key);
  g_byte_array_unref (sensor->transcript);
  g_free (sensor);
}
G_DEFINE_AUTOPTR_CLEANUP_FUNC (Sensor, sensor_free)

static void
add_record (GByteArray *out, guint8 type, const guint8 *data, gsize len)
{
  guint8 header[] = { type, 3, 3, len >> 8, len };

  g_byte_array_append (out, header, sizeof (header));
  g_byte_array_append (out, data, len);
}

/* Checks the header and returns the body of the record at offset */
static const guint8 *
next_record (GBytes *data, gsize *offset, guint8 type, gsize *len)
{
  gsize total;
  const guint8 *record = g_bytes_get_data (data, &total);

  record += *offset;
  g_assert_cmpuint (*offset + 5, <=, total);
  g_assert_cmpuint (record[0], ==, type);
  g_assert_cmpuint (record[1], ==, 3);
  g_assert_cmpuint (record[2], ==, 3);
  *len = record[3] << 8 | record[4];
  *offset += 5 + *len;
  g_assert_cmpuint (*offset, <=, total);
  return record + 5;
}

static void
sensor_gcm (Sensor *sensor, gboolean encrypt, guint8 type, const guint8 *nonce,
            const guint8 *in, gsize len, guint8 *out, guint8 *tag)
{
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new ();
  guint64 seq = GUINT64_TO_BE (encrypt ? sensor->tx_seq++ : sensor->rx_seq++);
  guint8 iv[12], aad[13] = { 0, 0, 0, 0, 0, 0, 0, 0, type, 3, 3, len >> 8, len };
  int n;

  memcpy (aad, &seq, 8);
  memcpy (iv, sensor->keys + (encrypt ? 68 : 64), 4);
  memcpy (iv + 4, nonce, 8);

  g_assert_true (EVP_CipherInit_ex (ctx, EVP_aes_256_gcm (), NULL,
                                    sensor->keys + (encrypt ? 32 : 0), iv, encrypt));
  g_assert_true (EVP_CipherUpdate (ctx, NULL, &n, aad, sizeof (aad)));
  g_assert_true (EVP_CipherUpdate (ctx, out, &n, in, len));
  if (!encrypt)
    g_assert_true (EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_SET_TAG, 16, tag));
  g_assert_cmpint (EVP_CipherFinal_ex (ctx, out + n, &n), >, 0);
  if (encrypt)
    g_assert_true (EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_GET_TAG, 16, tag));
  EVP_CIPHER_CTX_free (ctx);
}

static GBytes *
sensor_decrypt (Sensor *sensor, GBytes *data, gsize *offset, guint8 type)
{
  gsize len;
  const guint8 *body = next_record (data, offset, type, &len);
  guint8 *plain;

  g_assert_cmpuint (len, >=, 24);
  plain = g_malloc (len);
  sensor_gcm (sensor, FALSE, type, body, body + 8, len - 24, plain, (guint8 *) body + len - 16);
  return g_bytes_new_take (plain, len - 24);
}

static void
sensor_encrypt (Sensor *sensor, GByteArray *out, guint8 type, const guint8 *data, gsize len)
{
  g_autofree guint8 *body = g_malloc (len + 24);

  RAND_bytes (body, 8);
  sensor_gcm (sensor, TRUE, type, body, data, len, body + 8, body + 8 + len);
  add_record (out, type, body, len + 24);
}

static GByteArray *
sensor_hello (Sensor *sensor, GBytes *client_hello)
{
  const guint8 expected_tail[] = {
    7, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x02, 0xc0, 0x2e, 0x00,
    0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x17, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
  };
  guint8 msgs[4 + 2 + 32 + 1 + 7 + 2 + 1 + 4 + 4 + 4] = { 2, 0, 0, 45, 0x03, 0x83 };
  const guint8 tail[] = { 0xc0, 0x2e, 0, 13, 0, 0, 4, 1, 64, 0, 0, 14, 0, 0, 0 };
  GByteArray *out = g_byte_array_new ();
  gsize offset = 0, len;
  const guint8 *hello = next_record (client_hello, &offset, 0x16, &len);

  g_assert_cmpuint (offset, ==, g_bytes_get_size (client_hello));
  g_assert_cmpuint (len, ==, 4 + 2 + 32 + sizeof (expected_tail));
  g_assert_cmpuint (hello[0], ==, 1);
  g_assert_cmpuint (hello[3], ==, len - 4);
  g_assert_cmpmem (hello + 38, len - 38, expected_tail, sizeof (expected_tail));
  memcpy (sensor->randoms, hello + 6, 32);
  RAND_bytes (sensor->randoms + 32, 32);

  memcpy (msgs + 6, sensor->randoms + 32, 32);
  msgs[38] = 7;
  memcpy (msgs + 46, tail, sizeof (tail));
  g_byte_array_append (sensor->transcript, hello, len);
  g_byte_array_append (sensor->transcript, msgs, sizeof (msgs));

  add_record (out, 0x16, msgs, sizeof (msgs));
  return out;
}

static void
sensor_verify_data (Sensor *sensor, const char *label, guint8 *verify)
{
  guint8 hash[32];

  EVP_Digest (sensor->transcript->data, sensor->transcript->len, hash, NULL, EVP_sha256 (), NULL);
  g_assert_true (synatudor_tls_prf ("SHA384", sensor->master, 48, label, hash, 32,
                                    verify, 12, NULL));
}

/* Checks everything the client sends and returns ChangeCipherSpec and Finished */
static GByteArray *
sensor_finish (Sensor *sensor, GBytes *flight)
{
  GByteArray *out = g_byte_array_new ();
  gsize offset = 0, len, secret_len = 32;
  const guint8 *msgs = next_record (flight, &offset, 0x16, &len);
  const guint8 *ccs, *sig;
  gsize ccs_len, sig_len;
  const guint cert_msg_len = 4 + 8 + SYNATUDOR_CERT_LEN;
  guint8 secret[32], finished[16] = { 20, 0, 0, 12 };

  g_autoptr(GBytes) client_finished = NULL;
  g_autoptr(EVP_PKEY) peer = EVP_PKEY_new ();
  g_autoptr(EVP_PKEY_CTX) ctx = EVP_PKEY_CTX_new (sensor->key, NULL);
  g_autoptr(EVP_MD_CTX) md = EVP_MD_CTX_new ();

  g_assert_cmpuint (msgs[0], ==, 11);
  g_assert_cmpuint (msgs[2] << 8 | msgs[3], ==, cert_msg_len - 4);
  g_assert_cmpuint (msgs[5] << 8 | msgs[6], ==, SYNATUDOR_CERT_LEN);
  g_assert_cmpmem (msgs + 12, SYNATUDOR_CERT_LEN,
                   g_bytes_get_data (sensor->host_cert, NULL), SYNATUDOR_CERT_LEN);
  g_byte_array_append (sensor->transcript, msgs, cert_msg_len + 4 + 65);
  msgs += cert_msg_len;

  g_assert_cmpuint (msgs[0], ==, 16);
  g_assert_cmpuint (msgs[3], ==, 65);
  g_assert_true (EVP_PKEY_copy_parameters (peer, sensor->key));
  g_assert_true (EVP_PKEY_set1_encoded_public_key (peer, msgs + 4, 65));
  msgs += 4 + 65;

  g_assert_cmpuint (msgs[0], ==, 15);
  sig = msgs + 4;
  sig_len = msgs[3];
  g_assert_cmpuint (len, ==, cert_msg_len + 4 + 65 + 4 + sig_len);
  g_assert_true (EVP_DigestVerifyInit (md, NULL, EVP_sha256 (), NULL, sensor->host_key));
  g_assert_cmpint (EVP_DigestVerify (md, sig, sig_len, sensor->transcript->data,
                                     sensor->transcript->len), ==, 1);
  g_byte_array_append (sensor->transcript, msgs, 4 + sig_len);

  ccs = next_record (flight, &offset, 0x14, &ccs_len);
  g_assert_cmpuint (ccs_len, ==, 1);
  g_assert_cmpuint (ccs[0], ==, 1);

  g_assert_cmpint (EVP_PKEY_derive_init (ctx), >, 0);
  g_assert_cmpint (EVP_PKEY_derive_set_peer (ctx, peer), >, 0);
  g_assert_cmpint (EVP_PKEY_derive (ctx, secret, &secret_len), >, 0);
  g_assert_true (synatudor_tls_prf ("SHA384", secret, 32, "master secret",
                                    sensor->randoms, 64, sensor->master, 48, NULL));
  g_assert_true (synatudor_tls_prf ("SHA384", sensor->master, 48, "key expansion",
                                    sensor->randoms, 64, sensor->keys, 72, NULL));

  client_finished = sensor_decrypt (sensor, flight, &offset, 0x16);
  g_assert_cmpuint (offset, ==, g_bytes_get_size (flight));
  sensor_verify_data (sensor, "client finished", finished + 4);
  g_assert_cmpmem (g_bytes_get_data (client_finished, NULL),
                   g_bytes_get_size (client_finished), finished, sizeof (finished));

  sensor_verify_data (sensor, "server finished", finished + 4);
  add_record (out, 0x14, (const guint8 *) "\1", 1);
  sensor_encrypt (sensor, out, 0x16, finished, sizeof (finished));
  return out;
}

static SynatudorPairing *
paired (void)
{
  g_autoptr(GError) error = NULL;
  SynatudorPairing *pairing = synatudor_pairing_new (&error);
  guint8 certs[2 * SYNATUDOR_CERT_LEN];

  g_assert_no_error (error);
  fill_pair_reply (pairing, certs);
  g_assert_true (synatudor_pairing_set_certs (pairing, certs, TRUE, &error));
  g_assert_no_error (error);
  return pairing;
}

/* Runs the handshake until the last message of the sensor */
static GByteArray *
run_handshake (Sensor *sensor, SynatudorTls *tls)
{
  g_autoptr(GError) error = NULL;
  g_autoptr(GBytes) hello = NULL;
  g_autoptr(GBytes) reply = NULL;
  g_autoptr(GByteArray) sensor_msgs = NULL;

  hello = synatudor_tls_client_hello (tls, &error);
  g_assert_no_error (error);
  sensor_msgs = sensor_hello (sensor, hello);

  g_assert_true (synatudor_tls_handshake (tls, sensor_msgs->data, sensor_msgs->len, &reply, &error));
  g_assert_no_error (error);
  g_assert_nonnull (reply);
  g_assert_false (synatudor_tls_is_established (tls));
  return sensor_finish (sensor, reply);
}

/* TLS ===================================================================== */

static void
test_tls_session (void)
{
  g_autoptr(SynatudorPairing) pairing = paired ();
  g_autoptr(Sensor) sensor = sensor_new (pairing);
  g_autoptr(SynatudorTls) tls = synatudor_tls_new (pairing->host_key, pairing->host_cert, sensor->key);
  g_autoptr(GByteArray) finished = run_handshake (sensor, tls);
  g_autoptr(GBytes) reply = NULL;
  g_autoptr(GError) error = NULL;

  g_assert_true (synatudor_tls_handshake (tls, finished->data, finished->len, &reply, &error));
  g_assert_no_error (error);
  g_assert_null (reply);
  g_assert_true (synatudor_tls_is_established (tls));

  /* Several commands, to check the sequence numbers */
  for (guint8 i = 0; i < 5; i++)
    {
      g_autoptr(GByteArray) wrapped_reply = g_byte_array_new ();
      g_autoptr(GBytes) wrapped = NULL;
      g_autoptr(GBytes) cmd = NULL;
      g_autoptr(GBytes) plain = NULL;
      const guint8 data[] = { 0x9e, i };
      gsize offset = 0;

      wrapped = synatudor_tls_wrap (tls, SYNATUDOR_TLS_APPLICATION_DATA, data, 2, &error);
      g_assert_no_error (error);
      g_assert_cmpuint (g_bytes_get_size (wrapped), ==, 2 + SYNATUDOR_TLS_OVERHEAD);
      cmd = sensor_decrypt (sensor, wrapped, &offset, 0x17);
      g_assert_cmpmem (g_bytes_get_data (cmd, NULL), g_bytes_get_size (cmd), data, 2);

      /* The reply may consist of several records */
      sensor_encrypt (sensor, wrapped_reply, 0x17, data, 2);
      sensor_encrypt (sensor, wrapped_reply, 0x17, data, 2);
      plain = synatudor_tls_unwrap (tls, wrapped_reply->data, wrapped_reply->len, &error);
      g_assert_no_error (error);
      g_assert_cmpuint (g_bytes_get_size (plain), ==, 4);
      g_assert_cmpmem ((const guint8 *) g_bytes_get_data (plain, NULL) + 2, 2, data, 2);
    }
}

static void
test_tls_bad_finished (void)
{
  g_autoptr(SynatudorPairing) pairing = paired ();
  g_autoptr(Sensor) sensor = sensor_new (pairing);
  g_autoptr(SynatudorTls) tls = synatudor_tls_new (pairing->host_key, pairing->host_cert, sensor->key);
  g_autoptr(GByteArray) finished = run_handshake (sensor, tls);
  g_autoptr(GBytes) reply = NULL;
  g_autoptr(GError) error = NULL;

  finished->data[finished->len - 1] ^= 1;
  g_assert_false (synatudor_tls_handshake (tls, finished->data, finished->len, &reply, &error));
  g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO);
  g_assert_false (synatudor_tls_is_established (tls));
}

static void
test_tls_bad_data (void)
{
  g_autoptr(SynatudorPairing) pairing = paired ();
  g_autoptr(Sensor) sensor = sensor_new (pairing);
  g_autoptr(SynatudorTls) tls = synatudor_tls_new (pairing->host_key, pairing->host_cert, sensor->key);
  g_autoptr(GByteArray) finished = run_handshake (sensor, tls);
  g_autoptr(GByteArray) replies = g_byte_array_new ();
  g_autoptr(GBytes) reply = NULL;
  g_autoptr(GError) error = NULL;

  g_assert_true (synatudor_tls_handshake (tls, finished->data, finished->len, &reply, &error));
  sensor_encrypt (sensor, replies, 0x17, (const guint8 *) "ab", 2);

  /* No truncated reply may crash or be accepted */
  for (gsize len = 1; len < replies->len; len++)
    {
      g_autoptr(GBytes) copy = g_bytes_new (replies->data, len);

      g_assert_null (synatudor_tls_unwrap (tls, g_bytes_get_data (copy, NULL), len, &error));
      g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO);
      g_clear_error (&error);
    }

  replies->data[14] ^= 1;
  g_assert_null (synatudor_tls_unwrap (tls, replies->data, replies->len, &error));
  g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO);
}

static void
test_tls_alert (void)
{
  g_autoptr(SynatudorPairing) pairing = paired ();
  g_autoptr(EVP_PKEY) sensor_key = EVP_EC_gen ("P-256");
  g_autoptr(SynatudorTls) tls = synatudor_tls_new (pairing->host_key, pairing->host_cert, sensor_key);
  g_autoptr(GBytes) hello = synatudor_tls_client_hello (tls, NULL);
  g_autoptr(GBytes) reply = NULL;
  g_autoptr(GError) error = NULL;
  const guint8 alert[] = { 0x15, 3, 3, 0, 2, 2, 40 };

  g_assert_nonnull (hello);
  g_assert_false (synatudor_tls_handshake (tls, alert, sizeof (alert), &reply, &error));
  g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO);
  g_assert_nonnull (strstr (error->message, "alert 40"));
}

/* Pairing ================================================================= */

static void
test_pairing_request (void)
{
  /* Repeat it, as leading zeros of the coordinates are rare */
  for (guint i = 0; i < 600; i++)
    {
      g_autoptr(GError) error = NULL;
      g_autoptr(SynatudorPairing) pairing = synatudor_pairing_new (&error);
      g_autoptr(GBytes) request = synatudor_pairing_create_request (pairing, &error);
      const guint8 *cert = g_bytes_get_data (request, NULL);
      const guint8 header[] = { 0x3f, 0x5f, 23, 0 };
      guint8 point[65];
      gsize len;

      g_assert_no_error (error);
      g_assert_cmpmem (cert, 4, header, 4);
      g_assert_true (EVP_PKEY_get_octet_string_param (pairing->host_key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                                      point, sizeof (point), &len));
      for (guint j = 0; j < 32; j++)
        {
          g_assert_cmpuint (cert[4 + j], ==, point[32 - j]);
          g_assert_cmpuint (cert[72 + j], ==, point[64 - j]);
        }
      for (guint j = 0; j < 36; j++)
        g_assert_cmpuint (cert[36 + j] | cert[104 + j], ==, 0);
      g_assert_cmpuint (cert[140] | cert[141] | cert[143], ==, 0);

      if (i == 0)
        {
          EC_GROUP *group = EC_GROUP_new_by_curve_name (NID_X9_62_prime256v1);
          EC_POINT *pub = EC_POINT_new (group);
          BIGNUM *priv = NULL;
          guint8 ca_point[65];
          g_autoptr(EVP_PKEY) ca = EVP_PKEY_new ();
          g_autoptr(EVP_MD_CTX) md = EVP_MD_CTX_new ();

          BN_hex2bn (&priv, host_ca_key);
          g_assert_true (EC_POINT_mul (group, pub, priv, NULL, NULL, NULL));
          g_assert_cmpuint (EC_POINT_point2oct (group, pub, POINT_CONVERSION_UNCOMPRESSED,
                                                ca_point, 65, NULL), ==, 65);
          g_assert_true (EVP_PKEY_copy_parameters (ca, pairing->host_key));
          g_assert_true (EVP_PKEY_set1_encoded_public_key (ca, ca_point, 65));
          g_assert_true (EVP_DigestVerifyInit (md, NULL, EVP_sha256 (), NULL, ca));
          g_assert_cmpint (EVP_DigestVerify (md, cert + 144, cert[142], cert, 142), ==, 1);
          BN_free (priv);
          EC_POINT_free (pub);
          EC_GROUP_free (group);
        }
    }
}

static void
test_pairing_certs (void)
{
  g_autoptr(GError) error = NULL;
  g_autoptr(SynatudorPairing) pairing = synatudor_pairing_new (&error);
  g_autoptr(SynatudorPairing) other = synatudor_pairing_new (&error);
  guint8 certs[2 * SYNATUDOR_CERT_LEN];

  fill_pair_reply (pairing, certs);
  g_assert_true (synatudor_pairing_set_certs (pairing, certs, TRUE, &error));
  g_assert_no_error (error);

  /* Signed with the other Synaptics key */
  g_assert_false (synatudor_pairing_set_certs (pairing, certs, FALSE, &error));
  g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO);
  g_clear_error (&error);

  /* Sensor stored another host key */
  g_assert_false (synatudor_pairing_set_certs (other, certs, TRUE, &error));
  g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO);
  g_clear_error (&error);

  /* Forged sensor certificate */
  certs[SYNATUDOR_CERT_LEN + 4] ^= 1;
  g_assert_false (synatudor_pairing_set_certs (pairing, certs, TRUE, &error));
  g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO);
}

static void
assert_same_pairing (SynatudorPairing *a, SynatudorPairing *b)
{
  g_assert_nonnull (a);
  g_assert_cmpint (EVP_PKEY_eq (a->host_key, b->host_key), ==, 1);
  g_assert_cmpint (!a->host_cert, ==, !b->host_cert);
  if (a->host_cert)
    {
      g_assert_true (g_bytes_equal (a->host_cert, b->host_cert));
      g_assert_true (g_bytes_equal (a->sensor_cert, b->sensor_cert));
    }
}

static void
test_pairing_storage (void)
{
  g_autoptr(GError) error = NULL;
  g_autofree char *state = g_dir_make_tmp ("synatudor-XXXXXX", NULL);
  g_autofree char *state_list = g_strconcat (state, ":/nonexistent", NULL);
  g_autofree char *dir = g_build_filename (state, "0-synatudor", NULL);
  g_autofree char *file = g_build_filename (dir, "pairing.pem", NULL);
  g_autofree char *backup = g_build_filename (dir, "pairing.pem.bak", NULL);
  g_autoptr(SynatudorPairing) key_only = synatudor_pairing_new (NULL);
  g_autoptr(SynatudorPairing) complete = paired ();
  g_autofree char *before = NULL;
  g_autofree char *after = NULL;
  SynatudorPairing *loaded = NULL;
  GStatBuf info;

  g_setenv ("STATE_DIRECTORY", state_list, TRUE);

  /* Nothing stored yet */
  g_assert_true (synatudor_pairing_load (&loaded, &error));
  g_assert_no_error (error);
  g_assert_null (loaded);
  g_assert_false (g_file_test (dir, G_FILE_TEST_EXISTS));

  /* Before the sensor answered */
  g_assert_true (synatudor_pairing_save (key_only, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_stat (dir, &info), ==, 0);
  g_assert_cmpuint (info.st_mode & 0777, ==, 0700);
  g_assert_cmpint (g_stat (file, &info), ==, 0);
  g_assert_cmpuint (info.st_mode & 0777, ==, 0600);
  g_assert_cmpint (g_stat (backup, &info), ==, 0);
  g_assert_cmpuint (info.st_mode & 0777, ==, 0600);
  g_assert_true (synatudor_pairing_load (&loaded, &error));
  assert_same_pairing (loaded, key_only);
  g_clear_pointer (&loaded, synatudor_pairing_free);

  /* Interrupted after only the backup was updated */
  g_assert_true (g_file_get_contents (file, &before, NULL, NULL));
  g_assert_true (synatudor_pairing_save (complete, &error));
  g_assert_true (g_file_set_contents (file, before, -1, NULL));
  g_assert_true (synatudor_pairing_load (&loaded, &error));
  assert_same_pairing (loaded, complete);
  g_clear_pointer (&loaded, synatudor_pairing_free);

  /* Only one copy left */
  g_assert_cmpint (g_unlink (backup), ==, 0);
  g_assert_true (synatudor_pairing_load (&loaded, &error));
  assert_same_pairing (loaded, complete);
  g_clear_pointer (&loaded, synatudor_pairing_free);
  g_assert_cmpint (g_rename (file, backup), ==, 0);
  g_assert_true (synatudor_pairing_load (&loaded, &error));
  assert_same_pairing (loaded, complete);
  g_clear_pointer (&loaded, synatudor_pairing_free);
  g_assert_true (g_file_test (file, G_FILE_TEST_EXISTS));

  /* Damaged file is restored */
  g_assert_true (g_file_set_contents (file, "damaged", -1, NULL));
  g_test_expect_message ("libfprint-synatudor", G_LOG_LEVEL_WARNING, "*damaged*");
  g_assert_true (synatudor_pairing_load (&loaded, &error));
  g_test_assert_expected_messages ();
  assert_same_pairing (loaded, complete);
  g_clear_pointer (&loaded, synatudor_pairing_free);

  /* It must never look like there is no key if both are damaged */
  g_assert_true (g_file_set_contents (file, "damaged", -1, NULL));
  g_assert_true (g_file_set_contents (backup, "", -1, NULL));
  g_test_expect_message ("libfprint-synatudor", G_LOG_LEVEL_WARNING, "*damaged*");
  g_test_expect_message ("libfprint-synatudor", G_LOG_LEVEL_WARNING, "*damaged*");
  g_assert_false (synatudor_pairing_load (&loaded, &error));
  g_test_assert_expected_messages ();
  g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL);
  g_assert_null (loaded);
  g_clear_error (&error);
  g_assert_true (g_file_get_contents (file, &after, NULL, NULL));
  g_assert_cmpstr (after, ==, "damaged");

  /* Not writable */
  g_unlink (file);
  g_unlink (backup);
  g_rmdir (dir);
  g_assert_true (g_file_set_contents (dir, "", 0, NULL));
  g_assert_false (synatudor_pairing_save (complete, &error));
  g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL);

  g_unlink (dir);
  g_assert_cmpint (g_rmdir (state), ==, 0);
  g_unsetenv ("STATE_DIRECTORY");
}

int
main (int argc, char *argv[])
{
  /* Use real random numbers and signatures */
  g_unsetenv ("FP_DEVICE_EMULATION");

  g_test_init (&argc, &argv, NULL);

  g_test_add_func ("/synatudor/tls/session", test_tls_session);
  g_test_add_func ("/synatudor/tls/bad-finished", test_tls_bad_finished);
  g_test_add_func ("/synatudor/tls/bad-data", test_tls_bad_data);
  g_test_add_func ("/synatudor/tls/alert", test_tls_alert);
  g_test_add_func ("/synatudor/pairing/request", test_pairing_request);
  g_test_add_func ("/synatudor/pairing/certs", test_pairing_certs);
  g_test_add_func ("/synatudor/pairing/storage", test_pairing_storage);

  return g_test_run ();
}
