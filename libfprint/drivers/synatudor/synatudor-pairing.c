/*
 * Pairing data of Synaptics Tudor sensors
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
#include "fpi-byte-utils.h"
#include "synatudor-pairing.h"
#include "synatudor-tls.h"

#include <errno.h>
#include <glib/gstdio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>

/* Certificate layout, integers and coordinates are little endian:
 *   0 magic, 2 curve, 4 X, 72 Y, 140 padding, 141 type,
 *   142 signature length, 144 signature */
#define CERT_MAGIC 0x5f3f
#define CERT_CURVE 23
#define CERT_X 4
#define CERT_Y 72
#define CERT_COORD_LEN 68
#define CERT_SIGNED_LEN 142
#define CERT_SIG_LEN 142
#define CERT_SIG 144
#define CERT_MAX_SIG_LEN (SYNATUDOR_CERT_LEN - CERT_SIG)
#define EC_LEN 32

#define PEM_HOST_CERT "SYNATUDOR HOST CERTIFICATE"
#define PEM_SENSOR_CERT "SYNATUDOR SENSOR CERTIFICATE"

/* Synaptics keys which sign the sensor certificates of firmware 10.1 */
static const guint8 sensor_ca[2][1 + 2 * EC_LEN] = {
  {
    0x04,
    0x33, 0xd6, 0x20, 0x8c, 0xa5, 0xf5, 0xda, 0x82, 0x4b, 0x46, 0xea, 0x1c,
    0xa2, 0x5e, 0x67, 0x32, 0x7e, 0xfc, 0x0c, 0x4c, 0xe9, 0x37, 0xd9, 0xd8,
    0x44, 0x12, 0x0d, 0x6c, 0xc0, 0x8b, 0xfe, 0x5d,
    0xb9, 0x55, 0xe1, 0x81, 0xfc, 0x4b, 0xf6, 0xc6, 0x2b, 0x91, 0xaf, 0xcd,
    0xf3, 0xb6, 0x1e, 0xc7, 0x18, 0xdc, 0xe7, 0x08, 0x47, 0x42, 0xc4, 0x1f,
    0x57, 0xc1, 0xf0, 0x77, 0x7c, 0x34, 0xa0, 0xfd,
  },
  /* used if the key flag is set */
  {
    0x04,
    0xcb, 0x65, 0x62, 0x93, 0xb9, 0x70, 0x18, 0x06, 0xae, 0x3b, 0x1a, 0x52,
    0x08, 0xe4, 0x69, 0xf4, 0x65, 0xa6, 0xa5, 0x19, 0x5b, 0xd8, 0xb7, 0xe3,
    0x9f, 0x23, 0x65, 0x06, 0x11, 0xdc, 0xdf, 0xdc,
    0xa7, 0x00, 0x42, 0x4e, 0xe0, 0x97, 0xb3, 0xc1, 0x59, 0xbe, 0x79, 0x10,
    0x89, 0x50, 0x2f, 0x40, 0xba, 0x57, 0x1e, 0xca, 0x91, 0xb1, 0x06, 0xb4,
    0x88, 0x1f, 0x19, 0x63, 0x7e, 0x44, 0xbf, 0xdc,
  },
};

G_DEFINE_AUTOPTR_CLEANUP_FUNC (BIO, BIO_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (BIGNUM, BN_clear_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (OSSL_PARAM, OSSL_PARAM_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (OSSL_PARAM_BLD, OSSL_PARAM_BLD_free)

static GError *
cert_error (const char *msg)
{
  return fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO, "Pairing certificate %s", msg);
}

SynatudorPairing *
synatudor_pairing_new (GError **error)
{
  g_autoptr(SynatudorPairing) self = g_new0 (SynatudorPairing, 1);

  self->host_key = EVP_EC_gen ("P-256");
  if (!self->host_key)
    {
      g_propagate_error (error, synatudor_openssl_error ("Key generation"));
      return NULL;
    }

  return g_steal_pointer (&self);
}

void
synatudor_pairing_free (SynatudorPairing *self)
{
  EVP_PKEY_free (self->host_key);
  g_clear_pointer (&self->host_cert, g_bytes_unref);
  g_clear_pointer (&self->sensor_cert, g_bytes_unref);
  g_free (self);
}

/* Storage ================================================================= */

/* The key is kept next to the prints of fprintd, whose sandbox does not allow
 * writing anywhere else. fprintd takes each entry in there for a user name, so
 * use one which is not valid for users. */
static char *
pairing_path (const char *name)
{
  const char *state_dir = g_getenv ("STATE_DIRECTORY");

  g_auto(GStrv) dirs = g_strsplit (state_dir ? state_dir : "", ":", 2);

  return g_build_filename (dirs[0] ? dirs[0] : "/var/lib/fprint", "0-synatudor", name, NULL);
}

char *
synatudor_pairing_get_dir (void)
{
  return pairing_path (NULL);
}

static SynatudorPairing *
pairing_parse (const char *pem, gsize len)
{
  g_autoptr(SynatudorPairing) self = g_new0 (SynatudorPairing, 1);
  g_autoptr(BIO) bio = BIO_new_mem_buf (pem, len);
  char *name, *header;
  unsigned char *data;
  long data_len;

  while (bio && PEM_read_bio (bio, &name, &header, &data, &data_len) > 0)
    {
      const unsigned char *p = data;

      if (g_str_equal (name, PEM_STRING_PKCS8INF) && !self->host_key)
        self->host_key = d2i_AutoPrivateKey (NULL, &p, data_len);
      else if (g_str_equal (name, PEM_HOST_CERT) && !self->host_cert)
        self->host_cert = g_bytes_new (data, data_len);
      else if (g_str_equal (name, PEM_SENSOR_CERT) && !self->sensor_cert)
        self->sensor_cert = g_bytes_new (data, data_len);

      OPENSSL_free (name);
      OPENSSL_free (header);
      OPENSSL_clear_free (data, data_len);
    }
  ERR_clear_error ();

  if (!self->host_key ||
      !self->host_cert != !self->sensor_cert ||
      (self->host_cert && g_bytes_get_size (self->host_cert) != SYNATUDOR_CERT_LEN) ||
      (self->sensor_cert && g_bytes_get_size (self->sensor_cert) != SYNATUDOR_CERT_LEN))
    return NULL;

  return g_steal_pointer (&self);
}

/* Returns FALSE if the file exists but cannot be read. An unusable file only
 * sets damaged, so that the other copy can be tried. */
static gboolean
load_file (const char *name, SynatudorPairing **pairing, gboolean *damaged, GError **error)
{
  g_autofree char *path = pairing_path (name);
  g_autofree char *pem = NULL;

  g_autoptr(GError) local_error = NULL;
  gsize len;

  if (!g_file_get_contents (path, &pem, &len, &local_error))
    {
      if (g_error_matches (local_error, G_FILE_ERROR, G_FILE_ERROR_NOENT))
        return TRUE;

      g_propagate_error (error, fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                          "Cannot read pairing key: %s",
                                                          local_error->message));
      return FALSE;
    }

  *pairing = pairing_parse (pem, len);
  OPENSSL_cleanse (pem, len);
  if (!*pairing)
    {
      fp_warn ("Pairing key %s is damaged", path);
      *damaged = TRUE;
    }

  return TRUE;
}

static gboolean
save_file (SynatudorPairing *self, const char *name, GError **error)
{
  g_autofree char *path = pairing_path (name);
  g_autofree char *dir = g_path_get_dirname (path);

  g_autoptr(GError) local_error = NULL;
  g_autoptr(BIO) bio = BIO_new (BIO_s_mem ());
  char *pem;
  long len;

  if (!bio ||
      PEM_write_bio_PrivateKey (bio, self->host_key, NULL, NULL, 0, NULL, NULL) <= 0 ||
      (self->host_cert &&
       (PEM_write_bio (bio, PEM_HOST_CERT, "",
                       g_bytes_get_data (self->host_cert, NULL), SYNATUDOR_CERT_LEN) <= 0 ||
        PEM_write_bio (bio, PEM_SENSOR_CERT, "",
                       g_bytes_get_data (self->sensor_cert, NULL), SYNATUDOR_CERT_LEN) <= 0)))
    {
      g_propagate_error (error, synatudor_openssl_error ("Pairing key export"));
      return FALSE;
    }
  len = BIO_get_mem_data (bio, &pem);

  if (g_mkdir_with_parents (dir, 0700) < 0)
    {
      g_propagate_error (error, fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                          "Cannot create %s: %s",
                                                          dir, g_strerror (errno)));
      return FALSE;
    }

  if (!g_file_set_contents_full (path, pem, len,
                                 G_FILE_SET_CONTENTS_CONSISTENT | G_FILE_SET_CONTENTS_DURABLE,
                                 0600, &local_error))
    {
      g_propagate_error (error, fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                          "Cannot save pairing key: %s",
                                                          local_error->message));
      return FALSE;
    }

  return TRUE;
}

/* Sets pairing to NULL if there is no key yet. It is an error if a key exists
 * but is unusable, so that it never gets replaced silently. */
gboolean
synatudor_pairing_load (SynatudorPairing **pairing, GError **error)
{
  g_autoptr(SynatudorPairing) main_copy = NULL;
  g_autoptr(SynatudorPairing) backup = NULL;
  gboolean damaged = FALSE;

  *pairing = NULL;
  if (!load_file ("pairing.pem", &main_copy, &damaged, error) ||
      !load_file ("pairing.pem.bak", &backup, &damaged, error))
    return FALSE;

  /* The backup is written first, so it may be the only one with certificates */
  if (backup && (!main_copy || (!main_copy->host_cert && backup->host_cert)))
    {
      fp_info ("Restoring the pairing key from its backup");
      if (!save_file (backup, "pairing.pem", error))
        return FALSE;
      *pairing = g_steal_pointer (&backup);
      return TRUE;
    }

  if (!main_copy && damaged)
    {
      g_autofree char *dir = synatudor_pairing_get_dir ();

      g_propagate_error (error, fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                          "The pairing key in %s is damaged, "
                                                          "restore it from a copy", dir));
      return FALSE;
    }

  *pairing = g_steal_pointer (&main_copy);
  return TRUE;
}

gboolean
synatudor_pairing_save (SynatudorPairing *self, GError **error)
{
  return save_file (self, "pairing.pem.bak", error) &&
         save_file (self, "pairing.pem", error);
}

/* Certificates ============================================================ */

/* All Tudor drivers sign the host certificate with this key */
static EVP_PKEY *
host_signing_key (GError **error)
{
  static const guint8 secret[] = {
    0x71, 0x7c, 0xd7, 0x2d, 0x09, 0x62, 0xbc, 0x4a,
    0x28, 0x46, 0x13, 0x8d, 0xbb, 0x2c, 0x24, 0x19,
  };
  static const guint8 seed[] = {
    0x25, 0x12, 0xa7, 0x64, 0x07, 0x06, 0x5f, 0x38, 0x38,
    0x46, 0x13, 0x9d, 0x4b, 0xec, 0x20, 0x33, 0xaa, 0xaa,
  };

  g_autoptr(OSSL_PARAM_BLD) bld = OSSL_PARAM_BLD_new ();
  g_autoptr(OSSL_PARAM) params = NULL;
  g_autoptr(EVP_PKEY_CTX) ctx = EVP_PKEY_CTX_new_from_name (NULL, "EC", NULL);
  g_autoptr(BIGNUM) priv = NULL;
  EVP_PKEY *key = NULL;
  guint8 raw[EC_LEN];

  if (!synatudor_tls_prf ("SHA256", secret, sizeof (secret), "HS_KEY_PAIR_GEN",
                          seed, sizeof (seed), raw, sizeof (raw), error))
    return NULL;

  priv = BN_lebin2bn (raw, sizeof (raw), NULL);
  if (!bld || !ctx || !priv ||
      !OSSL_PARAM_BLD_push_utf8_string (bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0) ||
      !OSSL_PARAM_BLD_push_BN (bld, OSSL_PKEY_PARAM_PRIV_KEY, priv) ||
      !(params = OSSL_PARAM_BLD_to_param (bld)) ||
      EVP_PKEY_fromdata_init (ctx) <= 0 ||
      EVP_PKEY_fromdata (ctx, &key, EVP_PKEY_KEYPAIR, params) <= 0)
    {
      g_propagate_error (error, synatudor_openssl_error ("Host signing key"));
      return NULL;
    }

  return key;
}

static EVP_PKEY *
public_key_new (const guint8 *point, GError **error)
{
  g_autoptr(EVP_PKEY_CTX) ctx = EVP_PKEY_CTX_new_from_name (NULL, "EC", NULL);
  EVP_PKEY *key = NULL;
  OSSL_PARAM params[] = {
    OSSL_PARAM_construct_utf8_string (OSSL_PKEY_PARAM_GROUP_NAME, (char *) "P-256", 0),
    OSSL_PARAM_construct_octet_string (OSSL_PKEY_PARAM_PUB_KEY, (void *) point, 1 + 2 * EC_LEN),
    OSSL_PARAM_construct_end (),
  };

  if (!ctx ||
      EVP_PKEY_fromdata_init (ctx) <= 0 ||
      EVP_PKEY_fromdata (ctx, &key, EVP_PKEY_PUBLIC_KEY, params) <= 0)
    {
      g_propagate_error (error, synatudor_openssl_error ("Loading public key"));
      return NULL;
    }

  return key;
}

static EVP_PKEY *
cert_get_key (const guint8 *cert, GError **error)
{
  guint8 point[1 + 2 * EC_LEN] = { 0x04 };

  if (FP_READ_UINT16_LE (cert) != CERT_MAGIC || FP_READ_UINT16_LE (cert + 2) != CERT_CURVE)
    {
      g_propagate_error (error, cert_error ("has an unknown format"));
      return NULL;
    }

  for (int i = 0; i < EC_LEN; i++)
    {
      point[EC_LEN - i] = cert[CERT_X + i];
      point[2 * EC_LEN - i] = cert[CERT_Y + i];
    }

  return public_key_new (point, error);
}

GBytes *
synatudor_pairing_create_request (SynatudorPairing *self, GError **error)
{
  g_autoptr(EVP_PKEY) signing_key = host_signing_key (error);
  g_autoptr(EVP_MD_CTX) md = EVP_MD_CTX_new ();
  g_autoptr(BIGNUM) x = NULL;
  g_autoptr(BIGNUM) y = NULL;
  g_autofree guint8 *cert = g_malloc0 (SYNATUDOR_CERT_LEN);
  gsize sig_len = CERT_MAX_SIG_LEN;

  if (!signing_key)
    return NULL;

  FP_WRITE_UINT16_LE (cert, CERT_MAGIC);
  FP_WRITE_UINT16_LE (cert + 2, CERT_CURVE);

  if (!md ||
      EVP_PKEY_get_bn_param (self->host_key, OSSL_PKEY_PARAM_EC_PUB_X, &x) <= 0 ||
      EVP_PKEY_get_bn_param (self->host_key, OSSL_PKEY_PARAM_EC_PUB_Y, &y) <= 0 ||
      BN_bn2lebinpad (x, cert + CERT_X, CERT_COORD_LEN) < 0 ||
      BN_bn2lebinpad (y, cert + CERT_Y, CERT_COORD_LEN) < 0 ||
      EVP_DigestSignInit (md, NULL, EVP_sha256 (), NULL, signing_key) <= 0 ||
      EVP_DigestSign (md, cert + CERT_SIG, &sig_len, cert, CERT_SIGNED_LEN) <= 0)
    {
      g_propagate_error (error, synatudor_openssl_error ("Creating host certificate"));
      return NULL;
    }

  FP_WRITE_UINT16_LE (cert + CERT_SIG_LEN, sig_len);
  return g_bytes_new_take (g_steal_pointer (&cert), SYNATUDOR_CERT_LEN);
}

/* Takes over the host and sensor certificates sent by the sensor */
gboolean
synatudor_pairing_set_certs (SynatudorPairing *self,
                             const guint8     *certs,
                             gboolean          key_flag,
                             GError          **error)
{
  g_autoptr(EVP_PKEY) host_key = cert_get_key (certs, error);
  g_autoptr(EVP_PKEY) sensor_key = NULL;

  if (!host_key)
    return FALSE;

  if (EVP_PKEY_eq (host_key, self->host_key) != 1)
    {
      ERR_clear_error ();
      g_propagate_error (error, cert_error ("was issued for another key"));
      return FALSE;
    }

  g_clear_pointer (&self->host_cert, g_bytes_unref);
  g_clear_pointer (&self->sensor_cert, g_bytes_unref);
  self->host_cert = g_bytes_new (certs, SYNATUDOR_CERT_LEN);
  self->sensor_cert = g_bytes_new (certs + SYNATUDOR_CERT_LEN, SYNATUDOR_CERT_LEN);

  sensor_key = synatudor_pairing_get_sensor_key (self, key_flag, error);
  return sensor_key != NULL;
}

/* Returns the key of the sensor after checking that Synaptics signed it */
EVP_PKEY *
synatudor_pairing_get_sensor_key (SynatudorPairing *self, gboolean key_flag, GError **error)
{
  const guint8 *cert = g_bytes_get_data (self->sensor_cert, NULL);

  g_autoptr(EVP_PKEY) ca = public_key_new (sensor_ca[key_flag ? 1 : 0], error);
  g_autoptr(EVP_MD_CTX) md = EVP_MD_CTX_new ();
  guint16 sig_len = FP_READ_UINT16_LE (cert + CERT_SIG_LEN);

  if (!ca)
    return NULL;

  if (!md || sig_len > CERT_MAX_SIG_LEN ||
      EVP_DigestVerifyInit (md, NULL, EVP_sha256 (), NULL, ca) <= 0 ||
      EVP_DigestVerify (md, cert + CERT_SIG, sig_len, cert, CERT_SIGNED_LEN) != 1)
    {
      ERR_clear_error ();
      g_propagate_error (error, cert_error ("of the sensor is not signed by Synaptics"));
      return NULL;
    }

  return cert_get_key (cert, error);
}
