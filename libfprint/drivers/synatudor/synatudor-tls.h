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

#pragma once

#include <glib.h>
#include <openssl/evp.h>

#define SYNATUDOR_TLS_ALERT 0x15
#define SYNATUDOR_TLS_APPLICATION_DATA 0x17

/* Record header, explicit nonce and GCM tag */
#define SYNATUDOR_TLS_OVERHEAD (5 + 8 + 16)

typedef struct _SynatudorTls SynatudorTls;

SynatudorTls *synatudor_tls_new (EVP_PKEY *host_key,
                                 GBytes   *host_cert,
                                 EVP_PKEY *sensor_key);
void synatudor_tls_free (SynatudorTls *self);

GBytes *synatudor_tls_client_hello (SynatudorTls *self,
                                    GError      **error);
gboolean synatudor_tls_handshake (SynatudorTls *self,
                                  const guint8 *data,
                                  gsize         len,
                                  GBytes      **reply,
                                  GError      **error);
gboolean synatudor_tls_is_established (SynatudorTls *self);

GBytes *synatudor_tls_wrap (SynatudorTls *self,
                            guint8        type,
                            const guint8 *data,
                            gsize         len,
                            GError      **error);
GBytes *synatudor_tls_unwrap (SynatudorTls *self,
                              const guint8 *data,
                              gsize         len,
                              GError      **error);

gboolean synatudor_tls_prf (const char   *digest,
                            const guint8 *secret,
                            gsize         secret_len,
                            const char   *label,
                            const guint8 *seed,
                            gsize         seed_len,
                            guint8       *out,
                            gsize         out_len,
                            GError      **error);
GError *synatudor_openssl_error (const char *what);

G_DEFINE_AUTOPTR_CLEANUP_FUNC (SynatudorTls, synatudor_tls_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (EVP_PKEY, EVP_PKEY_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (EVP_PKEY_CTX, EVP_PKEY_CTX_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (EVP_MD_CTX, EVP_MD_CTX_free)
