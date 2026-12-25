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

#pragma once

#include <glib.h>
#include <openssl/evp.h>

#define SYNATUDOR_CERT_LEN 400

/* The certificates are NULL until the sensor answered the pairing request */
typedef struct
{
  EVP_PKEY *host_key;
  GBytes   *host_cert;
  GBytes   *sensor_cert;
} SynatudorPairing;

SynatudorPairing *synatudor_pairing_new (GError **error);
void synatudor_pairing_free (SynatudorPairing *self);

char *synatudor_pairing_get_dir (void);
gboolean synatudor_pairing_load (SynatudorPairing **pairing,
                                 GError           **error);
gboolean synatudor_pairing_save (SynatudorPairing *self,
                                 GError          **error);

GBytes *synatudor_pairing_create_request (SynatudorPairing *self,
                                          GError          **error);
gboolean synatudor_pairing_set_certs (SynatudorPairing *self,
                                      const guint8     *certs,
                                      gboolean          key_flag,
                                      GError          **error);
EVP_PKEY *synatudor_pairing_get_sensor_key (SynatudorPairing *self,
                                            gboolean          key_flag,
                                            GError          **error);

G_DEFINE_AUTOPTR_CLEANUP_FUNC (SynatudorPairing, synatudor_pairing_free)
