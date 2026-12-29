/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <gudev/gudev.h>
#include <string.h>
#include "fpi-device.h"

/* Discovery is passive. Never enumerate or open unrelated misc nodes. */
static gboolean
fpi_claim_spi_misc (GUdevClient *client, GHashTable *claimed, const FpIdEntry *id)
{
  g_autoptr(GUdevDevice) node = NULL;
  g_autoptr(GUdevDevice) parent = NULL;
  g_autofree gchar *path = NULL;

  if (!id->misc_name || !*id->misc_name || strchr (id->misc_name, '/') ||
      !id->spi_driver || !*id->spi_driver ||
      g_hash_table_contains (claimed, id->misc_name))
    return FALSE;

  node = g_udev_client_query_by_subsystem_and_name (client, "misc", id->misc_name);
  if (!node || g_udev_device_get_device_type (node) != G_UDEV_DEVICE_TYPE_CHAR)
    return FALSE;
  path = g_strconcat ("/dev/", id->misc_name, NULL);
  if (g_strcmp0 (path, g_udev_device_get_device_file (node)) != 0)
    return FALSE;

  parent = g_udev_device_get_parent_with_subsystem (node, "spi", NULL);
  if (!parent || g_strcmp0 (id->spi_driver, g_udev_device_get_driver (parent)) != 0)
    return FALSE;

  /* ID table strings are static. */
  return g_hash_table_add (claimed, (gpointer) id->misc_name);
}
