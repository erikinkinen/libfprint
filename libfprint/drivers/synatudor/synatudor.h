/*
 * Synaptics Tudor match-on-chip driver for libfprint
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
#pragma once

#include "drivers_api.h"

G_DECLARE_FINAL_TYPE (FpiDeviceSynatudor, fpi_device_synatudor, FPI, DEVICE_SYNATUDOR, FpDevice)

#define SYNATUDOR_EP_OUT (0x01 | FPI_USB_ENDPOINT_OUT)
#define SYNATUDOR_EP_IN (0x01 | FPI_USB_ENDPOINT_IN)
#define SYNATUDOR_EP_EVENT (0x03 | FPI_USB_ENDPOINT_IN)
#define SYNATUDOR_REQUEST_TLS_STATUS 0x14
#define SYNATUDOR_TIMEOUT 2000

#define SYNATUDOR_ENROLL_STAGES 8
#define SYNATUDOR_ID_LEN 16
#define SYNATUDOR_USER_ID_LEN 76
#define SYNATUDOR_MAX_EVENTS 32
#define SYNATUDOR_MIN_QUALITY 50

#define SYNATUDOR_BUSY_RETRIES 20
#define SYNATUDOR_BUSY_DELAY 100

/* The sensor also has commands to format or erase its storage, to reset its
 * ownership and to patch its firmware. They can lock out other hosts or break
 * the sensor for good and are left out on purpose. */
typedef enum {
  CMD_GET_VERSION = 0x01,
  CMD_TLS_DATA = 0x44,
  CMD_FRAME_ACQUIRE = 0x80,
  CMD_FRAME_FINISH = 0x81,
  CMD_EVENT_CONFIG = 0x86,
  CMD_EVENT_READ = 0x87,
  CMD_PAIR = 0x93,
  CMD_ENROLL = 0x96,
  CMD_IDENTIFY = 0x99,
  CMD_IMAGE_METRICS = 0x9d,
  CMD_DB_INFO = 0x9e,
  CMD_DB_LIST = 0x9f,
  CMD_DB_OBJECT_INFO = 0xa0,
  CMD_DB_OBJECT_DATA = 0xa1,
  CMD_DB_DELETE = 0xa3,
  CMD_DB_CLEANUP = 0xa4,
} SynatudorCommand;

typedef enum {
  STATUS_OK = 0x0000,
  STATUS_BAD_COMMAND = 0x0401,
  STATUS_NO_OBJECT = 0x0403,
  STATUS_BAD_PARAM_1 = 0x0405,
  STATUS_BAD_PARAM_2 = 0x0406,
  STATUS_BAD_PARAM_3 = 0x0407,
  STATUS_OK_2 = 0x0412,
  STATUS_NO_MATCH = 0x0509,
  STATUS_IMAGE_BUSY = 0x050b,
  STATUS_OK_3 = 0x05cc,
  STATUS_DB_FULL = 0x0680,
  STATUS_NO_OBJECT_2 = 0x0683,
  STATUS_FRAME_BUSY = 0x06ea,
  STATUS_OK_4 = 0x070e,
} SynatudorStatus;

typedef enum {
  EVENT_NONE = 0,
  EVENT_FINGER_DOWN = 1 << 1,
  EVENT_FINGER_UP = 1 << 2,
  EVENT_FRAME_READY = 1 << 24,
} SynatudorEvent;

typedef enum {
  FRAME_FLAGS_ENROLL = 0x000c,
  FRAME_FLAGS_MATCH = 0x1014,
} SynatudorFrameFlags;

typedef enum {
  ENROLL_CMD_START = 1,
  ENROLL_CMD_ADD_IMAGE = 2,
  ENROLL_CMD_COMMIT = 3,
  ENROLL_CMD_FINISH = 4,
} SynatudorEnrollCommand;

/* A user has templates, which have a payload. The payload is defined by the
 * host and consists of tags. */
typedef enum {
  OBJECT_USER = 1,
  OBJECT_TEMPLATE = 2,
  OBJECT_PAYLOAD = 3,
} SynatudorObject;

typedef enum {
  TAG_TEMPLATE_ID = 0,
  TAG_USER_ID = 1,
  TAG_FINGER = 2,
} SynatudorTag;
