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

#define FP_COMPONENT "synatudor"

#include "synatudor.h"
#include "fpi-byte-reader.h"
#include "fpi-byte-utils.h"
#include "fpi-byte-writer.h"
#include "synatudor-pairing.h"
#include "synatudor-tls.h"

struct _FpiDeviceSynatudor
{
  FpDevice          parent;

  SynatudorPairing *pairing;
  SynatudorTls     *tls;
  /* The TLS sequence numbers are lost, only a new session helps */
  gboolean          broken;
  gboolean          key_flag;

  guint32           event_mask;
  guint32           first_event;
  guint16           event_seq;
  gboolean          event_legacy;
  gboolean          capturing;
  guint             busy_retries;
};

G_DEFINE_TYPE (FpiDeviceSynatudor, fpi_device_synatudor, FP_TYPE_DEVICE)

static const FpIdEntry id_table[] = {
  { .vid = 0x06cb, .pid = 0x00d8, },
  { .vid = 0, .pid = 0, .driver_data = 0 },
};

/* Commands ================================================================ */

/* The reader is positioned after the status */
typedef void (*ReplyCallback) (FpiDeviceSynatudor *self,
                               FpiSsm             *ssm,
                               guint16             status,
                               FpiByteReader      *reader);

typedef struct
{
  gsize                  reply_len;
  gboolean               encrypted;
  /* Exactly one of them is set */
  ReplyCallback          callback;
  FpiUsbTransferCallback raw_callback;
} Command;

static gboolean
status_is_ok (guint16 status)
{
  return status == STATUS_OK || status == STATUS_OK_2 ||
         status == STATUS_OK_3 || status == STATUS_OK_4;
}

static void
fail_proto (FpiSsm *ssm, const char *msg)
{
  fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO, "%s", msg));
}

static gboolean
check_status (FpiSsm *ssm, guint16 status)
{
  if (status_is_ok (status))
    return TRUE;

  if (status == STATUS_DB_FULL)
    fpi_ssm_mark_failed (ssm, fpi_device_error_new (FP_DEVICE_ERROR_DATA_FULL));
  else
    fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                        "Sensor returned status 0x%04x",
                                                        status));
  return FALSE;
}

static void
next_state_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  if (check_status (ssm, status))
    fpi_ssm_next_state (ssm);
}

/* Repeats the current state if the sensor is still busy with the image */
static gboolean
retry_if_busy (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status)
{
  if ((status != STATUS_IMAGE_BUSY && status != STATUS_FRAME_BUSY) ||
      self->busy_retries++ >= SYNATUDOR_BUSY_RETRIES)
    {
      self->busy_retries = 0;
      return FALSE;
    }

  fpi_ssm_jump_to_state_delayed (ssm, fpi_ssm_get_cur_state (ssm), SYNATUDOR_BUSY_DELAY);
  return TRUE;
}

static void
command_received_cb (FpiUsbTransfer *transfer, FpDevice *device, gpointer user_data, GError *error)
{
  FpiDeviceSynatudor *self = FPI_DEVICE_SYNATUDOR (device);
  g_autofree Command *command = user_data;

  g_autoptr(GBytes) plain = NULL;
  FpiByteReader reader;
  guint16 status;

  if (command->raw_callback)
    {
      command->raw_callback (transfer, device, NULL, error);
      return;
    }

  if (!error)
    {
      if (command->encrypted)
        plain = synatudor_tls_unwrap (self->tls, transfer->buffer, transfer->actual_length, &error);
      else
        plain = g_bytes_new (transfer->buffer, transfer->actual_length);
    }

  if (error)
    {
      self->broken = TRUE;
      fpi_ssm_mark_failed (transfer->ssm, error);
      return;
    }

  fpi_byte_reader_init (&reader, g_bytes_get_data (plain, NULL), g_bytes_get_size (plain));
  if (!fpi_byte_reader_get_uint16_le (&reader, &status))
    {
      fail_proto (transfer->ssm, "Reply is too short");
      return;
    }

  command->callback (self, transfer->ssm, status, &reader);
}

static void
command_sent_cb (FpiUsbTransfer *transfer, FpDevice *device, gpointer user_data, GError *error)
{
  Command *command = user_data;
  FpiUsbTransfer *reply;

  if (error)
    {
      command_received_cb (transfer, device, command, error);
      return;
    }

  reply = fpi_usb_transfer_new (device);
  reply->ssm = transfer->ssm;
  fpi_usb_transfer_fill_bulk (reply, SYNATUDOR_EP_IN, command->reply_len);
  fpi_usb_transfer_submit (reply, SYNATUDOR_TIMEOUT, NULL, command_received_cb, command);
}

/* Commands are never cancelled, as this would desynchronize the TLS session */
static void
send_command (FpiDeviceSynatudor *self, FpiSsm *ssm, GBytes *data, Command *command)
{
  FpiUsbTransfer *transfer = fpi_usb_transfer_new (FP_DEVICE (self));
  gsize len = g_bytes_get_size (data);

  transfer->ssm = ssm;
  transfer->short_is_error = TRUE;
  fpi_usb_transfer_fill_bulk_full (transfer, SYNATUDOR_EP_OUT,
                                   g_memdup2 (g_bytes_get_data (data, NULL), len), len, g_free);
  fpi_usb_transfer_submit (transfer, SYNATUDOR_TIMEOUT, NULL, command_sent_cb, command);
}

/* reply_len includes the status */
static void
run_command (FpiDeviceSynatudor *self,
             FpiSsm             *ssm,
             const guint8       *data,
             gsize               len,
             gsize               reply_len,
             ReplyCallback       callback)
{
  g_autoptr(GBytes) out = NULL;
  Command *command;
  GError *error = NULL;

  if (self->broken)
    {
      fail_proto (ssm, "Connection to the sensor was lost");
      return;
    }

  fp_dbg ("Command 0x%02x", data[0]);

  if (self->tls)
    out = synatudor_tls_wrap (self->tls, SYNATUDOR_TLS_APPLICATION_DATA, data, len, &error);
  else
    out = g_bytes_new (data, len);

  if (!out)
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  command = g_new0 (Command, 1);
  command->encrypted = self->tls != NULL;
  /* Leave some room, e.g. for a TLS alert */
  command->reply_len = reply_len + SYNATUDOR_TLS_OVERHEAD + 40;
  command->callback = callback;
  send_command (self, ssm, out, command);
}

/* TLS records which do not belong to a command, the reply has no status */
static void
send_tls_data (FpiDeviceSynatudor    *self,
               FpiSsm                *ssm,
               GBytes                *records,
               FpiUsbTransferCallback callback)
{
  g_autoptr(GByteArray) data = g_byte_array_new ();
  g_autoptr(GBytes) out = NULL;
  const guint8 header[4] = { CMD_TLS_DATA };
  Command *command = g_new0 (Command, 1);

  g_byte_array_append (data, header, sizeof (header));
  g_byte_array_append (data, g_bytes_get_data (records, NULL), g_bytes_get_size (records));
  out = g_byte_array_free_to_bytes (g_steal_pointer (&data));

  command->reply_len = 256;
  command->raw_callback = callback;
  send_command (self, ssm, out, command);
}

static void
send_object_command (FpiDeviceSynatudor *self,
                     FpiSsm             *ssm,
                     SynatudorCommand    id,
                     SynatudorObject     type,
                     const guint8       *object_id,
                     gsize               reply_len,
                     ReplyCallback       callback)
{
  guint8 cmd[5 + SYNATUDOR_ID_LEN] = { id, type };

  memcpy (cmd + 5, object_id, SYNATUDOR_ID_LEN);
  run_command (self, ssm, cmd, sizeof (cmd), reply_len, callback);
}

/* Prints ================================================================== */

static gboolean
print_get_template_id (FpPrint *print, guint8 *template_id)
{
  g_autoptr(GVariant) data = NULL;
  const guint8 *id;
  gsize len;

  g_object_get (print, "fpi-data", &data, NULL);
  if (!data || !g_variant_is_of_type (data, G_VARIANT_TYPE_BYTESTRING))
    return FALSE;

  id = g_variant_get_fixed_array (data, &len, 1);
  if (len != SYNATUDOR_ID_LEN)
    return FALSE;

  memcpy (template_id, id, len);
  return TRUE;
}

static void
print_set_data (FpPrint *print, const guint8 *template_id, const char *user_id)
{
  GVariant *data = g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE, template_id,
                                              SYNATUDOR_ID_LEN, 1);

  fpi_print_set_type (print, FPI_PRINT_RAW);
  fpi_print_set_device_stored (print, TRUE);
  g_object_set (print, "fpi-data", data, "description", user_id, NULL);
}

/* Returns NULL if the print was not enrolled by libfprint, e.g. by Windows */
static FpPrint *
print_from_payload (FpDevice *device, const guint8 *payload, gsize len)
{
  g_autofree char *user_id = NULL;
  const guint8 *template_id = NULL;
  FpiByteReader reader;
  FpPrint *print;

  fpi_byte_reader_init (&reader, payload, len);
  while (fpi_byte_reader_get_remaining (&reader) > 0)
    {
      const guint8 *value;
      guint16 tag;
      guint32 value_len;

      if (!fpi_byte_reader_get_uint16_le (&reader, &tag) ||
          !fpi_byte_reader_get_uint32_le (&reader, &value_len) ||
          !fpi_byte_reader_get_data (&reader, value_len, &value))
        return NULL;

      if (tag == TAG_TEMPLATE_ID && value_len == SYNATUDOR_ID_LEN)
        template_id = value;
      else if (tag == TAG_USER_ID && value_len == SYNATUDOR_USER_ID_LEN && !user_id)
        user_id = g_strndup ((const char *) value, value_len);
    }

  if (!template_id || !user_id || !g_utf8_validate (user_id, -1, NULL))
    return NULL;

  print = g_object_ref_sink (fp_print_new (device));
  if (!fpi_print_fill_from_user_id (print, user_id))
    {
      g_object_unref (print);
      return NULL;
    }

  print_set_data (print, template_id, user_id);
  return print;
}

/* Events ================================================================== */

static void read_events (FpiDeviceSynatudor *self,
                         FpiSsm             *ssm);

static void
event_config_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  if (!check_status (ssm, status))
    return;

  if (!fpi_byte_reader_skip (reader, 62) ||
      !fpi_byte_reader_get_uint16_le (reader, &self->event_seq))
    {
      fail_proto (ssm, "Invalid event configuration reply");
      return;
    }

  self->first_event = EVENT_NONE;
  fpi_ssm_next_state (ssm);
}

static void
configure_events (FpiDeviceSynatudor *self, FpiSsm *ssm, guint32 mask)
{
  guint8 cmd[37] = { CMD_EVENT_CONFIG };

  FP_WRITE_UINT32_LE (cmd + 1, mask);
  FP_WRITE_UINT32_LE (cmd + 17, mask);
  FP_WRITE_UINT32_LE (cmd + 33, mask ? 0 : 4);

  self->event_mask = mask;
  run_command (self, ssm, cmd, sizeof (cmd), 66, event_config_cb);
}

static void
read_events_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  guint16 count, pending;

  if (status >= STATUS_BAD_PARAM_1 && status <= STATUS_BAD_PARAM_3 && !self->event_legacy)
    {
      self->event_legacy = TRUE;
      read_events (self, ssm);
      return;
    }

  if (!check_status (ssm, status))
    return;

  if (!fpi_byte_reader_get_uint16_le (reader, &count) ||
      !fpi_byte_reader_get_uint16_le (reader, &pending) ||
      fpi_byte_reader_get_remaining (reader) < count * 12)
    {
      fail_proto (ssm, "Invalid event reply");
      return;
    }

  self->event_seq += count;
  /* The old command includes the returned events in the pending ones */
  if (self->event_legacy)
    pending -= MIN (pending, count);

  for (guint i = 0; i < count; i++)
    {
      const guint8 *event = NULL;

      fpi_byte_reader_get_data (reader, 12, &event);
      fp_dbg ("Event %d", event[0]);
      if (!self->first_event && event[0] < 32)
        self->first_event = self->event_mask & (1u << event[0]);
    }

  if (pending > 0 && count > 0)
    read_events (self, ssm);
  else if (self->first_event)
    fpi_ssm_next_state (ssm);
  else
    fpi_ssm_jump_to_state (ssm, fpi_ssm_get_cur_state (ssm));
}

static void
read_events (FpiDeviceSynatudor *self, FpiSsm *ssm)
{
  guint8 cmd[9] = { CMD_EVENT_READ };

  FP_WRITE_UINT16_LE (cmd + 1, self->event_seq);
  FP_WRITE_UINT16_LE (cmd + 3, SYNATUDOR_MAX_EVENTS);
  FP_WRITE_UINT32_LE (cmd + 5, 1);

  run_command (self, ssm, cmd, self->event_legacy ? 5 : 9,
               6 + 12 * SYNATUDOR_MAX_EVENTS, read_events_cb);
}

static void
event_interrupt_cb (FpiUsbTransfer *transfer, FpDevice *device, gpointer user_data, GError *error)
{
  if (error)
    fpi_ssm_mark_failed (transfer->ssm, error);
  else
    read_events (FPI_DEVICE_SYNATUDOR (device), transfer->ssm);
}

/* The only place where the driver waits for the user and can be cancelled */
static void
wait_for_event (FpiDeviceSynatudor *self, FpiSsm *ssm)
{
  FpDevice *device = FP_DEVICE (self);
  FpiUsbTransfer *transfer = fpi_usb_transfer_new (device);

  transfer->ssm = ssm;
  fpi_usb_transfer_fill_interrupt (transfer, SYNATUDOR_EP_EVENT, 8);
  fpi_usb_transfer_submit (transfer, 0, fpi_device_get_cancellable (device),
                           event_interrupt_cb, NULL);
}

/* Capture, shared by enroll, verify and identify ========================== */

enum {
  CAPTURE_WATCH_FINGER,
  CAPTURE_WAIT_FINGER,
  CAPTURE_CHECK_FINGER,
  CAPTURE_WATCH_LIFT,
  CAPTURE_WAIT_LIFT,
  CAPTURE_WATCH_FRAME,
  CAPTURE_ACQUIRE,
  CAPTURE_WAIT_FRAME,
  CAPTURE_WATCH_NONE,
  CAPTURE_FINISH,
  CAPTURE_NUM_STATES,
};

static void
frame_acquire_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  if (retry_if_busy (self, ssm, status) || !check_status (ssm, status))
    return;

  self->capturing = TRUE;
  fpi_ssm_next_state (ssm);
}

static void
acquire_frame (FpiDeviceSynatudor *self, FpiSsm *ssm)
{
  FpiDeviceAction action = fpi_device_get_current_action (FP_DEVICE (self));
  /* One frame, started by the finger */
  guint8 cmd[17] = { CMD_FRAME_ACQUIRE, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 8, 1, 1, 1, 0 };

  FP_WRITE_UINT32_LE (cmd + 1, action == FPI_DEVICE_ACTION_ENROLL ?
                      FRAME_FLAGS_ENROLL : FRAME_FLAGS_MATCH);
  run_command (self, ssm, cmd, sizeof (cmd), 2, frame_acquire_cb);
}

static void
finish_frame (FpiDeviceSynatudor *self, FpiSsm *ssm)
{
  const guint8 cmd[] = { CMD_FRAME_FINISH };

  self->capturing = FALSE;
  run_command (self, ssm, cmd, sizeof (cmd), 2, next_state_cb);
}

static void
capture_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceSynatudor *self = FPI_DEVICE_SYNATUDOR (device);

  switch (fpi_ssm_get_cur_state (ssm))
    {
    /* The finger of the previous capture has to be lifted first */
    case CAPTURE_WATCH_FINGER:
      configure_events (self, ssm, EVENT_FINGER_DOWN | EVENT_FINGER_UP);
      break;

    case CAPTURE_CHECK_FINGER:
      if (self->first_event == EVENT_FINGER_DOWN)
        fpi_ssm_next_state (ssm);
      else
        fpi_ssm_jump_to_state (ssm, CAPTURE_WATCH_FRAME);
      break;

    case CAPTURE_WATCH_LIFT:
      configure_events (self, ssm, EVENT_FINGER_UP);
      break;

    case CAPTURE_WAIT_FINGER:
    case CAPTURE_WAIT_LIFT:
      wait_for_event (self, ssm);
      break;

    case CAPTURE_WATCH_FRAME:
      configure_events (self, ssm, EVENT_FRAME_READY);
      break;

    case CAPTURE_ACQUIRE:
      acquire_frame (self, ssm);
      break;

    case CAPTURE_WAIT_FRAME:
      fpi_device_report_finger_status (device, FP_FINGER_STATUS_NEEDED);
      wait_for_event (self, ssm);
      break;

    case CAPTURE_WATCH_NONE:
      fpi_device_report_finger_status (device, FP_FINGER_STATUS_PRESENT);
      configure_events (self, ssm, EVENT_NONE);
      break;

    case CAPTURE_FINISH:
      finish_frame (self, ssm);
      break;
    }
}

static void
start_capture (FpiSsm *parent, FpDevice *device)
{
  fpi_ssm_start_subsm (parent, fpi_ssm_new (device, capture_run_state, CAPTURE_NUM_STATES));
}

enum {
  ABORT_WATCH_NONE,
  ABORT_FINISH_FRAME,
  ABORT_FINISH_ENROLL,
  ABORT_NUM_STATES,
};

static void
abort_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceSynatudor *self = FPI_DEVICE_SYNATUDOR (device);
  const guint8 finish_enroll[] = { CMD_ENROLL, ENROLL_CMD_FINISH, 0, 0, 0 };

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case ABORT_WATCH_NONE:
      configure_events (self, ssm, EVENT_NONE);
      break;

    case ABORT_FINISH_FRAME:
      if (self->capturing)
        finish_frame (self, ssm);
      else
        fpi_ssm_next_state (ssm);
      break;

    case ABORT_FINISH_ENROLL:
      if (fpi_device_get_current_action (device) == FPI_DEVICE_ACTION_ENROLL)
        run_command (self, ssm, finish_enroll, sizeof (finish_enroll), 2, next_state_cb);
      else
        fpi_ssm_next_state (ssm);
      break;
    }
}

static void
abort_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  if (error)
    fp_warn ("Could not stop the capture: %s", error->message);
  g_clear_error (&error);

  fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
  fpi_device_action_error (device, g_steal_pointer ((GError **) fpi_ssm_get_data (ssm)));
}

static void
free_error (gpointer data)
{
  GError **error = data;

  g_clear_error (error);
  g_free (error);
}

/* Reports the error of an action which may have started a capture */
static void
abort_capture (FpDevice *device, GError *error)
{
  FpiDeviceSynatudor *self = FPI_DEVICE_SYNATUDOR (device);
  GError **data;
  FpiSsm *ssm;

  self->busy_retries = 0;
  if (self->broken ||
      (!self->capturing && fpi_device_get_current_action (device) != FPI_DEVICE_ACTION_ENROLL))
    {
      self->capturing = FALSE;
      fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
      fpi_device_action_error (device, error);
      return;
    }

  data = g_new0 (GError *, 1);
  *data = error;
  ssm = fpi_ssm_new (device, abort_run_state, ABORT_NUM_STATES);
  fpi_ssm_set_data (ssm, data, free_error);
  fpi_ssm_start (ssm, abort_done);
}

/* Open ==================================================================== */

enum {
  OPEN_TLS_STATUS,
  OPEN_CLOSE_OLD_SESSION,
  OPEN_GET_VERSION,
  OPEN_LOAD_PAIRING,
  OPEN_PAIR,
  OPEN_TLS_START,
  OPEN_TLS_HANDSHAKE,
  OPEN_WATCH_NONE,
  OPEN_NUM_STATES,
};

typedef struct
{
  guint   close_attempts;
  GBytes *tls_out;
} OpenData;

static void
open_data_free (OpenData *data)
{
  g_clear_pointer (&data->tls_out, g_bytes_unref);
  g_free (data);
}

static void
tls_status_cb (FpiUsbTransfer *transfer, FpDevice *device, gpointer user_data, GError *error)
{
  if (error)
    fpi_ssm_mark_failed (transfer->ssm, error);
  else if (transfer->buffer[0] != 0)
    fpi_ssm_next_state (transfer->ssm);
  else
    fpi_ssm_jump_to_state (transfer->ssm, OPEN_GET_VERSION);
}

static void
get_tls_status (FpDevice *device, FpiSsm *ssm)
{
  FpiUsbTransfer *transfer = fpi_usb_transfer_new (device);

  transfer->ssm = ssm;
  transfer->short_is_error = TRUE;
  fpi_usb_transfer_fill_control (transfer,
                                 G_USB_DEVICE_DIRECTION_DEVICE_TO_HOST,
                                 G_USB_DEVICE_REQUEST_TYPE_VENDOR,
                                 G_USB_DEVICE_RECIPIENT_DEVICE,
                                 SYNATUDOR_REQUEST_TLS_STATUS, 0, 0, 2);
  fpi_usb_transfer_submit (transfer, SYNATUDOR_TIMEOUT, NULL, tls_status_cb, NULL);
}

static void
old_session_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  /* Any status is fine, the next TLS status tells if it worked */
  fpi_ssm_jump_to_state (ssm, OPEN_TLS_STATUS);
}

static void
version_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  const guint8 *version;

  if (!check_status (ssm, status))
    return;

  if (!fpi_byte_reader_get_data (reader, 36, &version))
    {
      fail_proto (ssm, "Invalid version reply");
      return;
    }

  fp_dbg ("Firmware %d.%d build %u, product 0x%02x, security 0x%02x, interface 0x%02x, state %d",
          version[8], version[9], FP_READ_UINT32_LE (version + 4), version[11],
          version[22], version[23], version[35]);

  /* The key of the sensor is only known for this version. It has to be
   * provisioned (3), which is done in the factory, and support TLS. */
  if (version[8] != 10 || version[9] != 1 || !(version[22] & 0x01) || (version[35] & 0x0f) != 3)
    {
      fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_NOT_SUPPORTED,
                                                          "Unsupported sensor firmware or state"));
      return;
    }

  self->key_flag = (version[23] & 0x20) != 0;
  fpi_ssm_next_state (ssm);
}

static void
load_pairing (FpiDeviceSynatudor *self, FpiSsm *ssm)
{
  GError *error = NULL;

  g_clear_pointer (&self->pairing, synatudor_pairing_free);
  if (!synatudor_pairing_load (&self->pairing, &error))
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  if (self->pairing && self->pairing->sensor_cert)
    {
      fpi_ssm_jump_to_state (ssm, OPEN_TLS_START);
      return;
    }

  /* The sensor must never be paired with a key which could get lost, so it is
   * saved before it is used. If pairing is interrupted, it is used again. */
  if (!self->pairing)
    {
      self->pairing = synatudor_pairing_new (&error);
      if (!self->pairing || !synatudor_pairing_save (self->pairing, &error))
        {
          fpi_ssm_mark_failed (ssm, error);
          return;
        }
    }

  fpi_ssm_next_state (ssm);
}

static void
pair_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  const guint8 *certs;
  GError *error = NULL;

  if (!check_status (ssm, status))
    return;

  if (!fpi_byte_reader_get_data (reader, 2 * SYNATUDOR_CERT_LEN, &certs))
    {
      fail_proto (ssm, "Invalid pairing reply");
      return;
    }

  if (!synatudor_pairing_set_certs (self->pairing, certs, self->key_flag, &error) ||
      !synatudor_pairing_save (self->pairing, &error))
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  fp_info ("Paired with the sensor");
  fpi_ssm_next_state (ssm);
}

static void
pair (FpiDeviceSynatudor *self, FpiSsm *ssm)
{
  g_autoptr(GBytes) request = NULL;
  guint8 cmd[1 + SYNATUDOR_CERT_LEN] = { CMD_PAIR };
  GError *error = NULL;

  request = synatudor_pairing_create_request (self->pairing, &error);
  if (!request)
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  memcpy (cmd + 1, g_bytes_get_data (request, NULL), SYNATUDOR_CERT_LEN);
  run_command (self, ssm, cmd, sizeof (cmd), 2 + 2 * SYNATUDOR_CERT_LEN, pair_cb);
}

static void
start_tls (FpiDeviceSynatudor *self, FpiSsm *ssm)
{
  g_autoptr(EVP_PKEY) sensor_key = NULL;
  OpenData *data = fpi_ssm_get_data (ssm);
  GError *error = NULL;

  sensor_key = synatudor_pairing_get_sensor_key (self->pairing, self->key_flag, &error);
  if (sensor_key)
    {
      self->tls = synatudor_tls_new (self->pairing->host_key, self->pairing->host_cert, sensor_key);
      data->tls_out = synatudor_tls_client_hello (self->tls, &error);
    }

  if (error)
    fpi_ssm_mark_failed (ssm, error);
  else
    fpi_ssm_next_state (ssm);
}

static void
handshake_cb (FpiUsbTransfer *transfer, FpDevice *device, gpointer user_data, GError *error)
{
  FpiDeviceSynatudor *self = FPI_DEVICE_SYNATUDOR (device);
  OpenData *data = fpi_ssm_get_data (transfer->ssm);

  g_clear_pointer (&data->tls_out, g_bytes_unref);
  if (!error)
    synatudor_tls_handshake (self->tls, transfer->buffer, transfer->actual_length,
                             &data->tls_out, &error);

  if (error)
    {
      g_autofree char *dir = synatudor_pairing_get_dir ();

      g_prefix_error (&error, "Secure connection to the sensor failed. If it was replaced or "
                              "paired with another system, remove %s to pair again: ", dir);
      fpi_ssm_mark_failed (transfer->ssm, error);
      return;
    }

  if (data->tls_out)
    fpi_ssm_jump_to_state (transfer->ssm, OPEN_TLS_HANDSHAKE);
  else
    fpi_ssm_next_state (transfer->ssm);
}

static void
open_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceSynatudor *self = FPI_DEVICE_SYNATUDOR (device);
  OpenData *data = fpi_ssm_get_data (ssm);
  const guint8 get_version[] = { CMD_GET_VERSION };

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case OPEN_TLS_STATUS:
      get_tls_status (device, ssm);
      break;

    /* The sensor drops a session if it receives an unencrypted command */
    case OPEN_CLOSE_OLD_SESSION:
      if (data->close_attempts++ < 2)
        run_command (self, ssm, get_version, sizeof (get_version), 38, old_session_cb);
      else
        fail_proto (ssm, "Sensor does not close its old session");
      break;

    case OPEN_GET_VERSION:
      run_command (self, ssm, get_version, sizeof (get_version), 38, version_cb);
      break;

    case OPEN_LOAD_PAIRING:
      load_pairing (self, ssm);
      break;

    case OPEN_PAIR:
      pair (self, ssm);
      break;

    case OPEN_TLS_START:
      start_tls (self, ssm);
      break;

    case OPEN_TLS_HANDSHAKE:
      send_tls_data (self, ssm, data->tls_out, handshake_cb);
      break;

    case OPEN_WATCH_NONE:
      configure_events (self, ssm, EVENT_NONE);
      break;
    }
}

static void
release_device (FpiDeviceSynatudor *self, GError **error)
{
  g_clear_pointer (&self->tls, synatudor_tls_free);
  g_clear_pointer (&self->pairing, synatudor_pairing_free);
  g_usb_device_release_interface (fpi_device_get_usb_device (FP_DEVICE (self)), 0, 0, error);
}

static void
open_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  if (error)
    release_device (FPI_DEVICE_SYNATUDOR (device), NULL);

  fpi_device_open_complete (device, error);
}

static void
synatudor_open (FpDevice *device)
{
  FpiDeviceSynatudor *self = FPI_DEVICE_SYNATUDOR (device);
  GUsbDevice *usb = fpi_device_get_usb_device (device);
  GError *error = NULL;
  FpiSsm *ssm;

  if (!g_usb_device_reset (usb, &error) ||
      !g_usb_device_claim_interface (usb, 0, 0, &error))
    {
      fpi_device_open_complete (device, error);
      return;
    }

  self->broken = FALSE;
  self->capturing = FALSE;
  self->busy_retries = 0;

  ssm = fpi_ssm_new (device, open_run_state, OPEN_NUM_STATES);
  fpi_ssm_set_data (ssm, g_new0 (OpenData, 1), (GDestroyNotify) open_data_free);
  fpi_ssm_start (ssm, open_done);
}

/* Close =================================================================== */

enum {
  CLOSE_WATCH_NONE,
  CLOSE_TLS,
  CLOSE_NUM_STATES,
};

static void
close_notify_cb (FpiUsbTransfer *transfer, FpDevice *device, gpointer user_data, GError *error)
{
  if (error)
    fpi_ssm_mark_failed (transfer->ssm, error);
  else
    fpi_ssm_next_state (transfer->ssm);
}

static void
close_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceSynatudor *self = FPI_DEVICE_SYNATUDOR (device);
  const guint8 close_notify[] = { 1, 0 };

  g_autoptr(GBytes) records = NULL;
  GError *error = NULL;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case CLOSE_WATCH_NONE:
      configure_events (self, ssm, EVENT_NONE);
      break;

    /* Otherwise the next open has to close the session first */
    case CLOSE_TLS:
      records = synatudor_tls_wrap (self->tls, SYNATUDOR_TLS_ALERT,
                                    close_notify, sizeof (close_notify), &error);
      if (records)
        send_tls_data (self, ssm, records, close_notify_cb);
      else
        fpi_ssm_mark_failed (ssm, error);
      break;
    }
}

static void
close_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  /* The next open recovers from this */
  if (error)
    fp_dbg ("Could not close the session: %s", error->message);
  g_clear_error (&error);

  release_device (FPI_DEVICE_SYNATUDOR (device), &error);
  fpi_device_close_complete (device, error);
}

static void
synatudor_close (FpDevice *device)
{
  fpi_ssm_start (fpi_ssm_new (device, close_run_state, CLOSE_NUM_STATES), close_done);
}

/* Enroll ================================================================== */

enum {
  ENROLL_CHECK_STORAGE,
  ENROLL_CLEANUP,
  ENROLL_START,
  ENROLL_CAPTURE,
  ENROLL_ADD_IMAGE,
  ENROLL_COMMIT,
  ENROLL_FINISH,
  ENROLL_NUM_STATES,
};

typedef struct
{
  guint8   template_id[SYNATUDOR_ID_LEN];
  char     user_id[SYNATUDOR_USER_ID_LEN];
  gboolean stored;
} EnrollData;

static void
enroll_storage_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  const guint8 *info;

  if (!check_status (ssm, status))
    return;

  if (!fpi_byte_reader_get_data (reader, 38, &info))
    {
      fail_proto (ssm, "Invalid storage information");
      return;
    }

  /* Deleted users keep their slot until a cleanup, which only affects users.
   * It is only done if necessary, as it erases a part of the storage. The
   * sensor reuses the slots of deleted templates by itself. */
  if (FP_READ_UINT16_LE (info + 22) > 0 && FP_READ_UINT16_LE (info + 24) == 0)
    {
      fp_info ("Erasing deleted users");
      fpi_ssm_jump_to_state (ssm, ENROLL_CLEANUP);
      return;
    }

  fpi_ssm_jump_to_state (ssm, ENROLL_START);
}

static void
add_image_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  FpDevice *device = FP_DEVICE (self);
  EnrollData *data = fpi_ssm_get_data (ssm);
  const guint8 *template_id, *stats;
  guint32 stats_len, redundant, rejected, stage;
  guint16 progress;
  GError *retry = NULL;

  if (retry_if_busy (self, ssm, status) || !check_status (ssm, status))
    return;

  if (!fpi_byte_reader_get_data (reader, SYNATUDOR_ID_LEN, &template_id) ||
      !fpi_byte_reader_get_uint32_le (reader, &stats_len) || stats_len != 60 ||
      !fpi_byte_reader_get_data (reader, stats_len, &stats))
    {
      fail_proto (ssm, "Invalid enroll reply");
      return;
    }

  progress = FP_READ_UINT16_LE (stats + 2);
  redundant = FP_READ_UINT32_LE (stats + 24);
  rejected = FP_READ_UINT32_LE (stats + 28);
  stage = FP_READ_UINT32_LE (stats + 36);
  fp_dbg ("Enroll progress %d%%, stage %u, quality %u, redundant %u, rejected %u",
          progress, stage, FP_READ_UINT32_LE (stats + 20), redundant, rejected);

  if (rejected && redundant)
    retry = fpi_device_retry_new_msg (FP_DEVICE_RETRY_GENERAL,
                                      "Please touch the sensor with another part of the finger");
  else if (rejected)
    retry = fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER);

  fpi_device_enroll_progress (device, MIN (stage, SYNATUDOR_ENROLL_STAGES), NULL, retry);

  if (progress < 100)
    {
      fpi_ssm_jump_to_state (ssm, ENROLL_CAPTURE);
      return;
    }

  memcpy (data->template_id, template_id, SYNATUDOR_ID_LEN);
  fpi_ssm_next_state (ssm);
}

static void
commit_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  EnrollData *data = fpi_ssm_get_data (ssm);

  if (!check_status (ssm, status))
    return;

  data->stored = TRUE;
  fpi_ssm_next_state (ssm);
}

static void
commit_enrollment (FpiDeviceSynatudor *self, FpiSsm *ssm)
{
  EnrollData *data = fpi_ssm_get_data (ssm);
  FpPrint *print = NULL;
  FpiByteWriter writer;
  gboolean ok = TRUE;
  const guint32 payload_len = 3 * 6 + SYNATUDOR_ID_LEN + SYNATUDOR_USER_ID_LEN + 1;

  g_autofree guint8 *cmd = NULL;

  fpi_device_get_enroll_data (FP_DEVICE (self), &print);

  fpi_byte_writer_init_with_size (&writer, 13 + payload_len, TRUE);
  ok &= fpi_byte_writer_put_uint8 (&writer, CMD_ENROLL);
  ok &= fpi_byte_writer_put_uint32_le (&writer, ENROLL_CMD_COMMIT);
  ok &= fpi_byte_writer_put_uint32_le (&writer, 0);
  ok &= fpi_byte_writer_put_uint32_le (&writer, payload_len);

  ok &= fpi_byte_writer_put_uint16_le (&writer, TAG_TEMPLATE_ID);
  ok &= fpi_byte_writer_put_uint32_le (&writer, SYNATUDOR_ID_LEN);
  ok &= fpi_byte_writer_put_data (&writer, data->template_id, SYNATUDOR_ID_LEN);
  ok &= fpi_byte_writer_put_uint16_le (&writer, TAG_USER_ID);
  ok &= fpi_byte_writer_put_uint32_le (&writer, SYNATUDOR_USER_ID_LEN);
  ok &= fpi_byte_writer_put_data (&writer, (guint8 *) data->user_id, SYNATUDOR_USER_ID_LEN);
  ok &= fpi_byte_writer_put_uint16_le (&writer, TAG_FINGER);
  ok &= fpi_byte_writer_put_uint32_le (&writer, 1);
  ok &= fpi_byte_writer_put_uint8 (&writer, fp_print_get_finger (print));
  g_assert (ok);

  cmd = fpi_byte_writer_reset_and_get_data (&writer);
  run_command (self, ssm, cmd, 13 + payload_len, 2, commit_cb);
}

static void
enroll_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceSynatudor *self = FPI_DEVICE_SYNATUDOR (device);
  guint8 cmd[13] = { CMD_ENROLL };
  const guint8 get_info[] = { CMD_DB_INFO, 1 };
  const guint8 cleanup[] = { CMD_DB_CLEANUP, 1 };

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case ENROLL_CHECK_STORAGE:
      run_command (self, ssm, get_info, sizeof (get_info), 64, enroll_storage_cb);
      break;

    case ENROLL_CLEANUP:
      run_command (self, ssm, cleanup, sizeof (cleanup), 8, next_state_cb);
      break;

    case ENROLL_START:
      cmd[1] = ENROLL_CMD_START;
      run_command (self, ssm, cmd, 13, 6, next_state_cb);
      break;

    case ENROLL_CAPTURE:
      start_capture (ssm, device);
      break;

    case ENROLL_ADD_IMAGE:
      cmd[1] = ENROLL_CMD_ADD_IMAGE;
      run_command (self, ssm, cmd, 5, 82, add_image_cb);
      break;

    case ENROLL_COMMIT:
      commit_enrollment (self, ssm);
      break;

    case ENROLL_FINISH:
      cmd[1] = ENROLL_CMD_FINISH;
      run_command (self, ssm, cmd, 5, 2, next_state_cb);
      break;
    }
}

static void
enroll_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  EnrollData *data = fpi_ssm_get_data (ssm);
  FpPrint *print = NULL;

  if (error && !data->stored)
    {
      abort_capture (device, error);
      return;
    }

  /* The print is on the sensor, so the application has to know about it */
  if (error)
    fp_warn ("Could not finish the enrollment: %s", error->message);
  g_clear_error (&error);

  fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
  fpi_device_get_enroll_data (device, &print);
  print_set_data (print, data->template_id, data->user_id);
  fpi_device_enroll_complete (device, g_object_ref (print), NULL);
}

static void
synatudor_enroll (FpDevice *device)
{
  g_autofree char *user_id = NULL;
  EnrollData *data = g_new0 (EnrollData, 1);
  FpPrint *print = NULL;
  FpiSsm *ssm;

  fpi_device_get_enroll_data (device, &print);
  user_id = fpi_print_generate_user_id (print);
  /* Does not cut UTF-8 characters, the remaining bytes stay zero */
  g_utf8_strncpy (data->user_id, user_id,
                  g_utf8_strlen (user_id, SYNATUDOR_USER_ID_LEN - 1));

  ssm = fpi_ssm_new (device, enroll_run_state, ENROLL_NUM_STATES);
  fpi_ssm_set_data (ssm, data, g_free);
  fpi_ssm_start (ssm, enroll_done);
}

/* Verify and identify ===================================================== */

enum {
  MATCH_CAPTURE,
  MATCH_CHECK_QUALITY,
  MATCH_RUN,
  MATCH_NUM_STATES,
};

/* Either the print that was found, or NULL and possibly a retry error */
static void
report_match (FpDevice *device, FpPrint *found, GError *retry)
{
  if (fpi_device_get_current_action (device) == FPI_DEVICE_ACTION_IDENTIFY)
    {
      GPtrArray *prints = NULL;
      FpPrint *match = NULL;
      guint index;

      fpi_device_get_identify_data (device, &prints);
      if (found && g_ptr_array_find_with_equal_func (prints, found,
                                                     (GEqualFunc) fp_print_equal, &index))
        match = g_ptr_array_index (prints, index);

      fpi_device_identify_report (device, match, found, retry);
    }
  else
    {
      FpPrint *print = NULL;
      FpiMatchResult result = FPI_MATCH_FAIL;

      fpi_device_get_verify_data (device, &print);
      if (retry)
        result = FPI_MATCH_ERROR;
      else if (found && fp_print_equal (print, found))
        result = FPI_MATCH_SUCCESS;

      fpi_device_verify_report (device, result, found, retry);
    }
}

static void
quality_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  guint32 type, len, quality;

  if (retry_if_busy (self, ssm, status))
    return;

  /* This is only used for better feedback, so ignore any problems */
  if (!status_is_ok (status) ||
      !fpi_byte_reader_get_uint32_le (reader, &type) ||
      !fpi_byte_reader_get_uint32_le (reader, &len) || len < 4 ||
      !fpi_byte_reader_get_uint32_le (reader, &quality))
    {
      fp_dbg ("Image quality is not available (status 0x%04x)", status);
      fpi_ssm_next_state (ssm);
      return;
    }

  fp_dbg ("Image quality %u%%", quality);
  if (quality < SYNATUDOR_MIN_QUALITY)
    {
      report_match (FP_DEVICE (self), NULL,
                    fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER));
      fpi_ssm_mark_completed (ssm);
      return;
    }

  fpi_ssm_next_state (ssm);
}

static void
match_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  g_autoptr(FpPrint) found = NULL;
  const guint8 *payload;
  guint32 stats_len, extra_len, payload_len;

  if (retry_if_busy (self, ssm, status))
    return;

  if (status != STATUS_NO_MATCH && status != STATUS_NO_OBJECT_2)
    {
      if (!check_status (ssm, status))
        return;

      if (!fpi_byte_reader_skip (reader, SYNATUDOR_ID_LEN) ||
          !fpi_byte_reader_get_uint32_le (reader, &stats_len) ||
          !fpi_byte_reader_get_uint32_le (reader, &extra_len) ||
          !fpi_byte_reader_get_uint32_le (reader, &payload_len) ||
          !fpi_byte_reader_skip (reader, stats_len) ||
          !fpi_byte_reader_skip (reader, extra_len) ||
          !fpi_byte_reader_get_data (reader, payload_len, &payload))
        {
          fail_proto (ssm, "Invalid match reply");
          return;
        }

      found = print_from_payload (FP_DEVICE (self), payload, payload_len);
      if (!found)
        fp_info ("Finger matches a print of another system");
    }

  report_match (FP_DEVICE (self), found, NULL);
  fpi_ssm_next_state (ssm);
}

static void
match_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceSynatudor *self = FPI_DEVICE_SYNATUDOR (device);
  const guint8 get_quality[] = { CMD_IMAGE_METRICS, 0, 0, 1, 0 };
  /* Always match against all prints. Never pass a list of 0xff filled IDs, it
   * is said to crash the firmware. */
  const guint8 identify[13] = { CMD_IDENTIFY, 1 };

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case MATCH_CAPTURE:
      start_capture (ssm, device);
      break;

    case MATCH_CHECK_QUALITY:
      run_command (self, ssm, get_quality, sizeof (get_quality), 70, quality_cb);
      break;

    case MATCH_RUN:
      run_command (self, ssm, identify, sizeof (identify), 1602, match_cb);
      break;
    }
}

static void
match_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  if (error)
    {
      abort_capture (device, error);
      return;
    }

  fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
  if (fpi_device_get_current_action (device) == FPI_DEVICE_ACTION_IDENTIFY)
    fpi_device_identify_complete (device, NULL);
  else
    fpi_device_verify_complete (device, NULL);
}

static void
synatudor_match (FpDevice *device)
{
  fpi_ssm_start (fpi_ssm_new (device, match_run_state, MATCH_NUM_STATES), match_done);
}

/* List ==================================================================== */

enum {
  LIST_INFO,
  LIST_TEMPLATES,
  LIST_PAYLOADS,
  LIST_PAYLOAD_INFO,
  LIST_PAYLOAD_DATA,
  LIST_NEXT,
  LIST_NUM_STATES,
};

typedef struct
{
  GPtrArray *prints;
  guint16    num_templates;
  guint16    num_payloads;
  guint8    *templates;
  guint      index;
  guint8     payload_id[SYNATUDOR_ID_LEN];
  guint32    payload_len;
} ListData;

static void
list_data_free (ListData *data)
{
  g_clear_pointer (&data->prints, g_ptr_array_unref);
  g_free (data->templates);
  g_free (data);
}

static void
list_info_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  ListData *data = fpi_ssm_get_data (ssm);
  const guint8 *info;

  if (!check_status (ssm, status))
    return;

  if (!fpi_byte_reader_get_data (reader, 38, &info))
    {
      fail_proto (ssm, "Invalid storage information");
      return;
    }

  fp_dbg ("Used/deleted/free: users %d/%d/%d, templates %d/%d/%d, payloads %d/%d/%d",
          FP_READ_UINT16_LE (info + 20), FP_READ_UINT16_LE (info + 22),
          FP_READ_UINT16_LE (info + 24), FP_READ_UINT16_LE (info + 26),
          FP_READ_UINT16_LE (info + 28), FP_READ_UINT16_LE (info + 30),
          FP_READ_UINT16_LE (info + 32), FP_READ_UINT16_LE (info + 34),
          FP_READ_UINT16_LE (info + 36));
  data->num_templates = FP_READ_UINT16_LE (info + 26);
  data->num_payloads = FP_READ_UINT16_LE (info + 32);

  if (data->num_templates == 0)
    fpi_ssm_mark_completed (ssm);
  else
    fpi_ssm_next_state (ssm);
}

static void
list_templates_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  ListData *data = fpi_ssm_get_data (ssm);

  if (!check_status (ssm, status))
    return;

  if (!fpi_byte_reader_get_uint16_le (reader, &data->num_templates) ||
      !fpi_byte_reader_dup_data (reader, data->num_templates * SYNATUDOR_ID_LEN,
                                 &data->templates))
    {
      fail_proto (ssm, "Invalid template list");
      return;
    }

  if (data->num_templates == 0)
    fpi_ssm_mark_completed (ssm);
  else
    fpi_ssm_next_state (ssm);
}

static void
list_payloads_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  ListData *data = fpi_ssm_get_data (ssm);
  const guint8 *payload_id;
  guint16 count;

  /* Interrupted enrollments leave templates without a payload behind */
  if (!status_is_ok (status) ||
      !fpi_byte_reader_get_uint16_le (reader, &count) || count == 0 ||
      !fpi_byte_reader_get_data (reader, SYNATUDOR_ID_LEN, &payload_id))
    {
      fp_dbg ("Template %u has no payload", data->index);
      fpi_ssm_jump_to_state (ssm, LIST_NEXT);
      return;
    }

  memcpy (data->payload_id, payload_id, SYNATUDOR_ID_LEN);
  fpi_ssm_next_state (ssm);
}

static void
list_payload_info_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  ListData *data = fpi_ssm_get_data (ssm);

  if (!check_status (ssm, status))
    return;

  if (!fpi_byte_reader_skip (reader, 46) ||
      !fpi_byte_reader_get_uint32_le (reader, &data->payload_len) ||
      data->payload_len > G_MAXUINT16)
    {
      fail_proto (ssm, "Invalid payload information");
      return;
    }

  fpi_ssm_next_state (ssm);
}

static void
list_payload_data_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  ListData *data = fpi_ssm_get_data (ssm);
  const guint8 *payload;
  guint32 len;
  FpPrint *print;

  if (!check_status (ssm, status))
    return;

  if (!fpi_byte_reader_skip (reader, 2) ||
      !fpi_byte_reader_get_uint32_le (reader, &len) ||
      !fpi_byte_reader_get_data (reader, len, &payload))
    {
      fail_proto (ssm, "Invalid payload");
      return;
    }

  print = print_from_payload (FP_DEVICE (self), payload, len);
  if (print)
    g_ptr_array_add (data->prints, print);
  else
    fp_dbg ("Template %u belongs to another system", data->index);

  fpi_ssm_next_state (ssm);
}

static void
list_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceSynatudor *self = FPI_DEVICE_SYNATUDOR (device);
  ListData *data = fpi_ssm_get_data (ssm);
  const guint8 get_info[] = { CMD_DB_INFO, 1 };
  guint8 all[SYNATUDOR_ID_LEN];

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case LIST_INFO:
      run_command (self, ssm, get_info, sizeof (get_info), 64, list_info_cb);
      break;

    case LIST_TEMPLATES:
      memset (all, 0xff, sizeof (all));
      send_object_command (self, ssm, CMD_DB_LIST, OBJECT_TEMPLATE, all,
                           4 + data->num_templates * SYNATUDOR_ID_LEN, list_templates_cb);
      break;

    case LIST_PAYLOADS:
      send_object_command (self, ssm, CMD_DB_LIST, OBJECT_PAYLOAD,
                           data->templates + data->index * SYNATUDOR_ID_LEN,
                           4 + data->num_payloads * SYNATUDOR_ID_LEN, list_payloads_cb);
      break;

    case LIST_PAYLOAD_INFO:
      send_object_command (self, ssm, CMD_DB_OBJECT_INFO, OBJECT_PAYLOAD,
                           data->payload_id, 52, list_payload_info_cb);
      break;

    case LIST_PAYLOAD_DATA:
      send_object_command (self, ssm, CMD_DB_OBJECT_DATA, OBJECT_PAYLOAD,
                           data->payload_id, 8 + data->payload_len, list_payload_data_cb);
      break;

    case LIST_NEXT:
      if (++data->index < data->num_templates)
        fpi_ssm_jump_to_state (ssm, LIST_PAYLOADS);
      else
        fpi_ssm_mark_completed (ssm);
      break;
    }
}

static void
list_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  ListData *data = fpi_ssm_get_data (ssm);

  fpi_device_list_complete (device, error ? NULL : g_steal_pointer (&data->prints), error);
}

static void
synatudor_list (FpDevice *device)
{
  ListData *data = g_new0 (ListData, 1);
  FpiSsm *ssm = fpi_ssm_new (device, list_run_state, LIST_NUM_STATES);

  data->prints = g_ptr_array_new_with_free_func (g_object_unref);
  fpi_ssm_set_data (ssm, data, (GDestroyNotify) list_data_free);
  fpi_ssm_start (ssm, list_done);
}

/* Delete ================================================================== */

enum {
  DELETE_GET_USER,
  DELETE_TEMPLATE,
  DELETE_CHECK_USER,
  DELETE_USER,
  DELETE_NUM_STATES,
};

typedef struct
{
  guint8   template_id[SYNATUDOR_ID_LEN];
  guint8   user_id[SYNATUDOR_ID_LEN];
  gboolean deleted;
} DeleteData;

static void
delete_get_user_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  DeleteData *data = fpi_ssm_get_data (ssm);
  const guint8 *user_id;
  guint8 root_id[SYNATUDOR_ID_LEN];

  if (status == STATUS_NO_OBJECT || status == STATUS_NO_OBJECT_2)
    {
      fpi_ssm_mark_failed (ssm, fpi_device_error_new (FP_DEVICE_ERROR_DATA_NOT_FOUND));
      return;
    }

  if (!check_status (ssm, status))
    return;

  memset (root_id, 0xff, sizeof (root_id));
  /* The first ID is the root object, which is also a wildcard. It must never
   * be deleted by accident. */
  if (!fpi_byte_reader_skip (reader, 2 + SYNATUDOR_ID_LEN) ||
      !fpi_byte_reader_get_data (reader, SYNATUDOR_ID_LEN, &user_id) ||
      memcmp (user_id, root_id, SYNATUDOR_ID_LEN) == 0)
    {
      fail_proto (ssm, "Invalid template information");
      return;
    }

  memcpy (data->user_id, user_id, SYNATUDOR_ID_LEN);
  fpi_ssm_next_state (ssm);
}

static void
delete_object_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  DeleteData *data = fpi_ssm_get_data (ssm);
  guint16 count;

  if (!check_status (ssm, status))
    return;

  /* The status is also fine if nothing was deleted */
  if (!fpi_byte_reader_get_uint16_le (reader, &count) || count == 0)
    {
      fail_proto (ssm, "Sensor did not delete the object");
      return;
    }

  data->deleted = TRUE;
  fpi_ssm_next_state (ssm);
}

static void
delete_check_user_cb (FpiDeviceSynatudor *self, FpiSsm *ssm, guint16 status, FpiByteReader *reader)
{
  guint16 count;

  /* Only remove the user if it is certain that it has no other prints */
  if (status_is_ok (status) && fpi_byte_reader_get_uint16_le (reader, &count) && count == 0)
    {
      fpi_ssm_next_state (ssm);
      return;
    }

  fp_dbg ("Keeping the user of the deleted print (status 0x%04x)", status);
  fpi_ssm_mark_completed (ssm);
}

static void
delete_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceSynatudor *self = FPI_DEVICE_SYNATUDOR (device);
  DeleteData *data = fpi_ssm_get_data (ssm);

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case DELETE_GET_USER:
      send_object_command (self, ssm, CMD_DB_OBJECT_INFO, OBJECT_TEMPLATE,
                           data->template_id, 52, delete_get_user_cb);
      break;

    case DELETE_TEMPLATE:
      send_object_command (self, ssm, CMD_DB_DELETE, OBJECT_TEMPLATE,
                           data->template_id, 4, delete_object_cb);
      break;

    case DELETE_CHECK_USER:
      send_object_command (self, ssm, CMD_DB_LIST, OBJECT_TEMPLATE, data->user_id,
                           4 + SYNATUDOR_MAX_EVENTS * SYNATUDOR_ID_LEN, delete_check_user_cb);
      break;

    case DELETE_USER:
      send_object_command (self, ssm, CMD_DB_DELETE, OBJECT_USER,
                           data->user_id, 4, delete_object_cb);
      break;
    }
}

static void
delete_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  DeleteData *data = fpi_ssm_get_data (ssm);

  /* The template is deleted first, an empty user does no harm */
  if (error && data->deleted)
    {
      fp_warn ("Could not delete the user of the print: %s", error->message);
      g_clear_error (&error);
    }

  fpi_device_delete_complete (device, error);
}

static void
synatudor_delete (FpDevice *device)
{
  g_autofree DeleteData *data = g_new0 (DeleteData, 1);
  FpPrint *print = NULL;
  FpiSsm *ssm;

  fpi_device_get_delete_data (device, &print);
  if (!print_get_template_id (print, data->template_id))
    {
      fpi_device_delete_complete (device, fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID));
      return;
    }

  ssm = fpi_ssm_new (device, delete_run_state, DELETE_NUM_STATES);
  fpi_ssm_set_data (ssm, g_steal_pointer (&data), g_free);
  fpi_ssm_start (ssm, delete_done);
}

/* ========================================================================= */

static void
fpi_device_synatudor_init (FpiDeviceSynatudor *self)
{
}

static void
fpi_device_synatudor_class_init (FpiDeviceSynatudorClass *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);

  dev_class->id = FP_COMPONENT;
  dev_class->full_name = "Synaptics Tudor Match-on-Chip";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->id_table = id_table;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->nr_enroll_stages = SYNATUDOR_ENROLL_STAGES;
  /* The sensor does not heat up from waiting for a finger */
  dev_class->temp_hot_seconds = -1;

  dev_class->open = synatudor_open;
  dev_class->close = synatudor_close;
  dev_class->enroll = synatudor_enroll;
  dev_class->verify = synatudor_match;
  dev_class->identify = synatudor_match;
  dev_class->list = synatudor_list;
  dev_class->delete = synatudor_delete;

  fpi_device_class_auto_initialize_features (dev_class);
}
