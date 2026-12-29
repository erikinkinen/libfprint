/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Native SPI capture and the independently maintained Sam7 FW9369 matcher. */
#define FP_COMPONENT "ft9362"

#include "drivers_api.h"
#include "sam7/include/fte3600_auth.h"
#include "sam7/include/fte3600_fw9369_grayscale.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/focaltech_fp.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define FT_NODE "focaltech_fp"
#define CALIBRATION_FRAMES 4
#define POLL_MS 60
#define PRESS_FRAMES 3
#define LIFT_FRAMES 2

G_STATIC_ASSERT (FT9362_FRAME_BYTES == FT9362_FRAME_SIZE * sizeof (guint16));
G_STATIC_ASSERT (FT9362_WIDTH == 64 && FT9362_HEIGHT == 80);

struct _FpiDeviceFt9362
{
  FpDevice parent;
  gint fd;
};

G_DECLARE_FINAL_TYPE (FpiDeviceFt9362, fpi_device_ft9362, FPI, DEVICE_FT9362, FpDevice);
G_DEFINE_TYPE (FpiDeviceFt9362, fpi_device_ft9362, FP_TYPE_DEVICE);

static const FpIdEntry id_table[] = {
  {
    .udev_types = FPI_DEVICE_UDEV_SUBTYPE_SPI_MISC,
    .misc_name = FT_NODE,
    .spi_driver = "focaltech-ft9362",
  },
  { .udev_types = 0 },
};

static GError *
io_error (int err)
{
  return g_error_new_literal (G_IO_ERROR, g_io_error_from_errno (err), g_strerror (err));
}

static void
ft_open (FpDevice *dev)
{
  FpiDeviceFt9362 *self = FPI_DEVICE_FT9362 (dev);

  self->fd = open ("/dev/" FT_NODE, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  fpi_device_open_complete (dev, self->fd < 0 ? io_error (errno) : NULL);
}

static void
ft_close (FpDevice *dev)
{
  FpiDeviceFt9362 *self = FPI_DEVICE_FT9362 (dev);
  GError *error = NULL;

  if (self->fd >= 0 && close (self->fd) < 0)
    error = io_error (errno);
  self->fd = -1;
  fpi_device_close_complete (dev, error);
}

/* One worker owns the sensor and its scratch buffers until STOP. */
typedef struct
{
  FpiDeviceAction action;
  GAsyncQueue *events;
  GPtrArray *templates;
  GBytes *result;
  gint best;
  gboolean retry;
  guint16 reference[FT9362_FRAME_SIZE];
  guint16 frame[FT9362_FRAME_SIZE];
  guint16 pressed[FT9362_FRAME_SIZE];
  guint8 pixels[FT9362_FRAME_SIZE];
  struct fte3600_fw9369_grayscale_workspace scratch;
} Acquisition;

static void
free_acquisition (Acquisition *acq)
{
  g_clear_pointer (&acq->events, g_async_queue_unref);
  g_clear_pointer (&acq->templates, g_ptr_array_unref);
  g_clear_pointer (&acq->result, g_bytes_unref);
  explicit_bzero (acq, sizeof (*acq));
  g_free (acq);
}

typedef struct
{
  FpFingerStatusFlags status;
  gboolean progress;
  FpDeviceRetry retry;
  guint completed;
} Event;

/* Only the initiating main context touches the libfprint state machine.
 * Completion drains any events queued just before the worker returned. */
static gboolean
dispatch (gpointer data)
{
  GTask *task = G_TASK (data);
  FpDevice *dev = g_task_get_source_object (task);
  Acquisition *acq = g_task_get_task_data (task);
  Event *event;

  while ((event = g_async_queue_try_pop (acq->events)))
    {
      fpi_device_report_finger_status (dev, event->status);
      if (event->progress)
        fpi_device_enroll_progress (dev, event->completed, NULL,
                                    event->retry ? fpi_device_retry_new (event->retry) : NULL);
      g_free (event);
    }
  return G_SOURCE_REMOVE;
}

static void
notify (GTask *task, Event event)
{
  Acquisition *acq = g_task_get_task_data (task);
  g_autoptr(GSource) source = g_idle_source_new ();

  g_async_queue_push (acq->events, g_memdup2 (&event, sizeof (event)));
  g_source_set_priority (source, G_PRIORITY_DEFAULT);
  g_task_attach_source (task, source, dispatch);
}

static gboolean
read_frame (GTask *task, GError **error)
{
  FpiDeviceFt9362 *self = g_task_get_source_object (task);
  Acquisition *acq = g_task_get_task_data (task);
  ssize_t size;

  if (g_cancellable_set_error_if_cancelled (g_task_get_cancellable (task), error))
    return FALSE;
  size = read (self->fd, acq->frame, FT9362_FRAME_BYTES);
  if (size != FT9362_FRAME_BYTES)
    {
      *error = io_error (size < 0 ? errno : EIO);
      return FALSE;
    }
  for (guint i = 0; i < FT9362_FRAME_SIZE; i++)
    if (acq->frame[i] > 4095)
      {
        *error = fpi_device_error_new (FP_DEVICE_ERROR_PROTO);
        return FALSE;
      }
  return TRUE;
}

static gboolean
get_identity (GTask *task, Fte3600AuthIdentity *identity, GError **error)
{
  FpiDeviceFt9362 *self = g_task_get_source_object (task);
  struct ft9362_info info = { 0 };

  if (ioctl (self->fd, FT9362_IOC_GET_INFO, &info) < 0)
    {
      *error = io_error (errno);
      return FALSE;
    }
  if (info.chip_id != 0x9362 || info.width != FT9362_WIDTH ||
      info.height != FT9362_HEIGHT || info.reserved)
    {
      *error = fpi_device_error_new (FP_DEVICE_ERROR_PROTO);
      return FALSE;
    }

  /* Same raw-ID to profile mapping as the upstream device_session.c. */
  const struct fte3600_device_status status = {
    .state = FTE3600_DEVICE_IDLE, .error = FTE3600_DEVICE_OK,
    .model = FTE3600_MODEL_FW9369, .raw_id = info.chip_id, .chip_id = 0x9369,
    .width = info.width, .height = info.height,
    .startup_complete = 1, .calibration_complete = 1,
  };
  return fte3600_auth_identity_from_status (&status, identity, error);
}

typedef enum
{
  SURFACE_CLEAR,
  SURFACE_PRESSED,
  SURFACE_BRIGHTER,
  SURFACE_UNSTABLE,
} Surface;

static Surface
surface_state (Acquisition *acq, gint frames)
{
  const gint count = (FT9362_WIDTH - 6) * (FT9362_HEIGHT - 4);
  gint64 sum = 0, squares = 0, variance;

  for (guint y = 2; y < FT9362_HEIGHT - 2; y++)
    for (guint x = 3; x < FT9362_WIDTH - 3; x++)
      {
        guint i = y * FT9362_WIDTH + x;
        gint diff = (acq->reference[i] + frames / 2) / frames - acq->frame[i];
        sum += diff;
        squares += diff * diff;
      }
  variance = count * squares - sum * sum;
  if (sum > count * 160 && variance > (gint64) count * count * 24 * 24)
    return SURFACE_PRESSED;
  if (sum <= -count * 96)
    return SURFACE_BRIGHTER;
  /* Variance of a noisy exposure minus an n-frame average scales as
   * 1 + 1/n. Normalize the shorter calibration windows to four frames.
   * For a complete reference the release limit remains exactly 20. */
  if (ABS (sum) < count * 96 &&
      variance * frames * (CALIBRATION_FRAMES + 1) <
      (gint64) count * count * 20 * 20 * (frames + 1) * CALIBRATION_FRAMES)
    return SURFACE_CLEAR;
  return SURFACE_UNSTABLE;
}

/* fprintd announces a successful duplicate check before starting enrollment.
 * A quick second press can overlap our next four background exposures. Never
 * average a transition into the reference or count it as a new contact. */
static gboolean
read_reference (GTask *task, GError **error)
{
  Acquisition *acq = g_task_get_task_data (task);
  gboolean covered = FALSE;
  guint total = 0, frames = 0;

  while (frames < CALIBRATION_FRAMES)
    {
      if (!read_frame (task, error))
        return FALSE;
      if (frames)
        {
          Surface state = surface_state (acq, frames);

          /* A first exposure can already have partial contact. Detect
           * the lift relative to the darker press, then start afresh. */
          if (covered && state != SURFACE_BRIGHTER)
            {
              g_usleep (POLL_MS * 1000);
              continue;
            }
          covered = state == SURFACE_PRESSED;
          if (covered)
            {
              notify (task, (Event) { .status = FP_FINGER_STATUS_PRESENT,
                                      .progress = acq->action == FPI_DEVICE_ACTION_ENROLL,
                                      .retry = FP_DEVICE_RETRY_REMOVE_FINGER });
            }
          if (state == SURFACE_UNSTABLE)
            g_usleep (POLL_MS * 1000);
          if (state != SURFACE_CLEAR)
            frames = 0;
        }
      if (!frames)
        memcpy (acq->reference, acq->frame, FT9362_FRAME_BYTES);
      else
        for (guint i = 0; i < FT9362_FRAME_SIZE; i++)
          acq->reference[i] += acq->frame[i];
      frames++;
    }
  for (guint i = 0; i < FT9362_FRAME_SIZE; i++)
    total += acq->reference[i] / CALIBRATION_FRAMES;
  if (total < 1440 * FT9362_FRAME_SIZE || total > 3280 * FT9362_FRAME_SIZE)
    {
      *error = io_error (EIO);
      return FALSE;
    }

  return TRUE;
}

static gboolean
wait_for_contact (GTask *task, gboolean first, GError **error)
{
  Acquisition *acq = g_task_get_task_data (task);
  guint pressed = 0, lifted = 0, brighter = 0;

  notify (task, (Event) { .status = FP_FINGER_STATUS_NEEDED });
  while (lifted < LIFT_FRAMES)
    {
      Surface state;

      g_usleep (POLL_MS * 1000);
      if (!read_frame (task, error))
        return FALSE;
      state = surface_state (acq, CALIBRATION_FRAMES);

      /* A finger covering all four exposures can itself look stable.
       * On release the clear surface is brighter than that reference.
       * Discard any partial contact and require a fresh press and lift. */
      brighter = state == SURFACE_BRIGHTER ? brighter + 1 : 0;
      if (first && brighter == LIFT_FRAMES)
        {
          if (!read_reference (task, error))
            return FALSE;
          pressed = lifted = brighter = 0;
          notify (task, (Event) { .status = FP_FINGER_STATUS_NEEDED });
          continue;
        }

      if (pressed == PRESS_FRAMES)
        {
          lifted = state == SURFACE_CLEAR ? lifted + 1 : 0;
          continue;
        }
      pressed = state == SURFACE_PRESSED ? pressed + 1 : 0;
      if (pressed == PRESS_FRAMES - 1)
        memcpy (acq->pressed, acq->frame, FT9362_FRAME_BYTES);
      if (pressed == PRESS_FRAMES)
        {
          for (guint i = 0; i < FT9362_FRAME_SIZE; i++)
            acq->pressed[i] += acq->frame[i];
          notify (task, (Event) { .status = FP_FINGER_STATUS_PRESENT });
        }
    }

  notify (task, (Event) { .status = FP_FINGER_STATUS_NONE });
  return TRUE;
}

/* Subtract the last two stable frames from the empty reference at full
 * precision. Repeat valid edge data, then run the upstream scalar passes. */
static gboolean
grayscale (Acquisition *acq)
{
  struct fte3600_fw9369_grayscale_buffers buffers = {
    acq->frame, FT9362_FRAME_SIZE, acq->pressed, FT9362_FRAME_SIZE,
    acq->pixels, FT9362_FRAME_SIZE
  };

  for (guint y = 0; y < FT9362_HEIGHT; y++)
    for (guint x = 0; x < FT9362_WIDTH; x++)
      {
        guint i = CLAMP (y, 1, FT9362_HEIGHT - 2) * FT9362_WIDTH + CLAMP (x, 2, FT9362_WIDTH - 3);
        gint diff = acq->reference[i] - (CALIBRATION_FRAMES / 2) * acq->pressed[i];

        acq->frame[y * FT9362_WIDTH + x] = MAX (diff + CALIBRATION_FRAMES / 2, 0) / CALIBRATION_FRAMES;
      }
  if (fte3600_fw9369_grayscale_run (FTE3600_FW9369_GRAYSCALE_WHITE_POINTS,
                                    FT9362_WIDTH, FT9362_HEIGHT, NULL, &buffers,
                                    NULL, 0, NULL, NULL, NULL) != FTE3600_FW9369_GRAYSCALE_OK)
    return FALSE;

  buffers.input = acq->pressed;
  buffers.processed = acq->frame;
  return fte3600_fw9369_grayscale_run (FTE3600_FW9369_GRAYSCALE_NORMALIZE,
                                       FT9362_WIDTH, FT9362_HEIGHT, NULL, &buffers,
                                       &acq->scratch, sizeof (acq->scratch),
                                       NULL, NULL, NULL) == FTE3600_FW9369_GRAYSCALE_OK;
}

static gboolean
cancelled (gpointer data)
{
  return g_cancellable_is_cancelled (data);
}

static gboolean
retryable (GError *error)
{
  return g_error_matches (error, FTE3600_AUTH_ERROR, FTE3600_AUTH_LOW_QUALITY) ||
         g_error_matches (error, FTE3600_AUTH_ERROR, FTE3600_AUTH_DUPLICATE) ||
         g_error_matches (error, FTE3600_AUTH_ERROR, FTE3600_AUTH_INCONSISTENT);
}

static gboolean
acquire (GTask *task, GCancellable *cancel, GError **error)
{
  Acquisition *acq = g_task_get_task_data (task);
  Fte3600AuthIdentity identity;
  g_autoptr(GPtrArray) gallery = g_ptr_array_new_with_free_func ((GDestroyNotify) fte3600_auth_template_free);
  g_autoptr(Fte3600AuthEnrollment) enrollment = NULL;

  if (!get_identity (task, &identity, error) || !read_reference (task, error))
    return FALSE;
  for (guint i = 0; i < acq->templates->len; i++)
    {
      GBytes *bytes = g_ptr_array_index (acq->templates, i);
      Fte3600AuthTemplate *print = fte3600_auth_template_decode_full (bytes, cancelled, cancel, error);

      if (!print)
        return FALSE;
      g_ptr_array_add (gallery, print);
      if (!fte3600_auth_identity_equal (&identity, fte3600_auth_template_identity (print)))
        {
          *error = fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID);
          return FALSE;
        }
    }
  if (acq->action == FPI_DEVICE_ACTION_ENROLL)
    {
      enrollment = fte3600_auth_enrollment_new (&identity, error);
      if (!enrollment)
        return FALSE;
    }

  for (gboolean first = TRUE; ; first = FALSE)
    {
      if (!wait_for_contact (task, first, error))
        return FALSE;
      if (!grayscale (acq))
        {
          *error = fpi_device_error_new (FP_DEVICE_ERROR_PROTO);
          return FALSE;
        }
      if (!enrollment)
        break;

      guint count = 0;
      gboolean accepted = fte3600_auth_enrollment_add_full (enrollment, acq->pixels, FT9362_FRAME_SIZE,
                                                            FT9362_WIDTH, &count, cancelled, cancel, error);
      if (!accepted && !retryable (*error))
        return FALSE;
      g_clear_error (error);
      notify (task, (Event) { .progress = TRUE, .completed = count,
                              .retry = accepted ? 0 : FP_DEVICE_RETRY_CENTER_FINGER });
      if (count == FTE3600_AUTH_ENROLL_SAMPLES)
        {
          g_autoptr(Fte3600AuthTemplate) print = fte3600_auth_enrollment_finish (enrollment, error);
          if (!print)
            return FALSE;
          acq->result = fte3600_auth_template_encode (print);
          return acq->result != NULL;
        }
    }

  if (acq->action == FPI_DEVICE_ACTION_CAPTURE)
    return TRUE;
  g_autoptr(Fte3600AuthProbe) probe = fte3600_auth_probe_new_full (&identity, acq->pixels,
                                                                  FT9362_FRAME_SIZE, FT9362_WIDTH,
                                                                  cancelled, cancel, error);
  if (!probe)
    {
      if (!retryable (*error))
        return FALSE;
      g_clear_error (error);
      acq->retry = TRUE;
      return TRUE;
    }

  Fte3600AuthMatch match;
  if (!fte3600_auth_identify_full (probe, gallery, &acq->best, &match, cancelled, cancel, error))
    return FALSE;
  /* A Sam7 probe differs from the enrolled template. Omit the optional
   * scan on a match, as libfprint checks raw scans for exact equality. */
  if (match.matched)
    return acq->best >= 0 && (guint) acq->best < gallery->len;

  /* A miss includes the empty gallery check before enrollment. */
  acq->best = -1;
  acq->result = fte3600_auth_probe_encode (probe);
  return acq->result != NULL;
}

static void
worker (GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
  FpiDeviceFt9362 *self = source;
  g_autoptr(GError) error = NULL;

  if (g_task_return_error_if_cancelled (task))
    return;
  if (self->fd < 0 || ioctl (self->fd, FT9362_IOC_START, 0) < 0)
    {
      g_task_return_error (task, io_error (self->fd < 0 ? EBADF : errno));
      return;
    }
  if (!acquire (task, cancel, &error) && (!error || error->domain == FTE3600_AUTH_ERROR))
    {
      /* The matcher may include diagnostic feature data in its errors. */
      g_clear_error (&error);
      error = fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID);
    }
  if (ioctl (self->fd, FT9362_IOC_STOP, 0) < 0)
    {
      if (!error)
        error = io_error (errno);
      close (self->fd);
      self->fd = -1;
    }

  if (error)
    g_task_return_error (task, g_steal_pointer (&error));
  else
    g_task_return_boolean (task, TRUE);
}

static void
set_print (FpPrint *print, GBytes *bytes)
{
  fpi_print_set_type (print, FPI_PRINT_RAW);
  fpi_print_set_device_stored (print, FALSE);
  g_object_set (print, "fpi-data", g_variant_new_from_bytes (G_VARIANT_TYPE ("ay"), bytes, TRUE), NULL);
}

static void
complete (GObject *object, GAsyncResult *result, gpointer data)
{
  FpDevice *dev = FP_DEVICE (object);
  GTask *task = G_TASK (result);
  Acquisition *acq = g_task_get_task_data (task);
  GError *error = NULL;
  FpPrint *scan = NULL;

  dispatch (task);
  fpi_device_report_finger_status (dev, FP_FINGER_STATUS_NONE);
  if (!g_task_propagate_boolean (task, &error))
    {
      fpi_device_action_error (dev, error);
      return;
    }
  if (acq->action == FPI_DEVICE_ACTION_CAPTURE)
    {
      FpImage *image = fp_image_new (FT9362_WIDTH, FT9362_HEIGHT);

      memcpy (image->data, acq->pixels, FT9362_FRAME_SIZE);
      fpi_device_capture_complete (dev, image, NULL);
      return;
    }
  if (acq->action == FPI_DEVICE_ACTION_ENROLL)
    {
      FpPrint *print;
      fpi_device_get_enroll_data (dev, &print);
      set_print (print, acq->result);
      fpi_device_enroll_complete (dev, g_object_ref (print), NULL);
      return;
    }

  if (acq->retry)
    error = fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER);
  else if (acq->result)
    {
      scan = fp_print_new (dev);
      set_print (scan, acq->result);
    }
  if (acq->action == FPI_DEVICE_ACTION_VERIFY)
    {
      fpi_device_verify_report (dev, error ? FPI_MATCH_ERROR :
                                 acq->best >= 0 ? FPI_MATCH_SUCCESS : FPI_MATCH_FAIL, scan, error);
      fpi_device_verify_complete (dev, NULL);
    }
  else
    {
      GPtrArray *gallery;
      fpi_device_get_identify_data (dev, &gallery);
      fpi_device_identify_report (dev, acq->best >= 0 ? g_ptr_array_index (gallery, acq->best) : NULL,
                                  scan, error);
      fpi_device_identify_complete (dev, NULL);
    }
}

static void
start (FpDevice *dev)
{
  g_autoptr(GTask) task = g_task_new (dev, fpi_device_get_cancellable (dev), complete, NULL);
  Acquisition *acq = g_new0 (Acquisition, 1);
  FpPrint *verify = NULL;
  GPtrArray *gallery = NULL;

  acq->action = fpi_device_get_current_action (dev);
  acq->events = g_async_queue_new_full (g_free);
  acq->templates = g_ptr_array_new_with_free_func ((GDestroyNotify) g_bytes_unref);
  acq->best = -1;
  g_task_set_task_data (task, acq, (GDestroyNotify) free_acquisition);
  if (acq->action == FPI_DEVICE_ACTION_VERIFY)
    fpi_device_get_verify_data (dev, &verify);
  if (acq->action == FPI_DEVICE_ACTION_IDENTIFY)
    fpi_device_get_identify_data (dev, &gallery);
  if (acq->action == FPI_DEVICE_ACTION_CAPTURE)
    {
      gboolean wait;
      fpi_device_get_capture_data (dev, &wait);
      if (!wait)
        {
          g_task_return_error (task, fpi_device_error_new (FP_DEVICE_ERROR_NOT_SUPPORTED));
          return;
        }
    }

  for (guint i = 0; i < (gallery ? gallery->len : verify ? 1u : 0u); i++)
    {
      FpPrint *print = gallery ? g_ptr_array_index (gallery, i) : verify;
      g_autoptr(GVariant) value = NULL;
      g_object_get (print, "fpi-data", &value, NULL);
      if (!value || !g_variant_is_of_type (value, G_VARIANT_TYPE ("ay")) ||
          g_variant_get_size (value) > FTE3600_AUTH_MAX_TEMPLATE_BYTES)
        {
          g_task_return_error (task, fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID));
          return;
        }
      g_ptr_array_add (acq->templates, g_variant_get_data_as_bytes (value));
    }
  g_task_set_return_on_cancel (task, FALSE);
  g_task_run_in_thread (task, worker);
}

static void
fpi_device_ft9362_init (FpiDeviceFt9362 *self)
{
  self->fd = -1;
}

static void
fpi_device_ft9362_class_init (FpiDeviceFt9362Class *klass)
{
  FpDeviceClass *dev = FP_DEVICE_CLASS (klass);

  dev->id = FP_COMPONENT;
  dev->full_name = "FocalTech FT9362";
  dev->type = FP_DEVICE_TYPE_UDEV;
  dev->id_table = id_table;
  dev->scan_type = FP_SCAN_TYPE_PRESS;
  dev->nr_enroll_stages = FTE3600_AUTH_ENROLL_SAMPLES;
  dev->open = ft_open;
  dev->close = ft_close;
  dev->enroll = dev->verify = dev->identify = dev->capture = start;
  fpi_device_class_auto_initialize_features (dev);
}
