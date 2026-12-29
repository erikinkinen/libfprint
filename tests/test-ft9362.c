/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* In-memory synthetic exercises. All calls to the kernel transport are wrapped. */
#include <errno.h>
#include <fcntl.h>
#include <gudev/gudev.h>
#include <linux/focaltech_fp.h>
#include <math.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "fpi-context.h"
#include "fpi-device.h"

GType fpi_device_ft9362_get_type (void);

static const char *mock_path, *driver;
static GUdevDeviceType kind = G_UDEV_DEVICE_TYPE_CHAR;

static GUdevDevice *
mock_query (GUdevClient *client, const char *subsystem, const char *name)
{
  g_assert_null (client);
  g_assert_cmpstr (subsystem, ==, "misc");
  g_assert_cmpstr (name, ==, "focaltech_fp");
  return mock_path ? g_object_new (G_TYPE_OBJECT, NULL) : NULL;
}

static GUdevDevice *
mock_parent (GUdevDevice *dev, const char *subsystem, const char *devtype)
{
  g_assert_cmpstr (subsystem, ==, "spi");
  return driver ? g_object_new (G_TYPE_OBJECT, NULL) : NULL;
}

#define g_udev_client_query_by_subsystem_and_name mock_query
#define g_udev_device_get_device_type(dev) kind
#define g_udev_device_get_device_file(dev) mock_path
#define g_udev_device_get_parent_with_subsystem mock_parent
#define g_udev_device_get_driver(dev) driver
#include "fpi-misc.h"

static void
test_discovery (void)
{
  g_autoptr(GHashTable) claimed = g_hash_table_new (g_str_hash, g_str_equal);
  g_autoptr(GArray) drivers = fpi_get_driver_types ();
  g_autoptr(FpDeviceClass) klass = g_type_class_ref (fpi_device_ft9362_get_type ());
  const FpIdEntry *id = klass->id_table;

  g_assert_cmpstr (klass->id, ==, "ft9362");
  guint registered = 0;
  for (guint i = 0; i < drivers->len; i++)
    registered += g_array_index (drivers, GType, i) == fpi_device_ft9362_get_type ();
  g_assert_cmpuint (registered, ==, 1);
  g_assert_cmpint (id->udev_types, ==, FPI_DEVICE_UDEV_SUBTYPE_SPI_MISC);
  g_assert_cmpint (id[1].udev_types, ==, 0);
  g_assert_false (fpi_claim_spi_misc (NULL, claimed, id));
  mock_path = "/dev/focaltech_fp";
  g_assert_false (fpi_claim_spi_misc (NULL, claimed, id));
  driver = "wrong-driver";
  g_assert_false (fpi_claim_spi_misc (NULL, claimed, id));
  driver = "focaltech-ft9362";
  kind = G_UDEV_DEVICE_TYPE_BLOCK;
  g_assert_false (fpi_claim_spi_misc (NULL, claimed, id));
  kind = G_UDEV_DEVICE_TYPE_CHAR;
  mock_path = "/dev/other";
  g_assert_false (fpi_claim_spi_misc (NULL, claimed, id));
  mock_path = "/dev/focaltech_fp";
  g_assert_true (fpi_claim_spi_misc (NULL, claimed, id));
  g_assert_false (fpi_claim_spi_misc (NULL, claimed, id));
}

#define FD 6789
static guint reads, touches, retries, starts, stops, opens, closes;
static gboolean powered;
static enum {
  NORMAL, BAD_ID, BAD_SIZE, SHORT_FRAME, NOISE, OTHER, BAD_STOP, BAD_REFERENCE,
  EARLY_TOUCH, START_COVERED, HOLD_DURING_CALIBRATION, PARTIAL_TOUCH, EMPTY_NOISE
} mode;
int __wrap_open (const char *name, int flags, ...);
int __wrap_open64 (const char *name, int flags, ...) __attribute__((alias ("__wrap_open")));
int __wrap_close (int fd);
int __wrap_ioctl (int fd, unsigned long request, ...);
ssize_t __wrap_read (int fd, void *buf, size_t count);

int
__wrap_open (const char *name, int flags, ...)
{
  g_assert_cmpstr (name, ==, "/dev/focaltech_fp");
  g_assert_true ((flags & (O_NOFOLLOW | O_CLOEXEC)) == (O_NOFOLLOW | O_CLOEXEC));
  g_assert_cmpuint (opens, ==, closes);
  opens++;
  return FD;
}

int
__wrap_close (int fd)
{
  g_assert_cmpint (fd, ==, FD);
  g_assert_cmpuint (opens, ==, closes + 1);
  powered = FALSE;
  closes++;
  return 0;
}

int
__wrap_ioctl (int fd, unsigned long request, ...)
{
  va_list args;
  struct ft9362_info *info;

  g_assert_cmpint (fd, ==, FD);
  switch (request)
    {
    case FT9362_IOC_START:
      g_assert_false (powered);
      powered = TRUE;
      reads = 0;
      touches = 0;
      starts++;
      return 0;
    case FT9362_IOC_GET_INFO:
      g_assert_true (powered);
      va_start (args, request);
      info = va_arg (args, struct ft9362_info *);
      va_end (args);
      *info = (struct ft9362_info) {
        .chip_id = mode == BAD_ID ? 0x1234 : 0x9362,
        .height = FT9362_HEIGHT,
        .width = mode == BAD_SIZE ? 1 : FT9362_WIDTH,
      };
      return 0;
    case FT9362_IOC_STOP:
      stops++;
      if (mode == BAD_STOP)
        {
          errno = EIO;
          return -1;
        }
      powered = FALSE;
      return 0;
    default:
      g_assert_not_reached ();
    }
}

#include "drivers/sam7/auth_test_image.h"
static gboolean query;

ssize_t
__wrap_read (int fd, void *buf, size_t count)
{
  guint16 *frame = buf;
  guint8 field[FT9362_FRAME_SIZE];
  guint first_press = (mode == EARLY_TOUCH || mode == START_COVERED || mode == PARTIAL_TOUCH) ? 13 : 5;
  gboolean pressed = FALSE;
  guint sample = 8;

  g_assert_cmpint (fd, ==, FD);
  g_assert_true (powered);
  g_assert_cmpuint (count, ==, FT9362_FRAME_BYTES);
  reads++;
  if (mode == SHORT_FRAME && reads == 5)
    return count - 1;
  /* Bound the number of frames instead of timing the matcher under QEMU. */
  if (reads > 64)
    {
      errno = ETIMEDOUT;
      return -1;
    }
  if (mode == HOLD_DURING_CALIBRATION)
    pressed = reads > 1;
  else if (mode == START_COVERED && reads <= 4)
    pressed = TRUE;
  else if (mode == PARTIAL_TOUCH && reads >= 2 && reads <= 4)
    pressed = TRUE;
  else if (mode == EARLY_TOUCH && (reads == 3 || reads == 4))
    pressed = TRUE;
  else if (reads >= first_press)
    {
      guint offset = reads - first_press;

      if (!query)
        sample = offset / 6;
      pressed = offset % 6 < 3 && (query || sample < 8);
      if (pressed && offset % 6 == 2)
        touches++;
    }
  if (pressed)
    fte3600_auth_test_image (field, FT9362_WIDTH, FT9362_HEIGHT,
                             mode == OTHER ? FTE3600_AUTH_TEST_OTHER_SEED : FTE3600_AUTH_TEST_SEED,
                             sample);
  for (int y = 0; y < FT9362_HEIGHT; y++)
    for (int x = 0; x < FT9362_WIDTH; x++)
      {
        guint i = y * FT9362_WIDTH + x;
        int base = mode == BAD_REFERENCE ? 4000 : 2350 + x % 9 - y % 8;
        int signal = 0;

        if (mode == PARTIAL_TOUCH && reads == 1)
          signal = 80 + ((x + y) % 2 ? 40 : -40);
        else if (mode == EMPTY_NOISE && !pressed)
          signal = (reads + x + y) % 2 ? 12 : -12;
        else if (mode == NOISE && reads > 4)
          signal = (reads == 5) ? (480 + 2 * (128 - field[i])) : (reads == 6 ? 1 : 550);
        else if (pressed)
          signal = 480 + 2 * (128 - field[i]);
        frame[i] = (x <= 1 || x >= FT9362_WIDTH - 2 || !y || y == FT9362_HEIGHT - 1) ?
                   0 : base - signal;
      }
  return count;
}

static gboolean
cancel (gpointer data)
{
  g_cancellable_cancel (data);
  return G_SOURCE_REMOVE;
}

static void
test_transport (void)
{
  g_autoptr(FpDevice) dev = g_object_new (fpi_device_ft9362_get_type (), NULL);
  g_autoptr(GError) error = NULL;
  g_autoptr(GCancellable) token = g_cancellable_new ();

  g_assert_true (fp_device_open_sync (dev, NULL, &error));
  g_assert_no_error (error);
  g_assert_false (powered);
  g_assert_cmpuint (starts, ==, 0);
  for (mode = BAD_ID; mode <= SHORT_FRAME; mode++)
    {
      g_assert_null (fp_device_capture_sync (dev, TRUE, NULL, &error));
      g_assert_nonnull (error);
      g_clear_error (&error);
      g_assert_false (powered);
    }
  mode = NOISE;
  g_timeout_add (350, cancel, token);
  g_assert_null (fp_device_capture_sync (dev, TRUE, token, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
  g_clear_error (&error);
  g_assert_false (powered);
  mode = BAD_REFERENCE;
  g_assert_null (fp_device_capture_sync (dev, TRUE, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_FAILED);
  g_clear_error (&error);
  mode = BAD_STOP;
  g_assert_null (fp_device_capture_sync (dev, TRUE, NULL, &error));
  g_assert_nonnull (error);
  g_clear_error (&error);
  g_assert_false (powered);
  g_assert_true (fp_device_close_sync (dev, NULL, &error));
  g_assert_no_error (error);
  g_assert_cmpuint (starts, ==, stops);
  g_assert_cmpuint (opens, ==, closes);
}

typedef struct
{
  FpPrint *expected;
  guint    calls;
} MatchResult;

static void
match_cb (FpDevice *dev, FpPrint *match, FpPrint *scan, gpointer data, GError *error)
{
  MatchResult *result = data;

  result->calls++;
  g_assert_no_error (error);
  g_assert_true (match == result->expected);
  if (match)
    g_assert_null (scan);
  else
    g_assert_nonnull (scan);
}

static void
cancel_on_retry (FpDevice *dev, gint complete, FpPrint *print, gpointer data, GError *error)
{
  g_assert_error (error, FP_DEVICE_RETRY, FP_DEVICE_RETRY_REMOVE_FINGER);
  g_assert_cmpint (complete, ==, 0);
  g_assert_null (print);
  g_cancellable_cancel (data);
}

static void
test_calibration (void)
{
  g_autoptr(FpDevice) dev = g_object_new (fpi_device_ft9362_get_type (), NULL);
  g_autoptr(GError) error = NULL;
  g_autoptr(GCancellable) token = g_cancellable_new ();
  const int fixtures[] = { START_COVERED, PARTIAL_TOUCH, EMPTY_NOISE };

  g_assert_true (fp_device_open_sync (dev, NULL, &error));
  g_assert_no_error (error);
  mode = HOLD_DURING_CALIBRATION;
  g_assert_null (fp_device_enroll_sync (dev, fp_print_new (dev), token, cancel_on_retry, token, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
  g_clear_error (&error);
  g_assert_false (powered);
  for (guint i = 0; i < G_N_ELEMENTS (fixtures); i++)
    {
      mode = fixtures[i];
      g_autoptr(FpImage) image = fp_device_capture_sync (dev, TRUE, NULL, &error);
      g_assert_no_error (error);
      g_assert_nonnull (image);
      g_assert_cmpuint (touches, ==, 1);
      g_assert_false (powered);
    }
  g_assert_true (fp_device_close_sync (dev, NULL, &error));
  g_assert_no_error (error);
  g_assert_cmpuint (starts, ==, stops);
  g_assert_cmpuint (opens, ==, closes);
}

static void
progress (FpDevice *dev, gint complete, FpPrint *print, gpointer data, GError *error)
{
  g_assert_null (print);
  if (mode == EARLY_TOUCH && error)
    {
      g_assert_error (error, FP_DEVICE_RETRY, FP_DEVICE_RETRY_REMOVE_FINGER);
      g_assert_cmpint (complete, ==, 0);
      g_assert_cmpint (*(int *) data, ==, 0);
      retries++;
      return;
    }
  g_assert_no_error (error);
  g_assert_cmpint (complete, ==, ++*(int *) data);
}

static void
test_enroll_after_identify (void)
{
  g_autoptr(FpDevice) dev = g_object_new (fpi_device_ft9362_get_type (), NULL);
  g_autoptr(GError) error = NULL;
  g_autoptr(GPtrArray) gallery = g_ptr_array_new ();
  g_autoptr(FpPrint) identified = NULL;
  g_autoptr(FpPrint) scanned = NULL;
  g_autoptr(FpPrint) enrolled = NULL;
  int count = 0;

  mode = NORMAL;
  query = TRUE;
  g_assert_true (fp_device_open_sync (dev, NULL, &error));
  g_assert_no_error (error);
  /* fprintd checks for duplicates even on the first enrollment. */
  g_assert_true (fp_device_identify_sync (dev, gallery, NULL, NULL, NULL, &identified, &scanned, &error));
  g_assert_no_error (error);
  g_assert_null (identified);
  g_assert_nonnull (scanned);
  g_assert_cmpuint (touches, ==, 1);
  g_assert_false (powered);

  mode = EARLY_TOUCH;
  retries = 0;
  query = FALSE;
  enrolled = fp_device_enroll_sync (dev, fp_print_new (dev), NULL, progress, &count, &error);
  g_assert_no_error (error);
  g_assert_nonnull (enrolled);
  g_assert_cmpuint (retries, ==, 1);
  g_assert_cmpuint (touches, ==, 8);
  g_assert_cmpint (count, ==, 8);
  g_assert_false (powered);
  g_assert_true (fp_device_close_sync (dev, NULL, &error));
  g_assert_no_error (error);
  g_assert_cmpuint (starts, ==, stops);
  g_assert_cmpuint (opens, ==, closes);
}

static void
test_match (void)
{
  g_autoptr(FpDevice) dev = g_object_new (fpi_device_ft9362_get_type (), NULL);
  g_autoptr(GError) error = NULL;
  g_autoptr(FpImage) image = NULL;
  g_autoptr(FpPrint) enrolled = NULL;
  g_autoptr(FpPrint) identified = NULL;
  g_autoptr(FpPrint) scanned = NULL;
  g_autofree guint8 *encoded = NULL;
  gsize length = 0;
  g_autoptr(GPtrArray) gallery = g_ptr_array_new ();
  MatchResult result = { 0 };
  gboolean matched = FALSE;
  int count = 0;

  mode = NORMAL;
  g_assert_true (fp_device_open_sync (dev, NULL, &error));
  g_assert_no_error (error);
  image = fp_device_capture_sync (dev, TRUE, NULL, &error);
  g_assert_no_error (error);
  g_assert_nonnull (image);
  g_assert_cmpuint (fp_image_get_width (image), ==, FT9362_WIDTH);
  g_assert_cmpuint (fp_image_get_height (image), ==, FT9362_HEIGHT);

  g_assert_false (powered);
  enrolled = fp_device_enroll_sync (dev, fp_print_new (dev), NULL, progress, &count, &error);
  g_assert_no_error (error);
  g_assert_nonnull (enrolled);
  g_assert_cmpint (count, ==, fp_device_get_nr_enroll_stages (dev));
  g_assert_false (powered);
  g_assert_true (fp_print_serialize (enrolled, &encoded, &length, &error));
  g_assert_no_error (error);
  g_clear_object (&enrolled);
  enrolled = fp_print_deserialize (encoded, length, &error);
  g_assert_no_error (error);
  g_assert_nonnull (enrolled);
  query = TRUE;
  result.expected = enrolled;
  g_assert_true (fp_device_verify_sync (dev, enrolled, NULL, match_cb, &result,
                                        &matched, &scanned, &error));
  g_assert_no_error (error);
  g_assert_cmpuint (result.calls, ==, 1);
  g_assert_true (matched);
  g_assert_null (scanned);
  g_ptr_array_add (gallery, enrolled);
  g_assert_true (fp_device_identify_sync (dev, gallery, NULL, match_cb, &result,
                                          &identified, &scanned, &error));
  g_assert_no_error (error);
  g_assert_cmpuint (result.calls, ==, 2);
  g_assert_true (identified == enrolled);
  g_assert_null (scanned);
  g_clear_object (&identified);

  mode = OTHER;
  result.expected = NULL;
  g_assert_true (fp_device_identify_sync (dev, gallery, NULL, match_cb, &result,
                                          &identified, &scanned, &error));
  g_assert_no_error (error);
  g_assert_cmpuint (result.calls, ==, 3);
  g_assert_null (identified);
  g_assert_nonnull (scanned);
  g_clear_object (&scanned);
  g_assert_true (fp_device_verify_sync (dev, enrolled, NULL, match_cb, &result,
                                        &matched, &scanned, &error));
  g_assert_no_error (error);
  g_assert_cmpuint (result.calls, ==, 4);
  g_assert_false (matched);
  g_assert_nonnull (scanned);
  g_assert_false (fp_print_equal (enrolled, scanned));
  g_assert_false (fp_device_verify_sync (dev, scanned, NULL, NULL, NULL, &matched, NULL, &error));
  g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_DATA_INVALID);
  g_assert_false (powered);
  g_clear_error (&error);
  g_clear_object (&scanned);

  g_assert_true (fp_device_close_sync (dev, NULL, &error));
  g_assert_no_error (error);
  g_assert_cmpuint (starts, ==, stops);
  g_assert_cmpuint (opens, ==, closes);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/ft9362/discovery", test_discovery);
  g_test_add_func ("/ft9362/transport", test_transport);
  g_test_add_func ("/ft9362/calibration", test_calibration);
  g_test_add_func ("/ft9362/enroll-after-identify", test_enroll_after_identify);
  g_test_add_func ("/ft9362/match", test_match);
  return g_test_run ();
}
