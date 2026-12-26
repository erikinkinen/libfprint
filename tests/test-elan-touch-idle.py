"""Exercise the actual capture worker with a simulated sensor and clock."""
from pathlib import Path
import shlex
import subprocess
import tempfile

source = Path(__file__).resolve().parents[1] / 'libfprint/drivers/elan-touch/device.c'
worker = source.read_text().split('static void\ncapture_worker ', 1)[1]
worker = 'static void\ncapture_worker ' + worker.split('\nstatic void\ncapture_done', 1)[0]
harness = r'''
#include <gio/gio.h>
#include <gusb.h>
#define FP_DEVICE_RETRY (g_quark_from_static_string("retry"))
#define FP_DEVICE_RETRY_REMOVE_FINGER 1
#define FP_DEVICE_RETRY_GENERAL 2
#define FP_DEVICE_ERROR (g_quark_from_static_string("device"))
#define FP_DEVICE_ERROR_GENERAL 1
typedef struct { int unused; } ElanTouchSensor;
typedef struct { int unused; } ElanTouchCondition;
typedef struct { ElanTouchSensor sensor; float *maps; } FpiDeviceElanTouch;
static gint64 clock_us;
static guint polls;
static gboolean cancel_idle;
static gint64 fake_time(void) { return clock_us; }
#define g_get_monotonic_time fake_time
static void clear_image(gpointer p) { g_free(p); }
static gboolean elan_touch_sensor_finger(ElanTouchSensor *s, guint ms,
    GCancellable *cancel, gboolean *present, GError **error) {
  (void)s;
  clock_us += ms * 1000;
  polls++;
  if (cancel_idle && polls == 202) g_cancellable_cancel(cancel);
  if (g_cancellable_set_error_if_cancelled(cancel, error)) return FALSE;
  /* First two calls establish finger-off; then remain idle for 50 seconds. */
  *present = polls > 202;
  return TRUE;
}
static gboolean elan_touch_sensor_frame(ElanTouchSensor *s, guint16 *frame,
    GCancellable *cancel, GError **error) {
  (void)s; (void)cancel; (void)error;
  memset(frame, 0, 80 * 80 * sizeof(*frame)); return TRUE;
}
static ElanTouchCondition *elan_touch_condition_new(float *b, float *g) {
  (void)b; (void)g; return g_new0(ElanTouchCondition, 1);
}
static int elan_touch_condition_add(ElanTouchCondition *c, guint16 *f) {
  (void)c; (void)f; return 1;
}
static int elan_touch_condition_finish(ElanTouchCondition *c, float *f) {
  (void)c; memset(f, 0, 80 * 80 * sizeof(*f)); return 0;
}
static void elan_touch_condition_free(ElanTouchCondition *c) { g_free(c); }
'''
main = r'''
int main(void) {
  for (int mode = 0; mode < 2; mode++) {
    FpiDeviceElanTouch device = {0};
    g_autoptr(GCancellable) cancel = g_cancellable_new();
    g_autoptr(GTask) task = g_task_new(NULL, cancel, NULL, NULL);
    g_autoptr(GError) error = NULL;
    clock_us = 0; polls = 0; cancel_idle = mode;
    capture_worker(task, &device, NULL, cancel);
    gpointer image = g_task_propagate_pointer(task, &error);
    g_assert_cmpint(clock_us, >, 50 * G_USEC_PER_SEC);
    if (mode) {
      g_assert_null(image);
      g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
    } else {
      g_assert_no_error(error);
      g_assert_nonnull(image);
      clear_image(image);
    }
  }
  g_print("PASS: capture after 50 seconds idle; cancellation while idle\n");
}
'''
with tempfile.TemporaryDirectory() as directory:
    code = Path(directory) / 'idle.c'
    binary = Path(directory) / 'idle'
    code.write_text(harness + worker + main)
    flags = shlex.split(subprocess.check_output(
        ['pkg-config', '--cflags', '--libs', 'gio-2.0', 'gusb'], text=True))
    subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', str(code), *flags,
                    '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
