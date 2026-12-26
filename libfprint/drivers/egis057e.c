/*
 * EgisTec EH57E (1c7a:057e) driver for libfprint
 * Copyright (C) 2026 Don Collins <doncollins1985@gmail.com>
 *
 * USB protocol derived from captures of the Windows vendor driver 3.12.2.8.
 * The sensor produces a 70x57 8-bit grayscale frame; matching is done on the
 * host using a shift/rotation-tolerant normalized cross-correlation matcher.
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

#define FP_COMPONENT "egis057e"

#include "drivers_api.h"

#include <math.h>
#include <string.h>

#define EGIS_VID 0x1c7a
#define EGIS_PID 0x057e

#define EGIS_EP_OUT 0x01
#define EGIS_EP_IN 0x82

#define EGIS_USB_TIMEOUT_MS 2000

#define EGIS_IMG_WIDTH 70
#define EGIS_IMG_HEIGHT 57
#define EGIS_IMG_SIZE (EGIS_IMG_WIDTH * EGIS_IMG_HEIGHT)
#define EGIS_IMG_PPMM 7.0

#define EGIS_ENROLL_STAGES 5
#define EGIS_MAX_TEMPLATE_SAMPLES 16

#define EGIS_HEARTBEAT_US 490000

#define EGIS_FINGER_BIT 0x04

/* Frames collected per touch before choosing the best one. */
#define EGIS_CAPTURE_FRAMES 5
/* Consecutive clear-looking frames needed to report finger removal. */
#define EGIS_ABSENT_FRAMES 3

/* Image statistics thresholds, tuned against captured clear frames:
 * clear frames are ~81 mean, ~2.9 std, ~21 distinct values, and deviate
 * by ~1 from the session baseline. */
#define EGIS_PIXEL_CHANGED_DELTA 12
#define EGIS_FINGER_MIN_CHANGED 150
#define EGIS_FINGER_MIN_UNIQUE 30
#define EGIS_FINGER_MIN_STD 5.5
#define EGIS_FINGER_MIN_MAD 3.0

/* Matcher configuration */
#define EGIS_MATCH_MAX_SHIFT 4
#define EGIS_MATCH_MAX_ANGLE 12
#define EGIS_MATCH_ANGLE_STEP 4
#define EGIS_MATCH_MIN_OVERLAP ((EGIS_IMG_SIZE * 35) / 100)
#define EGIS_MATCH_MIN_THRESHOLD 0.35
#define EGIS_MATCH_MAX_THRESHOLD 0.70

/* Protocol opcodes */
#define EGIS_OP_WAIT_INTERRUPT 0x05
#define EGIS_OP_READ_REG 0x60
#define EGIS_OP_WRITE_REG 0x61
#define EGIS_OP_READ_BUF 0x62
#define EGIS_OP_WRITE_BUF 0x63
#define EGIS_OP_IMAGE 0x64
#define EGIS_OP_XFER 0x71
#define EGIS_OP_TZ 0xa3

typedef enum {
  EGIS_CMD_READ_REG,
  EGIS_CMD_WRITE_REG,
  EGIS_CMD_WRITE_BUF,
  EGIS_CMD_READ_BUF,
  EGIS_CMD_XFER,
  EGIS_CMD_SIMPLE,
  EGIS_CMD_IMAGE,
} EgisCmdType;

typedef struct
{
  EgisCmdType   type;
  guint8        a;
  guint8        b;
  guint8        c;
  const guint8 *data;
  guint8        len;
} EgisCmd;

typedef enum {
  EGIS_STAGE_SESSION_START,
  EGIS_STAGE_EXIT_DETECT,
  EGIS_STAGE_NORMAL_SETUP,
  EGIS_STAGE_CLEAR_BURST,
  EGIS_STAGE_DETECT_SETUP,
  EGIS_STAGE_POLL,
  EGIS_STAGE_RECOVERY,
  EGIS_STAGE_RECOVERY_SETUP,
  EGIS_STAGE_RECOVERY_BURST,
  EGIS_STAGE_FRAME,
  EGIS_STAGE_CLOSE,
} EgisStage;

enum {
  EGIS_SSM_EXEC = 0,
  EGIS_SSM_NUM_STATES,
};

/* Payloads captured from the Windows vendor driver */
static const guint8 normal_buf09[] = {
  0x83, 0x24, 0x00, 0x44, 0x0f, 0x08, 0x20, 0x20, 0x01, 0x05, 0x12,
};
static const guint8 detect_buf09[] = {
  0x83, 0xf4, 0x03, 0x44, 0x04, 0x0c, 0x15, 0x20, 0x01, 0x0a, 0x72,
};
static const guint8 buf26_payload[] = {
  0x0e, 0x36, 0x04, 0x0a, 0x2e, 0x04,
};
static const guint8 detect_buf01[] = {
  0x0c, 0x03,
};
static const guint8 arm_trigger[] = {
  0x00, 0x57,
};
static const guint8 arm_single[] = {
  0x00, 0x13,
};
static const guint8 arm_burst[] = {
  0x04, 0x13,
};
static const guint8 detect_xfer[] = {
  0x45, 0x06, 0x00, 0xa9, 0x87, 0x13, 0x00, 0x03,
};
static const guint8 recover_xfer[] = {
  0x02, 0x02, 0x01, 0x0c,
};

struct _FpiDeviceEgis057e
{
  FpDevice        parent;

  FpiSsm         *ssm;
  gboolean        deactivating;
  gboolean        finishing;
  gboolean        close_attempted;
  GError         *pending_error;
  FpiDeviceAction action;

  /* Current script */
  EgisCmd  script[128];
  guint    script_len;
  guint    script_idx;
  EgisCmd  heartbeat_cmd;
  gboolean sending_heartbeat;

  /* Command execution */
  const EgisCmd *cur_cmd;
  gboolean       cur_cmd_is_heartbeat;
  guint8         req_buf[32];
  guint8         rsp_buf[64];
  gsize          cur_rsp_len;
  guint          image_got;

  /* Device registers / buffers */
  guint8 regs[256];
  guint8 last_read_buf[16];
  gint64 last_heartbeat_us;

  /* Flow state */
  EgisStage stage;
  guint     clear_bursts_done;
  gboolean  collecting_clear;
  guint     clear_count;
  guint32  *clear_sum;
  gboolean  session_open;

  /* Image buffers */
  guint8 *frame_buf;
  guint8 *best_frame;
  guint8 *baseline;
  gint8  *probe_fg;

  /* Capture state */
  gboolean sample_ready;
  gboolean sample_valid;
  gboolean best_valid;
  gdouble  best_score;
  guint    present_frames;
  guint    absent_frames;
  guint    stream_frames;

  /* Action state */
  FpPrint    *enroll_print;
  guint       enroll_stage;
  GByteArray *samples;
  GPtrArray  *gallery;
  FpPrint    *result_match;
  GError     *result_retry;
  FpImage    *capture_image;
};

G_DECLARE_FINAL_TYPE (FpiDeviceEgis057e, fpi_device_egis057e, FPI, DEVICE_EGIS057E, FpDevice);
G_DEFINE_TYPE (FpiDeviceEgis057e, fpi_device_egis057e, FP_TYPE_DEVICE);

static void egis_run_machine (FpiSsm   *ssm,
                              FpDevice *dev);
static gboolean capture_after_group (FpiDeviceEgis057e *self,
                                     FpiSsm            *ssm,
                                     FpDevice          *dev);

/*
 * Script construction helpers
 */

static EgisCmd *
script_add (FpiDeviceEgis057e *self)
{
  g_assert_cmpuint (self->script_len, <, G_N_ELEMENTS (self->script));
  memset (&self->script[self->script_len], 0, sizeof (EgisCmd));
  return &self->script[self->script_len++];
}

static void
script_reset (FpiDeviceEgis057e *self)
{
  self->script_len = 0;
  self->script_idx = 0;
}

static void
add_read_reg (FpiDeviceEgis057e *self,
              guint8             addr,
              guint8             tag)
{
  EgisCmd *cmd = script_add (self);

  cmd->type = EGIS_CMD_READ_REG;
  cmd->a = addr;
  cmd->b = tag;
}

static void
add_write_reg (FpiDeviceEgis057e *self,
               guint8             addr,
               guint8             value)
{
  EgisCmd *cmd = script_add (self);

  cmd->type = EGIS_CMD_WRITE_REG;
  cmd->a = addr;
  cmd->b = value;
}

static void
add_write_buf (FpiDeviceEgis057e *self,
               guint8             addr,
               const guint8      *payload,
               guint8             len)
{
  EgisCmd *cmd = script_add (self);

  cmd->type = EGIS_CMD_WRITE_BUF;
  cmd->a = addr;
  cmd->b = len;
  cmd->data = payload;
  cmd->len = len;
}

static void
add_read_buf (FpiDeviceEgis057e *self,
              guint8             addr,
              guint8             len)
{
  EgisCmd *cmd = script_add (self);

  cmd->type = EGIS_CMD_READ_BUF;
  cmd->a = addr;
  cmd->b = len;
}

static void
add_xfer (FpiDeviceEgis057e *self,
          const guint8      *payload,
          guint8             len)
{
  EgisCmd *cmd = script_add (self);

  cmd->type = EGIS_CMD_XFER;
  cmd->data = payload;
  cmd->len = len;
}

static void
add_simple (FpiDeviceEgis057e *self,
            guint8             opcode,
            guint8             a,
            guint8             b)
{
  EgisCmd *cmd = script_add (self);

  cmd->type = EGIS_CMD_SIMPLE;
  cmd->a = opcode;
  cmd->b = a;
  cmd->c = b;
}

static void
add_image (FpiDeviceEgis057e *self)
{
  EgisCmd *cmd = script_add (self);

  cmd->type = EGIS_CMD_IMAGE;
}

static void
add_normal_setup (FpiDeviceEgis057e *self)
{
  add_write_buf (self, 0x09, normal_buf09, sizeof (normal_buf09));
  add_write_buf (self, 0x26, buf26_payload, sizeof (buf26_payload));
  add_write_reg (self, 0x23, 0x00);
  add_write_reg (self, 0x24, 0x38);
  add_write_reg (self, 0x20, 0x00);
  add_write_reg (self, 0x21, 0x45);
  add_read_reg (self, 0x00, 0x45);
  add_read_reg (self, 0x01, 0x45);
}

static void
add_arm_calibration (FpiDeviceEgis057e *self,
                     gboolean           with_0f_read)
{
  add_write_buf (self, 0x2c, arm_trigger, sizeof (arm_trigger));
  add_read_reg (self, 0x2d, 0x02);
  add_read_buf (self, 0x67, 3);

  if (with_0f_read)
    add_read_reg (self, 0x0f, 0x03);
}

static void
add_five_frame_burst (FpiDeviceEgis057e *self,
                      gboolean           with_0f_read)
{
  add_arm_calibration (self, with_0f_read);
  add_write_buf (self, 0x2c, arm_burst, sizeof (arm_burst));
  add_read_reg (self, 0x00, 0x02);

  for (guint i = 0; i < 5; i++)
    add_image (self);

  add_write_reg (self, 0x2d, 0x20);
}

/*
 * Stage construction
 */

static gboolean
egis_stage_uses_heartbeat (EgisStage stage)
{
  switch (stage)
    {
    case EGIS_STAGE_POLL:
    case EGIS_STAGE_RECOVERY:
    case EGIS_STAGE_RECOVERY_SETUP:
    case EGIS_STAGE_RECOVERY_BURST:
    case EGIS_STAGE_FRAME:
      return TRUE;

    case EGIS_STAGE_SESSION_START:
    case EGIS_STAGE_EXIT_DETECT:
    case EGIS_STAGE_NORMAL_SETUP:
    case EGIS_STAGE_CLEAR_BURST:
    case EGIS_STAGE_DETECT_SETUP:
    case EGIS_STAGE_CLOSE:
      return FALSE;
    }

  g_assert_not_reached ();
}

static void
prepare_stage (FpiDeviceEgis057e *self)
{
  script_reset (self);

  switch (self->stage)
    {
    case EGIS_STAGE_SESSION_START:
      if (self->session_open)
        add_simple (self, EGIS_OP_TZ, 0x00, 0x00);
      add_simple (self, EGIS_OP_TZ, 0x00, 0x01);
      add_read_reg (self, 0x00, 0x01);
      add_read_reg (self, 0x01, 0x01);
      add_read_reg (self, 0x40, 0x01);
      break;

    case EGIS_STAGE_EXIT_DETECT:
      add_write_reg (self, 0x0a, 0xf4);
      add_write_reg (self, 0x0c, 0x44);
      add_write_reg (self, 0x40, 0x00);
      add_read_reg (self, 0x40, 0x00);
      add_xfer (self, recover_xfer, sizeof (recover_xfer));
      break;

    case EGIS_STAGE_NORMAL_SETUP:
      add_normal_setup (self);
      break;

    case EGIS_STAGE_CLEAR_BURST:
      if (self->clear_bursts_done == 0)
        {
          add_five_frame_burst (self, TRUE);
        }
      else
        {
          add_read_reg (self, 0x00, 0x20);
          add_read_reg (self, 0x01, 0x20);
          add_five_frame_burst (self, FALSE);
        }
      break;

    case EGIS_STAGE_DETECT_SETUP:
      add_read_reg (self, 0x40, 0x20);
      add_write_buf (self, 0x26, buf26_payload, sizeof (buf26_payload));
      add_write_buf (self, 0x09, detect_buf09, sizeof (detect_buf09));
      add_write_buf (self, 0x01, detect_buf01, sizeof (detect_buf01));
      add_write_reg (self, 0x0c, 0x22);
      add_write_reg (self, 0x0b, 0x03);
      add_write_reg (self, 0x0a, 0xfc);
      add_xfer (self, detect_xfer, sizeof (detect_xfer));
      break;

    case EGIS_STAGE_POLL:
      add_simple (self, EGIS_OP_WAIT_INTERRUPT, 0x00, 0x00);
      add_read_reg (self, 0x01, 0x00);
      break;

    case EGIS_STAGE_RECOVERY:
      add_read_reg (self, 0x40, 0x00);
      add_write_reg (self, 0x0a, 0xf4);
      add_write_reg (self, 0x0c, 0x44);
      add_write_reg (self, 0x40, 0x00);
      add_read_reg (self, 0x40, 0x00);
      add_xfer (self, recover_xfer, sizeof (recover_xfer));
      break;

    case EGIS_STAGE_RECOVERY_SETUP:
      add_normal_setup (self);
      break;

    case EGIS_STAGE_RECOVERY_BURST:
      add_five_frame_burst (self, TRUE);
      break;

    case EGIS_STAGE_FRAME:
      {
        gboolean full_setup = self->stream_frames > 0 &&
                              (self->stream_frames % 5) == 0;

        if (full_setup)
          {
            add_read_reg (self, 0x40, 0x20);
            add_normal_setup (self);
            add_arm_calibration (self, TRUE);
          }
        else
          {
            add_read_reg (self, 0x00, 0x20);
            add_read_reg (self, 0x01, 0x20);
            add_arm_calibration (self, FALSE);
          }

        add_write_buf (self, 0x2c, arm_single, sizeof (arm_single));
        add_read_reg (self, 0x00, 0x02);
        add_image (self);
        add_write_reg (self, 0x2d, 0x20);
        self->stream_frames++;
        break;
      }

    case EGIS_STAGE_CLOSE:
      add_simple (self, EGIS_OP_TZ, 0x00, 0x00);
      break;
    }
}

/*
 * Capture processing
 */

static void
reset_capture_cycle (FpiDeviceEgis057e *self)
{
  self->sample_ready = FALSE;
  self->sample_valid = FALSE;
  self->best_valid = FALSE;
  self->best_score = -1.0;
  self->present_frames = 0;
  self->absent_frames = 0;
  self->stream_frames = 0;
}

static void
process_capture_frame (FpiDeviceEgis057e *self)
{
  const guint8 *frame = self->frame_buf;
  gboolean seen[256] = { FALSE, };
  guint unique = 0;
  guint changed = 0;
  guint32 sum = 0;
  guint32 sum_sq = 0;
  guint32 mad = 0;
  gdouble mean, variance, stddev;
  gboolean present;

  for (guint i = 0; i < EGIS_IMG_SIZE; i++)
    {
      gint diff;
      guint8 v = frame[i];

      sum += v;
      sum_sq += (guint32) v * v;
      if (!seen[v])
        {
          seen[v] = TRUE;
          unique++;
        }

      diff = ABS ((gint) v - (gint) self->baseline[i]);
      if (diff > EGIS_PIXEL_CHANGED_DELTA)
        changed++;
      mad += diff;
    }

  mean = (gdouble) sum / EGIS_IMG_SIZE;
  variance = ((gdouble) sum_sq / EGIS_IMG_SIZE) - (mean * mean);
  if (variance < 0.0)
    variance = 0.0;
  stddev = sqrt (variance);

  present = changed >= EGIS_FINGER_MIN_CHANGED ||
            unique >= EGIS_FINGER_MIN_UNIQUE ||
            stddev >= EGIS_FINGER_MIN_STD ||
            ((gdouble) mad / EGIS_IMG_SIZE) >= EGIS_FINGER_MIN_MAD;

  fp_dbg ("frame: mean=%.2f std=%.2f unique=%u changed=%u mad=%.2f present=%d ready=%d",
          mean, stddev, unique, changed, (gdouble) mad / EGIS_IMG_SIZE,
          present, self->sample_ready);

  if (!self->sample_ready)
    {
      if (present)
        {
          self->absent_frames = 0;
          self->present_frames++;
          if (!self->best_valid || stddev > self->best_score)
            {
              memcpy (self->best_frame, frame, EGIS_IMG_SIZE);
              self->best_score = stddev;
              self->best_valid = TRUE;
            }
        }
      else if (self->absent_frames < 1000)
        {
          self->absent_frames++;
        }

      if (self->present_frames >= EGIS_CAPTURE_FRAMES ||
          self->absent_frames >= EGIS_ABSENT_FRAMES)
        {
          self->sample_ready = TRUE;
          self->sample_valid = self->best_valid;
          if (self->sample_valid)
            {
              for (guint i = 0; i < EGIS_IMG_SIZE; i++)
                {
                  gint d = (gint) self->best_frame[i] - (gint) self->baseline[i];
                  self->probe_fg[i] = (gint8) CLAMP (d, -127, 127);
                }
            }
        }
    }
  else
    {
      if (present)
        self->absent_frames = 0;
      else if (self->absent_frames < 1000)
        self->absent_frames++;
    }
}

static FpImage *
build_display_image (FpiDeviceEgis057e *self)
{
  const guint8 *src = self->best_valid ? self->best_frame : self->frame_buf;
  guint8 mn = 255, mx = 0;
  guint range;
  FpImage *img;

  for (guint i = 0; i < EGIS_IMG_SIZE; i++)
    {
      mn = MIN (mn, src[i]);
      mx = MAX (mx, src[i]);
    }

  range = MAX (1u, (guint) mx - (guint) mn);

  img = fp_image_new (EGIS_IMG_WIDTH, EGIS_IMG_HEIGHT);
  if (!img)
    return NULL;

  img->ppmm = EGIS_IMG_PPMM;
  for (guint i = 0; i < EGIS_IMG_SIZE; i++)
    img->data[i] = (guint8) (((guint) (src[i] - mn) * 255 + range / 2) / range);

  return img;
}

/*
 * Host-side matcher
 */

static gdouble
template_match_score (const gint8 *probe,
                      const gint8 *tmpl)
{
  const gdouble cx = (EGIS_IMG_WIDTH - 1) / 2.0;
  const gdouble cy = (EGIS_IMG_HEIGHT - 1) / 2.0;
  gdouble best = -1.0;

  for (gint angle = -EGIS_MATCH_MAX_ANGLE;
       angle <= EGIS_MATCH_MAX_ANGLE;
       angle += EGIS_MATCH_ANGLE_STEP)
    {
      gdouble rad = angle * G_PI / 180.0;
      gdouble c = cos (rad);
      gdouble s = sin (rad);
      gint16 rot[EGIS_IMG_SIZE];
      guint8 valid[EGIS_IMG_SIZE];

      for (guint y = 0; y < EGIS_IMG_HEIGHT; y++)
        {
          for (guint x = 0; x < EGIS_IMG_WIDTH; x++)
            {
              guint idx = y * EGIS_IMG_WIDTH + x;
              gdouble dx = x - cx;
              gdouble dy = y - cy;
              gdouble sx = cx + dx * c + dy * s;
              gdouble sy = cy - dx * s + dy * c;
              gint x0, y0, x1, y1;
              gdouble fx, fy, v00, v10, v01, v11, val;

              if (sx < 0.0 || sy < 0.0 ||
                  sx > (gdouble) (EGIS_IMG_WIDTH - 1) ||
                  sy > (gdouble) (EGIS_IMG_HEIGHT - 1))
                {
                  rot[idx] = 0;
                  valid[idx] = 0;
                  continue;
                }

              x0 = (gint) sx;
              y0 = (gint) sy;
              x1 = MIN (x0 + 1, EGIS_IMG_WIDTH - 1);
              y1 = MIN (y0 + 1, EGIS_IMG_HEIGHT - 1);
              fx = sx - x0;
              fy = sy - y0;

              v00 = tmpl[y0 * EGIS_IMG_WIDTH + x0];
              v10 = tmpl[y0 * EGIS_IMG_WIDTH + x1];
              v01 = tmpl[y1 * EGIS_IMG_WIDTH + x0];
              v11 = tmpl[y1 * EGIS_IMG_WIDTH + x1];

              val = (v00 * (1.0 - fx) + v10 * fx) * (1.0 - fy) +
                    (v01 * (1.0 - fx) + v11 * fx) * fy;

              rot[idx] = (gint16) lrint (val);
              valid[idx] = 1;
            }
        }

      for (gint sy = -EGIS_MATCH_MAX_SHIFT;
           sy <= EGIS_MATCH_MAX_SHIFT;
           sy++)
        {
          for (gint sx = -EGIS_MATCH_MAX_SHIFT;
               sx <= EGIS_MATCH_MAX_SHIFT;
               sx++)
            {
              gint y0 = MAX (0, sy);
              gint y1 = MIN (EGIS_IMG_HEIGHT, EGIS_IMG_HEIGHT + sy);
              gint x0 = MAX (0, sx);
              gint x1 = MIN (EGIS_IMG_WIDTH, EGIS_IMG_WIDTH + sx);
              gint64 n = 0;
              gint64 sum_a = 0, sum_b = 0;
              gint64 sum_aa = 0, sum_bb = 0, sum_ab = 0;
              gint64 den_a, den_b;
              gdouble corr;

              for (gint y = y0; y < y1; y++)
                {
                  gint ty = y - sy;

                  for (gint x = x0; x < x1; x++)
                    {
                      gint tx = x - sx;
                      gint ti = ty * EGIS_IMG_WIDTH + tx;
                      gint a, b;

                      if (!valid[ti])
                        continue;

                      a = probe[y * EGIS_IMG_WIDTH + x];
                      b = rot[ti];

                      n++;
                      sum_a += a;
                      sum_b += b;
                      sum_aa += a * a;
                      sum_bb += b * b;
                      sum_ab += a * b;
                    }
                }

              if (n < EGIS_MATCH_MIN_OVERLAP)
                continue;

              den_a = n * sum_aa - sum_a * sum_a;
              den_b = n * sum_bb - sum_b * sum_b;
              if (den_a <= 0 || den_b <= 0)
                continue;

              corr = (gdouble) (n * sum_ab - sum_a * sum_b) /
                     sqrt ((gdouble) den_a * (gdouble) den_b);
              if (corr > best)
                best = corr;
            }
        }
    }

  return best;
}

static FpPrint *
find_match (FpiDeviceEgis057e *self)
{
  FpPrint *best_match = NULL;
  gdouble best_score = -1.0;

  if (!self->gallery)
    return NULL;

  for (guint gi = 0; gi < self->gallery->len; gi++)
    {
      FpPrint *print = g_ptr_array_index (self->gallery, gi);
      g_autoptr(GVariant) data_variant = NULL;
      g_autoptr(GVariant) threshold_var = NULL;
      g_autoptr(GVariant) bytes_var = NULL;
      const gint8 *samples;
      gsize bytes_len = 0;
      guint sample_count;
      gdouble threshold, top1 = -2.0, top2 = -2.0, top2avg;

      g_object_get (print, "fpi-data", &data_variant, NULL);
      if (!data_variant ||
          !g_variant_is_of_type (data_variant, G_VARIANT_TYPE ("(day)")))
        {
          fp_warn ("print has no valid egis057e template");
          continue;
        }

      threshold_var = g_variant_get_child_value (data_variant, 0);
      bytes_var = g_variant_get_child_value (data_variant, 1);
      threshold = g_variant_get_double (threshold_var);
      samples = g_variant_get_fixed_array (bytes_var, &bytes_len, 1);

      if (bytes_len == 0 || (bytes_len % EGIS_IMG_SIZE) != 0)
        {
          fp_warn ("print template has invalid size %zu", bytes_len);
          continue;
        }

      sample_count = bytes_len / EGIS_IMG_SIZE;
      if (sample_count > EGIS_MAX_TEMPLATE_SAMPLES)
        {
          fp_warn ("print template has too many samples (%u)", sample_count);
          continue;
        }

      for (guint si = 0; si < sample_count; si++)
        {
          gdouble score = template_match_score (self->probe_fg,
                                                samples + si * EGIS_IMG_SIZE);

          if (score > top1)
            {
              top2 = top1;
              top1 = score;
            }
          else if (score > top2)
            {
              top2 = score;
            }
        }

      if (sample_count >= 2)
        top2avg = (top1 + top2) / 2.0;
      else
        top2avg = top1;

      fp_dbg ("template %u: top1=%.3f top2=%.3f threshold=%.3f",
              gi, top1, top2avg, threshold);

      if (top1 >= threshold && top2avg >= threshold - 0.05)
        {
          if (top2avg > best_score)
            {
              best_score = top2avg;
              best_match = print;
            }
        }
    }

  if (best_match)
    fp_info ("matched template with score %.3f", best_score);
  else
    fp_info ("no template matched");

  return best_match;
}

static gdouble
compute_enroll_threshold (FpiDeviceEgis057e *self)
{
  guint sample_count;
  const gint8 *samples;
  gdouble min_pair = 1.0;

  if (!self->samples)
    return 0.45;

  sample_count = self->samples->len / EGIS_IMG_SIZE;
  samples = (const gint8 *) self->samples->data;

  if (sample_count < 2)
    return 0.45;

  for (guint i = 0; i < sample_count; i++)
    {
      for (guint j = i + 1; j < sample_count; j++)
        {
          gdouble score = template_match_score (samples + i * EGIS_IMG_SIZE,
                                                samples + j * EGIS_IMG_SIZE);
          if (score < min_pair)
            min_pair = score;
        }
    }

  fp_dbg ("enrollment intra-sample min correlation %.3f", min_pair);

  return CLAMP (min_pair * 1.05,
                EGIS_MATCH_MIN_THRESHOLD,
                EGIS_MATCH_MAX_THRESHOLD);
}

static gboolean
set_print_template (FpPrint      *print,
                    const guint8 *samples,
                    gsize         len,
                    gdouble       threshold)
{
  GVariantBuilder builder;
  GVariant *variant;

  if (len == 0 || (len % EGIS_IMG_SIZE) != 0)
    return FALSE;

  g_variant_builder_init (&builder, G_VARIANT_TYPE ("(day)"));
  g_variant_builder_add (&builder, "d", threshold);
  g_variant_builder_add_value (&builder,
                               g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE,
                                                          samples, len, 1));
  variant = g_variant_ref_sink (g_variant_builder_end (&builder));
  g_object_set (print, "fpi-data", variant, NULL);
  g_variant_unref (variant);

  return TRUE;
}

/*
 * USB command execution
 */

static gboolean
validate_response (const EgisCmd *cmd,
                   const guint8  *rsp,
                   gsize          len)
{
  if (len < 7 || memcmp (rsp, "SIGE", 4) != 0)
    return FALSE;

  /* Byte 6 is the status byte in every SIGE response. */
  if (rsp[6] != 0x01)
    return FALSE;

  switch (cmd->type)
    {
    case EGIS_CMD_READ_REG:
      return len == 7 && rsp[4] == cmd->a;

    case EGIS_CMD_WRITE_REG:
      return len == 7 && rsp[4] == cmd->a && rsp[5] == cmd->b;

    case EGIS_CMD_WRITE_BUF:
      return len == (gsize) 7 + cmd->len &&
             rsp[4] == cmd->a && rsp[5] == cmd->b &&
             (cmd->len == 0 || memcmp (rsp + 7, cmd->data, cmd->len) == 0);

    case EGIS_CMD_READ_BUF:
      return len == (gsize) 7 + cmd->b &&
             rsp[4] == cmd->a && rsp[5] == cmd->b;

    case EGIS_CMD_XFER:
      return len == (gsize) 5 + cmd->len &&
             (cmd->len < 1 || rsp[4] == cmd->data[0]) &&
             (cmd->len < 2 || rsp[5] == cmd->data[1]);

    case EGIS_CMD_SIMPLE:
      /* WAIT_INTERRUPT echoes 00 in byte 4 and carries a changing state
       * byte in byte 5; the actual finger state is read from reg 0x01. */
      if (cmd->a == EGIS_OP_WAIT_INTERRUPT)
        return len == 7 && rsp[4] == cmd->b;
      return len == 7 && rsp[4] == cmd->b && rsp[5] == cmd->c;

    case EGIS_CMD_IMAGE:
      return FALSE;
    }

  return FALSE;
}

static gsize
build_request (const EgisCmd *cmd,
               guint8        *buf,
               gsize         *rsp_len)
{
  buf[0] = 'E';
  buf[1] = 'G';
  buf[2] = 'I';
  buf[3] = 'S';

  switch (cmd->type)
    {
    case EGIS_CMD_READ_REG:
      buf[4] = EGIS_OP_READ_REG;
      buf[5] = cmd->a;
      buf[6] = cmd->b;
      *rsp_len = 7;
      return 7;

    case EGIS_CMD_WRITE_REG:
      buf[4] = EGIS_OP_WRITE_REG;
      buf[5] = cmd->a;
      buf[6] = cmd->b;
      *rsp_len = 7;
      return 7;

    case EGIS_CMD_WRITE_BUF:
      buf[4] = EGIS_OP_WRITE_BUF;
      buf[5] = cmd->a;
      buf[6] = cmd->len;
      memcpy (buf + 7, cmd->data, cmd->len);
      *rsp_len = 7 + cmd->len;
      return 7 + cmd->len;

    case EGIS_CMD_READ_BUF:
      buf[4] = EGIS_OP_READ_BUF;
      buf[5] = cmd->a;
      buf[6] = cmd->b;
      *rsp_len = 7 + cmd->b;
      return 7;

    case EGIS_CMD_XFER:
      buf[4] = EGIS_OP_XFER;
      memcpy (buf + 5, cmd->data, cmd->len);
      *rsp_len = 5 + cmd->len;
      return 5 + cmd->len;

    case EGIS_CMD_SIMPLE:
      buf[4] = cmd->a;
      buf[5] = cmd->b;
      buf[6] = cmd->c;
      *rsp_len = 7;
      return 7;

    case EGIS_CMD_IMAGE:
      buf[4] = EGIS_OP_IMAGE;
      buf[5] = 0x0f;
      buf[6] = 0x96;
      *rsp_len = 0;
      return 7;
    }

  g_assert_not_reached ();
}

static void
on_image_in_done (FpiUsbTransfer *transfer,
                  FpDevice       *dev,
                  gpointer        user_data,
                  GError         *error)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);
  FpiSsm *ssm = transfer->ssm;

  (void) user_data;

  if (error)
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  if (transfer->actual_length <= 0)
    {
      fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                          "Short image transfer at %u/%u bytes",
                                                          self->image_got,
                                                          EGIS_IMG_SIZE));
      return;
    }

  self->image_got += transfer->actual_length;
  if (self->image_got < EGIS_IMG_SIZE)
    {
      FpiUsbTransfer *next;

      next = fpi_usb_transfer_new (dev);
      next->ssm = ssm;
      next->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk_full (next, EGIS_EP_IN,
                                       self->frame_buf + self->image_got,
                                       EGIS_IMG_SIZE - self->image_got, NULL);
      fpi_usb_transfer_submit (next, EGIS_USB_TIMEOUT_MS, NULL,
                               on_image_in_done, NULL);
      return;
    }

  if (self->image_got != EGIS_IMG_SIZE)
    {
      fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                          "Oversized image transfer: %u bytes",
                                                          self->image_got));
      return;
    }

  if (self->collecting_clear)
    {
      for (guint i = 0; i < EGIS_IMG_SIZE; i++)
        self->clear_sum[i] += self->frame_buf[i];
      self->clear_count++;
    }
  else if (self->stage == EGIS_STAGE_RECOVERY_BURST ||
           self->stage == EGIS_STAGE_FRAME)
    {
      process_capture_frame (self);
    }

  self->script_idx++;
  fpi_ssm_jump_to_state (ssm, EGIS_SSM_EXEC);
}

static void
on_normal_in_done (FpiUsbTransfer *transfer,
                   FpDevice       *dev,
                   gpointer        user_data,
                   GError         *error)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);
  const EgisCmd *cmd = self->cur_cmd;
  FpiSsm *ssm = transfer->ssm;

  (void) user_data;

  if (error)
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  if (transfer->actual_length != (gint) self->cur_rsp_len ||
      !validate_response (cmd, transfer->buffer, transfer->actual_length))
    {
      fp_err ("unexpected response to command 0x%02x (len %zd, expected %zu)",
              cmd->type == EGIS_CMD_SIMPLE ? cmd->a : 0x60,
              transfer->actual_length, self->cur_rsp_len);
      if (transfer->actual_length > 0)
        {
          GString *dump = g_string_new (NULL);
          for (gsize i = 0; i < MIN ((gsize) transfer->actual_length, (gsize) 16); i++)
            g_string_append_printf (dump, " %02x", transfer->buffer[i]);
          fp_err ("response bytes:%s", dump->str);
          g_string_free (dump, TRUE);
        }
      fpi_ssm_mark_failed (ssm, fpi_device_error_new (FP_DEVICE_ERROR_PROTO));
      return;
    }

  switch (cmd->type)
    {
    case EGIS_CMD_READ_REG:
      self->regs[cmd->a] = transfer->buffer[5];
      break;

    case EGIS_CMD_READ_BUF:
      memcpy (self->last_read_buf, transfer->buffer + 7, cmd->b);
      break;

    case EGIS_CMD_SIMPLE:
      if (cmd->a == EGIS_OP_TZ)
        {
          if (cmd->b == 0x00 && cmd->c == 0x01)
            {
              self->session_open = TRUE;
              self->last_heartbeat_us = g_get_monotonic_time ();
            }
          else if (cmd->b == 0x00 && cmd->c == 0x00)
            {
              self->session_open = FALSE;
            }
        }
      break;

    case EGIS_CMD_WRITE_REG:
    case EGIS_CMD_WRITE_BUF:
    case EGIS_CMD_XFER:
    case EGIS_CMD_IMAGE:
      break;
    }

  if (self->cur_cmd_is_heartbeat)
    {
      self->sending_heartbeat = FALSE;
      self->cur_cmd_is_heartbeat = FALSE;
    }
  else
    {
      self->script_idx++;
    }

  fpi_ssm_jump_to_state (ssm, EGIS_SSM_EXEC);
}

static void
on_out_done (FpiUsbTransfer *transfer,
             FpDevice       *dev,
             gpointer        user_data,
             GError         *error)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);
  FpiSsm *ssm = transfer->ssm;
  FpiUsbTransfer *next;

  (void) user_data;

  if (error)
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  next = fpi_usb_transfer_new (dev);
  next->ssm = ssm;

  if (self->cur_cmd->type == EGIS_CMD_IMAGE)
    {
      self->image_got = 0;
      next->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk_full (next, EGIS_EP_IN,
                                       self->frame_buf, EGIS_IMG_SIZE, NULL);
      fpi_usb_transfer_submit (next, EGIS_USB_TIMEOUT_MS, NULL,
                               on_image_in_done, NULL);
    }
  else
    {
      next->short_is_error = TRUE;
      fpi_usb_transfer_fill_bulk_full (next, EGIS_EP_IN,
                                       self->rsp_buf, self->cur_rsp_len, NULL);
      fpi_usb_transfer_submit (next, EGIS_USB_TIMEOUT_MS, NULL,
                               on_normal_in_done, NULL);
    }
}

static void
execute_command (FpiDeviceEgis057e *self,
                 FpiSsm            *ssm,
                 FpDevice          *dev,
                 const EgisCmd     *cmd,
                 gboolean           is_heartbeat)
{
  FpiUsbTransfer *transfer;
  gsize req_len;

  self->cur_cmd = cmd;
  self->cur_cmd_is_heartbeat = is_heartbeat;

  req_len = build_request (cmd, self->req_buf, &self->cur_rsp_len);
  g_assert_cmpuint (req_len, <=, sizeof (self->req_buf));

  transfer = fpi_usb_transfer_new (dev);
  transfer->ssm = ssm;
  transfer->short_is_error = TRUE;
  fpi_usb_transfer_fill_bulk_full (transfer, EGIS_EP_OUT,
                                   self->req_buf, req_len, NULL);
  fpi_usb_transfer_submit (transfer, EGIS_USB_TIMEOUT_MS, NULL,
                           on_out_done, NULL);
}

/*
 * Action completion and stage flow
 */

static void
finish_action (FpDevice *dev)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);
  FpiDeviceAction action = self->action;

  if (self->pending_error)
    {
      fp_dbg ("finishing action %d with error: %s", action,
              self->pending_error->message);
      g_clear_error (&self->result_retry);
      g_clear_object (&self->capture_image);
      fpi_device_action_error (dev, g_steal_pointer (&self->pending_error));
    }
  else if (action == FPI_DEVICE_ACTION_ENROLL)
    {
      gdouble threshold;
      gboolean ok;

      g_assert (self->enroll_print != NULL);
      g_assert (self->samples != NULL);

      threshold = compute_enroll_threshold (self);
      ok = set_print_template (self->enroll_print,
                               self->samples->data, self->samples->len,
                               threshold);
      if (!ok)
        {
          fpi_device_action_error (dev, fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                                                  "Failed to serialize template"));
        }
      else
        {
          fp_info ("enrollment complete with %u samples (threshold %.3f)",
                   self->samples->len / EGIS_IMG_SIZE, threshold);
          fpi_device_enroll_complete (dev, g_object_ref (self->enroll_print), NULL);
        }
    }
  else if (action == FPI_DEVICE_ACTION_IDENTIFY)
    {
      if (self->result_retry)
        fpi_device_identify_report (dev, NULL, NULL,
                                    g_steal_pointer (&self->result_retry));
      else
        fpi_device_identify_report (dev, self->result_match, NULL, NULL);
      fpi_device_identify_complete (dev, NULL);
    }
  else if (action == FPI_DEVICE_ACTION_CAPTURE)
    {
      if (self->capture_image)
        fpi_device_capture_complete (dev, g_steal_pointer (&self->capture_image), NULL);
      else
        fpi_device_capture_complete (dev, NULL,
                                     fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL));
    }
  else
    {
      g_warning ("finish_action called for unexpected action %d", action);
    }

  self->finishing = FALSE;
  self->deactivating = FALSE;
  self->close_attempted = FALSE;
  g_clear_object (&self->result_match);
  g_clear_object (&self->capture_image);
  g_clear_error (&self->result_retry);
  g_clear_pointer (&self->samples, g_byte_array_unref);
  self->gallery = NULL;
  self->enroll_print = NULL;
  self->action = FPI_DEVICE_ACTION_NONE;
}

static void
begin_close_or_finish (FpiDeviceEgis057e *self,
                       FpiSsm            *ssm,
                       FpDevice          *dev)
{
  self->finishing = TRUE;

  if (!self->session_open)
    {
      fpi_ssm_mark_completed (ssm);
      return;
    }

  self->close_attempted = TRUE;
  self->stage = EGIS_STAGE_CLOSE;
  prepare_stage (self);
  fpi_ssm_jump_to_state (ssm, EGIS_SSM_EXEC);
}

static void
goto_stage (FpiDeviceEgis057e *self,
            FpiSsm            *ssm,
            EgisStage          stage)
{
  if (self->stage != stage)
    fp_dbg ("stage %d -> %d", self->stage, stage);
  self->stage = stage;
  prepare_stage (self);
  fpi_ssm_jump_to_state (ssm, EGIS_SSM_EXEC);
}

static gboolean
handle_finger_off (FpiDeviceEgis057e *self,
                   FpiSsm            *ssm,
                   FpDevice          *dev)
{
  fpi_device_report_finger_status_changes (dev,
                                           FP_FINGER_STATUS_NONE,
                                           FP_FINGER_STATUS_PRESENT);

  switch (self->action)
    {
    case FPI_DEVICE_ACTION_ENROLL:
      if (self->sample_valid)
        {
          g_byte_array_append (self->samples,
                               (const guint8 *) self->probe_fg,
                               EGIS_IMG_SIZE);
          self->enroll_stage++;

          if (self->enroll_stage >= (guint) fp_device_get_nr_enroll_stages (dev))
            {
              begin_close_or_finish (self, ssm, dev);
              return TRUE;
            }

          fp_info ("enrollment sample %u/%u accepted",
                   self->enroll_stage,
                   fp_device_get_nr_enroll_stages (dev));
          fpi_device_enroll_progress (dev, self->enroll_stage, NULL, NULL);
        }
      else
        {
          fp_info ("enrollment scan rejected, please retry");
          fpi_device_enroll_progress (dev, self->enroll_stage, NULL,
                                      fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL));
        }

      reset_capture_cycle (self);
      goto_stage (self, ssm, EGIS_STAGE_SESSION_START);
      return TRUE;

    case FPI_DEVICE_ACTION_IDENTIFY:
      if (self->sample_valid)
        {
          FpPrint *match = find_match (self);

          if (match)
            self->result_match = g_object_ref (match);
        }
      else
        {
          self->result_retry = fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL);
        }

      begin_close_or_finish (self, ssm, dev);
      return TRUE;

    case FPI_DEVICE_ACTION_CAPTURE:
      if (self->sample_valid)
        self->capture_image = build_display_image (self);
      begin_close_or_finish (self, ssm, dev);
      return TRUE;

    case FPI_DEVICE_ACTION_NONE:
    case FPI_DEVICE_ACTION_PROBE:
    case FPI_DEVICE_ACTION_OPEN:
    case FPI_DEVICE_ACTION_CLOSE:
    case FPI_DEVICE_ACTION_VERIFY:
    case FPI_DEVICE_ACTION_LIST:
    case FPI_DEVICE_ACTION_DELETE:
    case FPI_DEVICE_ACTION_CLEAR_STORAGE:
      g_assert_not_reached ();
    }

  return TRUE;
}

static gboolean
capture_after_group (FpiDeviceEgis057e *self,
                     FpiSsm            *ssm,
                     FpDevice          *dev)
{
  if (!self->sample_ready)
    return FALSE;

  if (self->absent_frames >= EGIS_ABSENT_FRAMES)
    return handle_finger_off (self, ssm, dev);

  return FALSE;
}

static void
on_stage_done (FpiDeviceEgis057e *self,
               FpiSsm            *ssm,
               FpDevice          *dev)
{
  switch (self->stage)
    {
    case EGIS_STAGE_SESSION_START:
      if (self->regs[0x40] == 0x83)
        goto_stage (self, ssm, EGIS_STAGE_EXIT_DETECT);
      else
        goto_stage (self, ssm, EGIS_STAGE_NORMAL_SETUP);
      break;

    case EGIS_STAGE_EXIT_DETECT:
      goto_stage (self, ssm, EGIS_STAGE_NORMAL_SETUP);
      break;

    case EGIS_STAGE_NORMAL_SETUP:
      memset (self->clear_sum, 0, EGIS_IMG_SIZE * sizeof (guint32));
      self->clear_count = 0;
      self->clear_bursts_done = 0;
      self->collecting_clear = TRUE;
      goto_stage (self, ssm, EGIS_STAGE_CLEAR_BURST);
      break;

    case EGIS_STAGE_CLEAR_BURST:
      self->clear_bursts_done++;
      if (self->clear_bursts_done < 2)
        {
          goto_stage (self, ssm, EGIS_STAGE_CLEAR_BURST);
        }
      else
        {
          guint total = 0;

          if (self->clear_count == 0)
            {
              self->collecting_clear = FALSE;
              fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                                  "No clear frames captured"));
              break;
            }

          for (guint i = 0; i < EGIS_IMG_SIZE; i++)
            {
              self->baseline[i] = (guint8) ((self->clear_sum[i] +
                                             self->clear_count / 2) /
                                            self->clear_count);
              total += self->baseline[i];
            }

          fp_dbg ("clear baseline captured (%u frames, mean %.2f)",
                  self->clear_count, (gdouble) total / EGIS_IMG_SIZE);
          self->clear_count = 0;
          self->collecting_clear = FALSE;
          goto_stage (self, ssm, EGIS_STAGE_DETECT_SETUP);
        }
      break;

    case EGIS_STAGE_DETECT_SETUP:
      fpi_device_report_finger_status (dev, FP_FINGER_STATUS_NEEDED);
      goto_stage (self, ssm, EGIS_STAGE_POLL);
      break;

    case EGIS_STAGE_POLL:
      if (self->deactivating)
        {
          begin_close_or_finish (self, ssm, dev);
          break;
        }

      if (self->regs[0x01] & EGIS_FINGER_BIT)
        {
          fp_dbg ("finger detected (reg 0x01 = 0x%02x)", self->regs[0x01]);
          reset_capture_cycle (self);
          fpi_device_report_finger_status_changes (dev,
                                                   FP_FINGER_STATUS_PRESENT,
                                                   FP_FINGER_STATUS_NEEDED);
          goto_stage (self, ssm, EGIS_STAGE_RECOVERY);
        }
      else
        {
          self->script_idx = 0;
          fpi_ssm_jump_to_state (ssm, EGIS_SSM_EXEC);
        }
      break;

    case EGIS_STAGE_RECOVERY:
      goto_stage (self, ssm, EGIS_STAGE_RECOVERY_SETUP);
      break;

    case EGIS_STAGE_RECOVERY_SETUP:
      goto_stage (self, ssm, EGIS_STAGE_RECOVERY_BURST);
      break;

    case EGIS_STAGE_RECOVERY_BURST:
      if (capture_after_group (self, ssm, dev))
        break;

      self->stream_frames = 0;
      goto_stage (self, ssm, EGIS_STAGE_FRAME);
      break;

    case EGIS_STAGE_FRAME:
      if (capture_after_group (self, ssm, dev))
        break;

      goto_stage (self, ssm, EGIS_STAGE_FRAME);
      break;

    case EGIS_STAGE_CLOSE:
      fpi_ssm_mark_completed (ssm);
      break;
    }
}

/*
 * Main state machine
 */

static void
egis_run_machine (FpiSsm   *ssm,
                  FpDevice *dev)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);

  if ((self->deactivating || self->finishing) &&
      self->stage != EGIS_STAGE_CLOSE)
    {
      begin_close_or_finish (self, ssm, dev);
      return;
    }

  if (self->script_idx >= self->script_len)
    {
      on_stage_done (self, ssm, dev);
      return;
    }

  if (self->script_idx == 0 &&
      !self->sending_heartbeat &&
      self->session_open &&
      egis_stage_uses_heartbeat (self->stage) &&
      !fpi_device_emulation_mode_enabled (dev) &&
      g_get_monotonic_time () - self->last_heartbeat_us >= EGIS_HEARTBEAT_US)
    {
      self->sending_heartbeat = TRUE;
      execute_command (self, ssm, dev, &self->heartbeat_cmd, TRUE);
      return;
    }

  self->sending_heartbeat = FALSE;
  execute_command (self, ssm, dev, &self->script[self->script_idx], FALSE);
}

static void
egis_ssm_handler (FpiSsm   *ssm,
                  FpDevice *dev)
{
  /* This state machine only has one state; every transition re-enters this
   * handler from the USB callback. The handler must not touch @ssm after
   * egis_run_machine() returns, because the SSM may have been freed. */
  egis_run_machine (ssm, dev);
}

static void
egis_ssm_complete (FpiSsm   *ssm,
                   FpDevice *dev,
                   GError   *error)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);

  self->ssm = NULL;
  self->cur_cmd = NULL;
  self->sending_heartbeat = FALSE;
  self->cur_cmd_is_heartbeat = FALSE;

  if (error)
    {
      if (!self->pending_error)
        self->pending_error = error;
      else
        g_clear_error (&error);
    }

  if (self->finishing || self->pending_error || self->deactivating)
    {
      if (self->session_open && !self->close_attempted)
        {
          self->close_attempted = TRUE;
          /* Reuse the close-only path below. */
          self->ssm = fpi_ssm_new (dev, egis_ssm_handler, EGIS_SSM_NUM_STATES);
          self->stage = EGIS_STAGE_CLOSE;
          prepare_stage (self);
          fpi_ssm_start (self->ssm, egis_ssm_complete);
          return;
        }

      finish_action (dev);
    }
}

static void
start_action_ssm (FpDevice *dev)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);
  FpiSsm *ssm;

  g_assert (self->ssm == NULL);

  ssm = fpi_ssm_new (dev, egis_ssm_handler, EGIS_SSM_NUM_STATES);
  self->ssm = ssm;
  self->stage = EGIS_STAGE_SESSION_START;
  prepare_stage (self);
  fpi_ssm_start (ssm, egis_ssm_complete);
}

static void
start_close_ssm_with_cb (FpiDeviceEgis057e *self,
                         FpDevice          *dev)
{
  FpiSsm *ssm = fpi_ssm_new (dev, egis_ssm_handler, EGIS_SSM_NUM_STATES);

  self->ssm = ssm;
  self->stage = EGIS_STAGE_CLOSE;
  prepare_stage (self);
  fpi_ssm_start (ssm, egis_ssm_complete);
}

/*
 * Action setup
 */

static void
reset_action_state (FpiDeviceEgis057e *self)
{
  g_clear_error (&self->pending_error);
  g_clear_error (&self->result_retry);
  g_clear_object (&self->capture_image);
  g_clear_object (&self->result_match);
  g_clear_pointer (&self->samples, g_byte_array_unref);

  self->finishing = FALSE;
  self->deactivating = FALSE;
  self->close_attempted = FALSE;
  self->enroll_print = NULL;
  self->gallery = NULL;
  self->enroll_stage = 0;

  reset_capture_cycle (self);
}

static void
egis057e_enroll (FpDevice *dev)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);

  reset_action_state (self);
  self->action = FPI_DEVICE_ACTION_ENROLL;
  fpi_device_get_enroll_data (dev, &self->enroll_print);
  g_assert (self->enroll_print != NULL);
  fpi_print_set_type (self->enroll_print, FPI_PRINT_RAW);
  self->samples = g_byte_array_new ();

  start_action_ssm (dev);
}

static void
egis057e_identify (FpDevice *dev)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);

  reset_action_state (self);
  self->action = FPI_DEVICE_ACTION_IDENTIFY;
  fpi_device_get_identify_data (dev, &self->gallery);

  /* fprintd runs an identify with an empty gallery before the first
   * enrollment. There is nothing to compare against, so complete without
   * making the user touch the sensor. */
  if (!self->gallery || self->gallery->len == 0)
    {
      fpi_device_identify_report (dev, NULL, NULL, NULL);
      fpi_device_identify_complete (dev, NULL);
      self->action = FPI_DEVICE_ACTION_NONE;
      return;
    }

  start_action_ssm (dev);
}

static void
egis057e_capture (FpDevice *dev)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);
  gboolean wait_for_finger = FALSE;

  fpi_device_get_capture_data (dev, &wait_for_finger);
  if (!wait_for_finger)
    {
      fpi_device_action_error (dev,
                               fpi_device_error_new_msg (FP_DEVICE_ERROR_NOT_SUPPORTED,
                                                         "Raw capture without finger wait is not supported"));
      return;
    }

  reset_action_state (self);
  self->action = FPI_DEVICE_ACTION_CAPTURE;

  start_action_ssm (dev);
}

static void
egis057e_cancel (FpDevice *dev)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);

  fp_dbg ("cancel requested");

  if (self->action == FPI_DEVICE_ACTION_NONE)
    return;

  self->deactivating = TRUE;

  if (!self->pending_error)
    self->pending_error = g_error_new_literal (G_IO_ERROR,
                                               G_IO_ERROR_CANCELLED,
                                               "Operation was cancelled");

  if (!self->ssm)
    {
      if (self->session_open)
        {
          self->close_attempted = TRUE;
          start_close_ssm_with_cb (self, dev);
        }
      else
        {
          finish_action (dev);
        }
    }
}

/*
 * FpDevice vfuncs
 */

static void
egis057e_probe (FpDevice *dev)
{
  GUsbDevice *usb_dev = fpi_device_get_usb_device (dev);
  g_autofree gchar *serial = NULL;
  GError *error = NULL;

  if (!g_usb_device_open (usb_dev, &error))
    {
      fpi_device_probe_complete (dev, NULL, NULL, error);
      return;
    }

  if (!g_usb_device_claim_interface (usb_dev, 0, 0, &error))
    {
      g_usb_device_close (usb_dev, NULL);
      fpi_device_probe_complete (dev, NULL, NULL, error);
      return;
    }

  serial = g_usb_device_get_string_descriptor (usb_dev,
                                               g_usb_device_get_serial_number_index (usb_dev),
                                               &error);
  if (error)
    {
      fp_dbg ("failed to read serial: %s", error->message);
      g_clear_error (&error);
      serial = g_strdup ("egis057e");
    }

  g_usb_device_release_interface (usb_dev, 0, 0, NULL);
  g_usb_device_close (usb_dev, NULL);

  fpi_device_probe_complete (dev, serial, NULL, NULL);
}

static void
egis057e_open (FpDevice *dev)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);
  GUsbDevice *usb_dev = fpi_device_get_usb_device (dev);
  GError *error = NULL;

  if (!g_usb_device_claim_interface (usb_dev, 0, 0, &error))
    {
      fpi_device_open_complete (dev, error);
      return;
    }

  self->frame_buf = g_malloc0 (EGIS_IMG_SIZE);
  self->best_frame = g_malloc0 (EGIS_IMG_SIZE);
  self->baseline = g_malloc0 (EGIS_IMG_SIZE);
  self->probe_fg = g_malloc0 (EGIS_IMG_SIZE);
  self->clear_sum = g_new0 (guint32, EGIS_IMG_SIZE);

  self->heartbeat_cmd.type = EGIS_CMD_SIMPLE;
  self->heartbeat_cmd.a = EGIS_OP_TZ;
  self->heartbeat_cmd.b = 0x00;
  self->heartbeat_cmd.c = 0x01;

  self->session_open = FALSE;
  self->ssm = NULL;
  self->action = FPI_DEVICE_ACTION_NONE;
  self->last_heartbeat_us = g_get_monotonic_time ();

  fpi_device_open_complete (dev, NULL);
}

static void
egis057e_close (FpDevice *dev)
{
  FpiDeviceEgis057e *self = FPI_DEVICE_EGIS057E (dev);
  GUsbDevice *usb_dev = fpi_device_get_usb_device (dev);
  GError *error = NULL;

  g_clear_pointer (&self->frame_buf, g_free);
  g_clear_pointer (&self->best_frame, g_free);
  g_clear_pointer (&self->baseline, g_free);
  g_clear_pointer (&self->probe_fg, g_free);
  g_clear_pointer (&self->clear_sum, g_free);
  g_clear_pointer (&self->samples, g_byte_array_unref);
  g_clear_error (&self->pending_error);
  g_clear_error (&self->result_retry);
  g_clear_object (&self->capture_image);
  g_clear_object (&self->result_match);

  g_usb_device_release_interface (usb_dev, 0, 0, &error);
  fpi_device_close_complete (dev, error);
}

/*
 * Driver registration
 */

static const FpIdEntry id_table[] = {
  { .vid = EGIS_VID, .pid = EGIS_PID, },
  { .vid = 0, .pid = 0, },
};

static void
fpi_device_egis057e_init (FpiDeviceEgis057e *self)
{
}

static void
fpi_device_egis057e_class_init (FpiDeviceEgis057eClass *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);

  dev_class->id = FP_COMPONENT;
  dev_class->full_name = "EgisTec EH57E";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->id_table = id_table;
  dev_class->nr_enroll_stages = EGIS_ENROLL_STAGES;

  dev_class->probe = egis057e_probe;
  dev_class->open = egis057e_open;
  dev_class->close = egis057e_close;
  dev_class->enroll = egis057e_enroll;
  dev_class->identify = egis057e_identify;
  dev_class->capture = egis057e_capture;
  dev_class->cancel = egis057e_cancel;

  fpi_device_class_auto_initialize_features (dev_class);
}
