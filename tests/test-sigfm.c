/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Unit tests for pure-C SIGFM (RSD-256) matcher
 * Copyright (C) 2026 Denis Yakovlev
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

#include "drivers_api.h"
#include "fpi-sigfm.h"

#include <math.h>

static guint32
lcg32 (guint32 *state)
{
  *state = *state * 1664525u + 1013904223u;
  return *state;
}

static void
generate_pattern (guint8 *buf, gint w, gint h, gboolean pattern_b, gint shift_x, gint shift_y, guint32 seed)
{
  guint32 rng = seed;

  for (gint y = 0; y < h; y++)
    {
      for (gint x = 0; x < w; x++)
        {
          if (x < 40)
            {
              buf[y * w + x] = 255;
              continue;
            }

          gfloat sx = (gfloat) (x - shift_x);
          gfloat sy = (gfloat) (y - shift_y);
          gfloat v;

          if (!pattern_b)
            {
              gfloat phase = 0.65f * sy + 2.2f * sinf (0.09f * sx) + 1.4f * cosf (0.14f * sx + 0.08f * sy);
              gfloat ridge = sinf (phase);
              gfloat blobs = sinf (0.28f * sx) * cosf (0.27f * sy);
              v = 135.0f + 55.0f * ridge + 30.0f * blobs;
            }
          else
            {
              gfloat phase = 0.58f * sx - 0.35f * sy + 2.4f * cosf (0.11f * sy);
              gfloat ridge = cosf (phase);
              gfloat blobs = cosf (0.25f * sx + 0.13f * sy) * sinf (0.29f * sy);
              v = 135.0f + 55.0f * ridge + 30.0f * blobs;
            }

          if (seed != 0)
            {
              gint n = (gint) (lcg32 (&rng) % 17) - 8;
              v += (gfloat) n;
            }

          buf[y * w + x] = (guint8) CLAMP ((gint) lroundf (v), 30, 235);
        }
    }
}

static void
generate_master_pattern (guint8 *buf, gint size, gboolean pattern_b)
{
  for (gint y = 0; y < size; y++)
    {
      for (gint x = 0; x < size; x++)
        {
          gfloat fx = (gfloat) x;
          gfloat fy = (gfloat) y;
          gfloat v;

          if (!pattern_b)
            {
              gfloat phase = 0.65f * fy + 2.2f * sinf (0.09f * fx) + 1.4f * cosf (0.14f * fx + 0.08f * fy);
              gfloat ridge = sinf (phase);
              gfloat blobs = sinf (0.28f * fx) * cosf (0.27f * fy);
              v = 135.0f + 55.0f * ridge + 30.0f * blobs;
            }
          else
            {
              gfloat phase = 0.58f * fx - 0.35f * fy + 2.4f * cosf (0.11f * fy);
              gfloat ridge = cosf (phase);
              gfloat blobs = cosf (0.25f * fx + 0.13f * fy) * sinf (0.29f * fy);
              v = 135.0f + 55.0f * ridge + 30.0f * blobs;
            }

          buf[y * size + x] = (guint8) CLAMP ((gint) lroundf (v), 30, 235);
        }
    }
}

static void
extract_strip_with_dome (const guint8 *master,
                         gint          msize,
                         gfloat        cx,
                         gfloat        cy,
                         gfloat        angle_deg,
                         gboolean      apply_dome,
                         guint32       seed,
                         guint8       *dst,
                         gint          w,
                         gint          h)
{
  gfloat th = angle_deg * (gfloat) G_PI / 180.0f;
  gfloat c = cosf (th);
  gfloat s = sinf (th);
  guint32 rng = seed;

  for (gint y = 0; y < h; y++)
    {
      for (gint x = 0; x < w; x++)
        {
          gfloat ux = (gfloat) x - (gfloat) (w - 1) * 0.5f;
          gfloat uy = (gfloat) y - (gfloat) (h - 1) * 0.5f;
          gfloat sx = cx + c * ux - s * uy;
          gfloat sy = cy + s * ux + c * uy;
          gint x0 = (gint) floorf (sx);
          gint y0 = (gint) floorf (sy);

          if (x0 < 0 || y0 < 0 || x0 >= msize - 1 || y0 >= msize - 1)
            {
              dst[y * w + x] = 255;
              continue;
            }

          gfloat fx = sx - (gfloat) x0;
          gfloat fy = sy - (gfloat) y0;
          gfloat top = (1.0f - fx) * (gfloat) master[y0 * msize + x0] +
                       fx * (gfloat) master[y0 * msize + x0 + 1];
          gfloat bot = (1.0f - fx) * (gfloat) master[(y0 + 1) * msize + x0] +
                       fx * (gfloat) master[(y0 + 1) * msize + x0 + 1];
          gfloat v = (1.0f - fy) * top + fy * bot;

          if (apply_dome)
            {
              gfloat r2 = (ux / 82.0f) * (ux / 82.0f) + (uy / 34.0f) * (uy / 34.0f);
              gfloat lift = 48.0f * r2 + 18.0f * (ux / 88.0f);
              gfloat contrast = CLAMP (1.10f - 0.40f * r2, 0.50f, 1.10f);
              v = 135.0f + (v - 135.0f) * contrast + lift;
            }

          if (seed != 0)
            {
              gint n = (gint) (lcg32 (&rng) % 13) - 6;
              v += (gfloat) n;
            }

          dst[y * w + x] = (guint8) CLAMP ((gint) lroundf (v), 15, 242);
        }
    }
}

static void
test_sigfm_extract_match_and_serialize (void)
{
  const gint w = 176;
  const gint h = 64;
  g_autofree guint8 *img_a = g_malloc (w * h);
  g_autofree guint8 *img_a_shifted = g_malloc (w * h);
  g_autofree guint8 *img_b = g_malloc (w * h);

  generate_pattern (img_a, w, h, FALSE, 0, 0, 0);
  generate_pattern (img_a_shifted, w, h, FALSE, 5, 3, 12345);
  generate_pattern (img_b, w, h, TRUE, 0, 0, 0);

  g_autoptr(FpiSigfmFrame) frame_a = fpi_sigfm_extract (img_a, w, h);
  g_autoptr(FpiSigfmFrame) frame_a_shifted = fpi_sigfm_extract (img_a_shifted, w, h);
  g_autoptr(FpiSigfmFrame) frame_b = fpi_sigfm_extract (img_b, w, h);

  g_assert_nonnull (frame_a);
  g_assert_nonnull (frame_a_shifted);
  g_assert_nonnull (frame_b);
  g_assert_cmpuint (frame_a->count, >=, FPI_SIGFM_MIN_KEYPOINTS);
  g_assert_cmpuint (frame_a_shifted->count, >=, FPI_SIGFM_MIN_KEYPOINTS);
  g_assert_cmpuint (frame_b->count, >=, FPI_SIGFM_MIN_KEYPOINTS);

  g_autoptr(GBytes) serialized = fpi_sigfm_frame_serialize (frame_a);
  g_assert_nonnull (serialized);
  gsize slen = 0;
  const guint8 *sdata = g_bytes_get_data (serialized, &slen);
  g_autoptr(FpiSigfmFrame) roundtrip = fpi_sigfm_frame_deserialize (sdata, slen);
  g_assert_nonnull (roundtrip);
  g_assert_true (fpi_sigfm_frame_equal (frame_a, roundtrip));

  gint same_score = fpi_sigfm_match (frame_a_shifted, roundtrip);
  gint diff_score = fpi_sigfm_match (frame_b, roundtrip);
  g_test_message ("SIGFM same_score=%d, diff_score=%d", same_score, diff_score);
  g_assert_cmpint (same_score, >=, 7);
  g_assert_cmpint (diff_score, <, 7);
  g_assert_cmpint (fpi_sigfm_match (frame_a, roundtrip), >=, 22);

  gfloat cov = 0.0f, cx = 0.0f;
  g_assert_true (fpi_sigfm_check_placement (img_a, w, h, &cov, &cx));
  g_assert_cmpfloat (cov, >=, 0.45f);

  g_autofree guint8 *img_edge = g_memdup2 (img_a, w * h);
  for (gint y = 0; y < h; y++)
    for (gint x = 0; x < 130; x++)
      img_edge[y * w + x] = 255;
  g_assert_false (fpi_sigfm_check_placement (img_edge, w, h, &cov, &cx));
}

static void
test_sigfm_rotation_360_strip_dome (void)
{
  const gint msize = 240;
  const gint w = 176;
  const gint h = 64;
  const gfloat angles[] = { 0.0f, 25.0f, -35.0f, 45.0f, -60.0f, 90.0f, 180.0f };
  g_autofree guint8 *master = g_malloc (msize * msize);
  g_autofree guint8 *strip0 = g_malloc (w * h);
  g_autofree guint8 *strip_rot = g_malloc (w * h);

  generate_master_pattern (master, msize, FALSE);
  extract_strip_with_dome (master, msize, 120.0f, 120.0f, 0.0f, FALSE, 0, strip0, w, h);

  g_autoptr(FpiSigfmFrame) ref = fpi_sigfm_extract (strip0, w, h);
  g_assert_nonnull (ref);

  for (guint i = 0; i < G_N_ELEMENTS (angles); i++)
    {
      extract_strip_with_dome (master, msize, 120.0f, 120.0f, angles[i], TRUE,
                               1000u + i * 7919u, strip_rot, w, h);
      g_autoptr(FpiSigfmFrame) probe = fpi_sigfm_extract (strip_rot, w, h);
      g_assert_nonnull (probe);
      gint score = fpi_sigfm_match (probe, ref);
      g_test_message ("SIGFM RSD-256 dome strip angle=%.0f score=%d", angles[i], score);
      g_assert_cmpint (score, >=, 7);
    }
}

static void
test_sigfm_rotation_rejects_impostors (void)
{
  const gint msize = 240;
  const gint w = 176;
  const gint h = 64;
  const gfloat angles[] = { 0.0f, 30.0f, 45.0f, 90.0f, 180.0f };
  g_autofree guint8 *master_a = g_malloc (msize * msize);
  g_autofree guint8 *master_b = g_malloc (msize * msize);
  g_autofree guint8 *strip_a = g_malloc (w * h);
  g_autofree guint8 *strip_b = g_malloc (w * h);

  generate_master_pattern (master_a, msize, FALSE);
  generate_master_pattern (master_b, msize, TRUE);
  extract_strip_with_dome (master_a, msize, 120.0f, 120.0f, 0.0f, FALSE, 0, strip_a, w, h);

  g_autoptr(FpiSigfmFrame) ref = fpi_sigfm_extract (strip_a, w, h);
  g_assert_nonnull (ref);

  for (guint i = 0; i < G_N_ELEMENTS (angles); i++)
    {
      extract_strip_with_dome (master_b, msize, 120.0f, 120.0f, angles[i], TRUE,
                               2000u + i * 3571u, strip_b, w, h);
      g_autoptr(FpiSigfmFrame) imp = fpi_sigfm_extract (strip_b, w, h);
      g_assert_nonnull (imp);
      gint score = fpi_sigfm_match (imp, ref);
      g_test_message ("SIGFM RSD-256 impostor angle=%.0f score=%d", angles[i], score);
      g_assert_cmpint (score, <, 7);
    }
}

static void
test_sigfm_disjoint_low_overlap (void)
{
  const gint msize = 240;
  const gint w = 176;
  const gint h = 64;
  g_autofree guint8 *master = g_malloc (msize * msize);
  g_autofree guint8 *strip_top = g_malloc (w * h);
  g_autofree guint8 *strip_bot = g_malloc (w * h);

  /* Non-periodic core/arch pattern so opposite strips have distinct geometry. */
  for (gint y = 0; y < msize; y++)
    {
      for (gint x = 0; x < msize; x++)
        {
          gfloat dx = (gfloat) x - 120.0f;
          gfloat dy = (gfloat) y - 120.0f;
          gfloat r = hypotf (dx, dy);
          gfloat phase = 0.55f * r + 1.8f * sinf (0.045f * dx) + 0.018f * dy * cosf (0.05f * dx);
          gfloat v = 135.0f + 65.0f * sinf (phase) + 25.0f * cosf (0.002f * dx * dy);
          master[y * msize + x] = (guint8) CLAMP ((gint) lroundf (v), 30, 235);
        }
    }

  extract_strip_with_dome (master, msize, 120.0f, 36.0f, 0.0f, FALSE, 0, strip_top, w, h);
  extract_strip_with_dome (master, msize, 120.0f, 204.0f, 0.0f, FALSE, 0, strip_bot, w, h);

  g_autoptr(FpiSigfmFrame) frame_top = fpi_sigfm_extract (strip_top, w, h);
  g_autoptr(FpiSigfmFrame) frame_bot = fpi_sigfm_extract (strip_bot, w, h);
  g_assert_nonnull (frame_top);
  g_assert_nonnull (frame_bot);

  gint score = fpi_sigfm_match (frame_bot, frame_top);
  g_test_message ("SIGFM RSD-256 disjoint score=%d", score);
  g_assert_cmpint (score, <, 7);
}

static void
test_sigfm_deserialize_rejects_corrupt (void)
{
  const gint w = 176;
  const gint h = 64;
  g_autofree guint8 *img = g_malloc (w * h);

  generate_pattern (img, w, h, FALSE, 0, 0, 0);
  g_autoptr(FpiSigfmFrame) frame = fpi_sigfm_extract (img, w, h);
  g_assert_nonnull (frame);

  g_autoptr(GBytes) serialized = fpi_sigfm_frame_serialize (frame);
  g_assert_nonnull (serialized);
  gsize slen = 0;
  const guint8 *orig = g_bytes_get_data (serialized, &slen);

  /* Baseline valid roundtrip. */
  g_autoptr(FpiSigfmFrame) ok = fpi_sigfm_frame_deserialize (orig, slen);
  g_assert_nonnull (ok);

  /* Wrong magic. */
  g_autofree guint8 *bad = g_memdup2 (orig, slen);
  bad[3] = '1';
  g_assert_null (fpi_sigfm_frame_deserialize (bad, slen));

  /* Legacy version 0 and unknown version 99. */
  memcpy (bad, orig, slen);
  guint16 ver0 = GUINT16_TO_LE (0);
  memcpy (bad + 6, &ver0, 2);
  g_assert_null (fpi_sigfm_frame_deserialize (bad, slen));
  guint16 ver99 = GUINT16_TO_LE (99);
  memcpy (bad + 6, &ver99, 2);
  g_assert_null (fpi_sigfm_frame_deserialize (bad, slen));

  /* Truncated buffer. */
  g_assert_null (fpi_sigfm_frame_deserialize (orig, slen - 1));

  /* Excessive keypoint count. */
  memcpy (bad, orig, slen);
  guint16 over_cnt = GUINT16_TO_LE (FPI_SIGFM_MAX_KEYPOINTS + 1);
  memcpy (bad + 4, &over_cnt, 2);
  g_assert_null (fpi_sigfm_frame_deserialize (bad, slen));

  /* Negative x and y coordinates. */
  memcpy (bad, orig, slen);
  guint16 neg_coord = GUINT16_TO_LE ((guint16) (gint16) - 1);
  memcpy (bad + 8, &neg_coord, 2);
  g_assert_null (fpi_sigfm_frame_deserialize (bad, slen));
  memcpy (bad, orig, slen);
  memcpy (bad + 10, &neg_coord, 2);
  g_assert_null (fpi_sigfm_frame_deserialize (bad, slen));

  /* Non-finite and out-of-range angles. */
  const gfloat bad_angles[] = { NAN, INFINITY, -INFINITY, 1e30f };
  for (guint i = 0; i < G_N_ELEMENTS (bad_angles); i++)
    {
      guint32 ang_bits = 0;
      guint32 ang_le = 0;
      memcpy (bad, orig, slen);
      memcpy (&ang_bits, &bad_angles[i], 4);
      ang_le = GUINT32_TO_LE (ang_bits);
      memcpy (bad + 12, &ang_le, 4);
      g_assert_null (fpi_sigfm_frame_deserialize (bad, slen));
    }
}

int
main (int argc, char *argv[])
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/sigfm/extract-match-serialize", test_sigfm_extract_match_and_serialize);
  g_test_add_func ("/sigfm/rotation-360-strip-dome", test_sigfm_rotation_360_strip_dome);
  g_test_add_func ("/sigfm/rotation-rejects-impostors", test_sigfm_rotation_rejects_impostors);
  g_test_add_func ("/sigfm/disjoint-low-overlap", test_sigfm_disjoint_low_overlap);
  g_test_add_func ("/sigfm/deserialize-rejects-corrupt", test_sigfm_deserialize_rejects_corrupt);
  return g_test_run ();
}
