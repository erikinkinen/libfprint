# FT9362 matching code

This directory contains a subset of
[SamSeven777/libfprint-fte3600](https://github.com/SamSeven777/libfprint-fte3600/tree/becf94564da9fae2f1260d69d3ec65f04a8a6cd3/libfprint/drivers/fte3600)
at commit `becf94564da9fae2f1260d69d3ec65f04a8a6cd3`. Files retain
their upstream paths relative to `libfprint/drivers/fte3600` and their
LGPL-2.1-or-later notices. See [COPYING](../../../COPYING).
The BRISK implementation is copyright 2026 FTE3600 Linux contributors.

The Linux [driver](../ft9362.c) obtains 12-bit samples via the private
[FT9362 UAPI](../../linux/focaltech_fp.h). The kernel driver handles SPI
transfers and power management. Only the matching, image processing,
template and synthetic test code from the above project is built.
Its FW9369 profile covers the FT9362 raw chip ID and 64 × 80 pixel array.
The private matcher library needs strict floating-point arithmetic.

Run `meson test -C build ft9362 sam7` on a Linux build with the
`ft9362` driver enabled. These tests use generated images and mocked
device calls. They provide no estimate of real-world error rates.
