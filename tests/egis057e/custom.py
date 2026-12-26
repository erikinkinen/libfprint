#!/usr/bin/env python3

import traceback
import sys
import gi

gi.require_version('FPrint', '2.0')
from gi.repository import FPrint, GLib

# Exit with error on any exception, included those happening in async callbacks
sys.excepthook = lambda *args: (traceback.print_exception(*args), sys.exit(1))

if len(sys.argv) != 1:
    print("This test does not accept arguments")
    sys.exit(1)

ctx = GLib.main_context_default()

c = FPrint.Context()
c.enumerate()
devices = c.get_devices()

assert len(devices) == 1
d = devices[0]
del devices

assert d.get_driver() == "egis057e"
assert d.has_feature(FPrint.DeviceFeature.CAPTURE)
assert d.has_feature(FPrint.DeviceFeature.IDENTIFY)
assert d.has_feature(FPrint.DeviceFeature.VERIFY)
assert not d.has_feature(FPrint.DeviceFeature.DUPLICATES_CHECK)
assert not d.has_feature(FPrint.DeviceFeature.STORAGE)
assert not d.has_feature(FPrint.DeviceFeature.STORAGE_LIST)
assert not d.has_feature(FPrint.DeviceFeature.STORAGE_DELETE)
assert not d.has_feature(FPrint.DeviceFeature.STORAGE_CLEAR)

d.open_sync()

def enroll_progress(*args):
    print(f"enroll progress: stage {args[1]} accepted", flush=True)

def identify_done(dev, res):
    global identified, identify_match

    identified = True
    identify_match, identify_print = dev.identify_finish(res)
    print(f"identify done: match={identify_match is not None} print={identify_print}", flush=True)
    assert identify_match is not None
    if identify_print is not None:
        assert identify_match.equal(identify_print)

print("Place and lift your finger once for capture", flush=True)
assert d.get_finger_status() == FPrint.FingerStatusFlags.NONE
img = d.capture_sync(True)
assert d.get_finger_status() == FPrint.FingerStatusFlags.NONE
assert img is not None
assert img.get_width() == 70
assert img.get_height() == 57
print("capture done", flush=True)

template = FPrint.Print.new(d)
template.set_finger(FPrint.Finger.RIGHT_INDEX)

print("Place and lift your finger 5 times for enrollment", flush=True)
assert d.get_finger_status() == FPrint.FingerStatusFlags.NONE
p = d.enroll_sync(template, None, enroll_progress, None)
assert d.get_finger_status() == FPrint.FingerStatusFlags.NONE
print("enroll done", flush=True)
del template

print("Place and lift your finger once for verification", flush=True)
assert d.get_finger_status() == FPrint.FingerStatusFlags.NONE
verify_res, verify_print = d.verify_sync(p)
assert d.get_finger_status() == FPrint.FingerStatusFlags.NONE
print(f"verify done: result={verify_res}", flush=True)
assert verify_res == True

print_to_identify = FPrint.Print.deserialize(p.serialize())
assert print_to_identify.equal(p)

print("Place and lift your finger once for identification", flush=True)
identified = False
identify_match = None
d.identify([print_to_identify], callback=identify_done)

while not identified:
    ctx.iteration(True)

assert identify_match.equal(print_to_identify)

d.close_sync()
del p
del print_to_identify
del d
del c
