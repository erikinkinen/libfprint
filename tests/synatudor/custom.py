#!/usr/bin/env python3

# The TLS session of the recording was regenerated with the unused key in
# 0-synatudor, so that it does not depend on the key of a real host. This also
# allowed removing the serial number and unrelated prints of the sensor, and
# marking all user slots as used, so that the driver has to clean them up.

import os
import sys
import traceback

os.environ['STATE_DIRECTORY'] = os.path.dirname(os.path.abspath(__file__))

import gi
gi.require_version('FPrint', '2.0')
from gi.repository import FPrint, GLib

# Exit with error on any exception, included those happening in async callbacks
sys.excepthook = lambda *args: (traceback.print_exception(*args), sys.exit(1))

c = FPrint.Context()
c.enumerate()
devices = c.get_devices()

d = devices[0]
del devices

d.open_sync()

assert d.get_driver() == "synatudor"
assert not d.has_feature(FPrint.DeviceFeature.CAPTURE)
assert d.has_feature(FPrint.DeviceFeature.IDENTIFY)
assert d.has_feature(FPrint.DeviceFeature.VERIFY)
assert not d.has_feature(FPrint.DeviceFeature.DUPLICATES_CHECK)
assert d.has_feature(FPrint.DeviceFeature.STORAGE)
assert d.has_feature(FPrint.DeviceFeature.STORAGE_LIST)
assert d.has_feature(FPrint.DeviceFeature.STORAGE_DELETE)
assert not d.has_feature(FPrint.DeviceFeature.STORAGE_CLEAR)

stages = []

def enroll_progress(device, stage, *args):
    print('enroll progress:', stage, args)
    stages.append(stage)

print("listing - device should be empty")
assert len(d.list_prints_sync()) == 0

print("enrolling")
template = FPrint.Print.new(d)
template.set_finger(FPrint.Finger.LEFT_INDEX)
template.set_username('test')
template.set_enroll_date(GLib.Date.new_dmy(1, GLib.DateMonth.JANUARY, 2026))
assert d.get_finger_status() == FPrint.FingerStatusFlags.NONE
p = d.enroll_sync(template, None, enroll_progress, None)
assert d.get_finger_status() == FPrint.FingerStatusFlags.NONE
assert stages[-1] == d.get_nr_enroll_stages()
print("enroll done")

print("listing - device should have 1 print")
stored = d.list_prints_sync()
assert len(stored) == 1
assert stored[0].equal(p)
assert stored[0].get_finger() == FPrint.Finger.LEFT_INDEX
assert stored[0].get_username() == 'test'

print("verifying the same finger")
match, scanned = d.verify_sync(p)
assert match
assert scanned.equal(p)
assert d.get_finger_status() == FPrint.FingerStatusFlags.NONE

print("verifying another finger")
match, scanned = d.verify_sync(p)
assert not match
assert scanned is None

print("identifying")
match, scanned = d.identify_sync([FPrint.Print.deserialize(p.serialize())])
assert match.equal(p)
assert scanned.equal(p)

print("deleting")
d.delete_print_sync(p)

print("deleting again")
try:
    d.delete_print_sync(p)
    assert False
except GLib.Error as error:
    assert error.matches(FPrint.DeviceError.quark(),
                         FPrint.DeviceError.DATA_NOT_FOUND)

print("listing - device should be empty")
assert len(d.list_prints_sync()) == 0

d.close_sync()

del d
del c
