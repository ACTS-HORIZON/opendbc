import numpy as np
import pytest

from opendbc.car import structs
from opendbc.car.hyundai.interface import CarInterface
from opendbc.car.lateral import FRICTION_THRESHOLD
from opendbc.sunnypilot.car.lateral_ext import get_friction

FRICTION = 0.06
# lateral accel per steering wheel degree for the GV60, from its vehicle model (curvature/deg * v^2)
CURV_PER_DEG_BP = [1.25, 5.0, 9.0, 14.5, 18.0, 27.5, 33.0]
CURV_PER_DEG_V = [3.67e-4, 3.61e-4, 3.45e-4, 2.84e-4, 2.70e-4, 2.45e-4, 2.21e-4]


def lat_accel_per_deg(v):
  return float(np.interp(v, CURV_PER_DEG_BP, CURV_PER_DEG_V)) * v ** 2


def torque_params():
  tp = structs.CarParams.LateralTorqueTuning()
  tp.friction = FRICTION
  return tp


def friction(error, v, a=0.0, deadzone=0.0):
  return CarInterface.friction_gv60(error, deadzone, v, a, lat_accel_per_deg(v), torque_params())


class TestGV60Friction:
  @pytest.mark.parametrize("v", [23.5, 25.0, 31.0, 38.0])
  @pytest.mark.parametrize("a", [-1.0, 0.0, 1.5])
  def test_highway_matches_stock(self, v, a):
    # above ~51 mph nothing changes
    for error in np.linspace(-0.5, 0.5, 41):
      assert friction(error, v, a) == pytest.approx(get_friction(error, 0.0, FRICTION_THRESHOLD, torque_params()), abs=1e-9)

  @pytest.mark.parametrize("v", [0.5, 1.0, 1.9])
  def test_steady_crawl_matches_stock(self, v):
    for error in np.linspace(-0.5, 0.5, 41):
      assert friction(error, v, 0.0) == pytest.approx(get_friction(error, 0.0, FRICTION_THRESHOLD, torque_params()), abs=1e-9)

  def test_launch_gets_breakaway_torque(self):
    # pulling away at 1 m/s with 6.5 deg of steering error: stock gives essentially nothing, speed-aware gives it all
    v, a = 1.0, 1.5
    error = 6.5 * lat_accel_per_deg(v)
    assert abs(get_friction(error, 0.0, FRICTION_THRESHOLD, torque_params())) < 0.002
    assert friction(error, v, a) == pytest.approx(FRICTION * np.interp(v, CarInterface.GV60_FRICTION_BP, CarInterface.GV60_FRICTION_SCALE_V))
    assert friction(-error, v, a) == pytest.approx(-friction(error, v, a))

  def test_mid_speed_saturates_on_wheel_angle(self):
    # 35 mph: full compensation at 1.5 deg of error instead of 3+ deg
    v = 15.6
    full = FRICTION
    assert friction(1.5 * lat_accel_per_deg(v), v) == pytest.approx(full, rel=1e-6)
    assert friction(0.75 * lat_accel_per_deg(v), v) == pytest.approx(full / 2, rel=1e-6)
    assert get_friction(1.5 * lat_accel_per_deg(v), 0.0, FRICTION_THRESHOLD, torque_params()) < 0.6 * full

  def test_bounded_monotonic_and_odd(self):
    for v in np.linspace(0.0, 40.0, 81):
      for a in (-2.0, 0.0, 0.4, 2.0):
        bound = FRICTION * max(CarInterface.GV60_FRICTION_SCALE_V) + 1e-9
        errors = np.linspace(-3.0, 3.0, 121)
        out = np.array([friction(e, v, a) for e in errors])
        assert np.all(np.abs(out) <= bound)
        assert np.all(np.diff(out) >= -1e-12)
        assert out == pytest.approx(-out[::-1], abs=1e-12)
        assert friction(0.0, v, a) == pytest.approx(0.0, abs=1e-12)

  def test_continuous_in_speed_and_accel(self):
    # no steps in the feedforward as speed or acceleration sweep through the blend regions
    for error_deg in (0.5, 2.0, 6.0):
      vs = np.linspace(0.3, 30.0, 2971)
      out = np.array([friction(error_deg * lat_accel_per_deg(v), v, 1.0) for v in vs])
      assert np.max(np.abs(np.diff(out))) < 0.01
      accels = np.linspace(-1.0, 2.0, 301)
      out = np.array([friction(error_deg * lat_accel_per_deg(1.0), 1.0, a) for a in accels])
      assert np.max(np.abs(np.diff(out))) < 0.01

  def test_deadzone(self):
    assert friction(0.05, 10.0, 0.0, deadzone=0.1) == 0.0

  def test_scales_with_tuned_friction(self):
    tp = torque_params()
    tp.friction = 0.03
    v = 5.0
    assert CarInterface.friction_gv60(1.0, 0.0, v, 0.0, lat_accel_per_deg(v), tp) == pytest.approx(friction(1.0, v) / 2)


def loaded(error, v, load, a=0.0, tp=None):
  return CarInterface.friction_gv60(error, 0.0, v, a, lat_accel_per_deg(v), tp or torque_params(), load)


class TestGV60FrictionLoad:
  @pytest.mark.parametrize("v", [1.0, 5.0, 12.0, 16.5, 31.0])
  @pytest.mark.parametrize("load", [0.0, 0.05, -0.085, CarInterface.GV60_FRICTION_LOAD_DEADZONE])
  def test_no_change_without_load(self, v, load):
    # driving straight (only the lateral accel offset loads the steering) nothing changes
    for error in np.linspace(-1.0, 1.0, 81):
      assert loaded(error, v, load) == friction(error, v)

  def test_corner_gets_more_friction(self):
    # 37 mph, steering holding 0.3 of torque: 0.06 -> 0.06 + 0.2 * (0.3 - 0.09)
    v, load = 16.5, 0.3
    expected = FRICTION + CarInterface.GV60_FRICTION_LOAD_GAIN * (load - CarInterface.GV60_FRICTION_LOAD_DEADZONE)
    assert loaded(3.0, v, load) == pytest.approx(expected)
    assert loaded(-3.0, v, -load) == pytest.approx(-expected)
    assert loaded(3.0, v, -load) == pytest.approx(expected)  # load direction does not matter, only its size

  def test_gain_near_zero_error_unchanged(self):
    # the extra friction arrives at larger errors; small-error slope is the same as without load
    for v in (8.0, 12.0, 16.5, 25.0):
      small = 0.2 * lat_accel_per_deg(v)
      assert loaded(small, v, 0.45) == pytest.approx(friction(small, v), rel=1e-9)
      # error for full compensation grows by the same factor as the friction
      scale = loaded(10.0, v, 0.45) / friction(10.0, v)
      full_error = CarInterface.GV60_FRICTION_ANGLE_V[-1] * lat_accel_per_deg(v) if v >= 13.0 else None
      if full_error is not None and full_error < FRICTION_THRESHOLD:
        assert loaded(full_error, v, 0.45) == pytest.approx(friction(10.0, v), rel=1e-6)
        assert loaded(full_error * scale, v, 0.45) == pytest.approx(loaded(10.0, v, 0.45), rel=1e-6)

  def test_capped(self):
    v = 16.5
    assert loaded(10.0, v, 0.95) == pytest.approx(FRICTION + CarInterface.GV60_FRICTION_LOAD_MAX)
    assert loaded(10.0, v, 5.0) == pytest.approx(FRICTION + CarInterface.GV60_FRICTION_LOAD_MAX)

  def test_fades_out_at_low_speed(self):
    lo, hi = CarInterface.GV60_FRICTION_LOAD_SPEED_BP
    for error in (-2.0, 0.3, 2.0):
      assert loaded(error, lo, 0.5) == friction(error, lo)
      assert loaded(error, 2.0, 0.5, a=1.5) == friction(error, 2.0, a=1.5)
    mid = (lo + hi) / 2
    extra_full = CarInterface.GV60_FRICTION_LOAD_GAIN * (0.3 - CarInterface.GV60_FRICTION_LOAD_DEADZONE)
    assert loaded(10.0, mid, 0.3) - friction(10.0, mid) == pytest.approx(
      0.5 * extra_full * np.interp(mid, CarInterface.GV60_FRICTION_BP, CarInterface.GV60_FRICTION_SCALE_V))

  def test_additive_to_tuned_friction(self):
    # the load part does not shrink or grow with the friction slider
    v, load = 16.5, 0.4
    extra = CarInterface.GV60_FRICTION_LOAD_GAIN * (load - CarInterface.GV60_FRICTION_LOAD_DEADZONE)
    for f in (0.03, 0.06, 0.1):
      tp = torque_params()
      tp.friction = f
      assert loaded(10.0, v, load, tp=tp) == pytest.approx(f + extra)
    tp = torque_params()
    tp.friction = 0.0
    assert loaded(10.0, v, load, tp=tp) == 0.0

  def test_bounded_monotonic_odd_and_continuous(self):
    bound = (FRICTION + CarInterface.GV60_FRICTION_LOAD_MAX) * max(CarInterface.GV60_FRICTION_SCALE_V) + 1e-9
    errors = np.linspace(-3.0, 3.0, 121)
    for v in np.linspace(0.0, 40.0, 41):
      for load in (0.0, 0.1, 0.25, 0.6, 1.0):
        out = np.array([loaded(e, v, load) for e in errors])
        assert np.all(np.abs(out) <= bound)
        assert np.all(np.diff(out) >= -1e-12)
        assert out == pytest.approx(-out[::-1], abs=1e-12)
        # more load never means less compensation
        assert np.all(np.abs(out) >= np.abs([friction(e, v) for e in errors]) - 1e-12)
    # no steps as the load or the speed sweeps
    for error_deg in (0.5, 2.0, 6.0):
      loads = np.linspace(0.0, 1.0, 1001)
      out = np.array([loaded(error_deg * lat_accel_per_deg(16.5), 16.5, t) for t in loads])
      assert np.max(np.abs(np.diff(out))) < 0.001
      vs = np.linspace(0.3, 30.0, 2971)
      out = np.array([loaded(error_deg * lat_accel_per_deg(v), v, 0.5, a=1.0) for v in vs])
      assert np.max(np.abs(np.diff(out))) < 0.01
