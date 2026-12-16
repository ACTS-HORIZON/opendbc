import unittest
from enum import IntFlag

from opendbc.sunnypilot.car.hyundai.lead_data_ext import LeadDataCarController, CanLeadData, CanFdLeadData, T_FOLLOW_BY_BARS, \
  STOP_DISTANCE, TARGET_GAP_NONE, TARGET_GAP_RC, FOLLOW_MARGIN_ON, FOLLOW_MARGIN_OFF, desired_follow_distance
from opendbc.car import structs
from opendbc.car.hyundai.values import HyundaiFlags


def make_carparams(flags: IntFlag = HyundaiFlags.LEGACY):
  cp = structs.CarParams()
  cp.carFingerprint = "HYUNDAI_SONATA"
  cp.flags = flags.value
  return cp


def make_carcontrolsp(leadDistance=10.0, leadRelSpeed=0.0, leadVisible=True):
  c = structs.CarControlSP()
  c.leadOne.dRel = leadDistance
  c.leadOne.vRel = leadRelSpeed
  c.leadOne.status = leadVisible
  return c


class TestLeadDataCarController(unittest.TestCase):
  def test_update_object_gap(self):
    ctrl = LeadDataCarController(make_carparams())
    # Initial value should be 0
    self.assertEqual(ctrl.object_gap, 0)

    # Set to 15 (should become 2 after hysteresis)
    for _ in range(ctrl.LEAD_HYSTERESIS_FRAMES):
      ctrl._update_object_gap(15)
    self.assertEqual(ctrl.object_gap, 2)

    # Set to 22 (should become 3 after hysteresis)
    for _ in range(ctrl.LEAD_HYSTERESIS_FRAMES):
      ctrl._update_object_gap(22)
    self.assertEqual(ctrl.object_gap, 3)

    # Set to 0 (should become 0 after hysteresis)
    for _ in range(ctrl.LEAD_HYSTERESIS_FRAMES):
      ctrl._update_object_gap(0)
    self.assertEqual(ctrl.object_gap, 0)

  def test_update_lead_visible_hysteresis(self):
    ctrl = LeadDataCarController(make_carparams())
    ctrl._update_lead_visible_hysteresis(True)
    self.assertIsInstance(ctrl.lead_visible, bool)
    ctrl._update_lead_visible_hysteresis(False)
    self.assertIsInstance(ctrl.lead_visible, bool)

  def test_update(self):
    ctrl = LeadDataCarController(make_carparams())
    sp = make_carcontrolsp(leadDistance=25, leadRelSpeed=-0.5, leadVisible=True)
    ctrl.update_lead_data(sp)
    self.assertEqual(ctrl.lead_distance, 25)
    self.assertEqual(ctrl.lead_rel_speed, -0.5)
    self.assertIsInstance(ctrl.lead_visible, bool)

  def test_lead_data_can(self):
    ctrl = LeadDataCarController(make_carparams())
    ctrl.object_gap = 1
    ctrl.lead_distance = 10
    ctrl.lead_rel_speed = -0.3
    ctrl.lead_visible = True
    ld = ctrl.lead_data
    self.assertIsInstance(ld, CanLeadData)
    self.assertEqual(ld.object_rel_gap, 2)

  def test_lead_data_canfd(self):
    ctrl = LeadDataCarController(make_carparams(HyundaiFlags.CANFD))
    ctrl.object_gap = 1
    ctrl.lead_distance = 10
    ctrl.lead_rel_speed = 1.0
    ctrl.lead_visible = True
    ld = ctrl.lead_data
    self.assertIsInstance(ld, CanFdLeadData)
    self.assertEqual(ld.object_rel_gap, 1)

  def test_target_gap_steady_state_matches_mpc(self):
    # lead at our speed: openpilot holds t_follow * v + 6 m, per personality
    for bars, t_follow in T_FOLLOW_BY_BARS.items():
      ctrl = LeadDataCarController(make_carparams(HyundaiFlags.CANFD))
      ctrl.lead_visible = True
      ctrl.lead_rel_speed = 0.
      ctrl.update_target_gap(25., bars, True)
      self.assertAlmostEqual(ctrl.target_gap, t_follow * 25. + STOP_DISTANCE, places=3)

  def test_target_gap_grows_while_closing(self):
    ctrl = LeadDataCarController(make_carparams(HyundaiFlags.CANFD))
    ctrl.lead_visible = True
    ctrl.lead_rel_speed = -2.
    ctrl.update_target_gap(30., 2, True)
    self.assertAlmostEqual(ctrl.target_gap, desired_follow_distance(30., 28., 1.45), places=3)
    self.assertGreater(ctrl.target_gap, 1.45 * 30. + STOP_DISTANCE)

  def test_target_gap_is_smoothed(self):
    ctrl = LeadDataCarController(make_carparams(HyundaiFlags.CANFD))
    ctrl.lead_visible = True
    ctrl.update_target_gap(25., 2, True)
    start = ctrl.target_gap
    ctrl.update_target_gap(25., 3, True)  # personality change steps the raw target by 7.5 m
    self.assertLess(ctrl.target_gap - start, 1.)
    for _ in range(int(5 * TARGET_GAP_RC / 0.01)):
      ctrl.update_target_gap(25., 3, True)
    self.assertAlmostEqual(ctrl.target_gap, 1.75 * 25. + STOP_DISTANCE, delta=0.1)  # 5 time constants

  def test_target_gap_disengaged(self):
    ctrl = LeadDataCarController(make_carparams(HyundaiFlags.CANFD))
    ctrl.lead_visible = True
    ctrl.lead_distance = 30.
    ctrl.update_target_gap(25., 2, True)
    ctrl.update_target_gap(25., 2, False)
    self.assertEqual(ctrl.target_gap, TARGET_GAP_NONE)
    self.assertFalse(ctrl.lead_following)
    # re-engaging starts from the current target, not from 204.6
    ctrl.update_target_gap(25., 2, True)
    self.assertAlmostEqual(ctrl.target_gap, 1.45 * 25. + STOP_DISTANCE, places=3)

  def test_lead_following_hysteresis(self):
    ctrl = LeadDataCarController(make_carparams(HyundaiFlags.CANFD))
    ctrl.lead_visible = True
    target = 1.45 * 25. + STOP_DISTANCE
    ctrl.lead_distance = target + FOLLOW_MARGIN_ON + 1.
    ctrl.update_target_gap(25., 2, True)
    self.assertFalse(ctrl.lead_following)
    ctrl.lead_distance = target + FOLLOW_MARGIN_ON - 1.
    ctrl.update_target_gap(25., 2, True)
    self.assertTrue(ctrl.lead_following)
    ctrl.lead_distance = target + FOLLOW_MARGIN_ON + 1.  # inside the off margin: stays white
    ctrl.update_target_gap(25., 2, True)
    self.assertTrue(ctrl.lead_following)
    ctrl.lead_distance = target + FOLLOW_MARGIN_OFF + 1.
    ctrl.update_target_gap(25., 2, True)
    self.assertFalse(ctrl.lead_following)
    ctrl.lead_visible = False
    ctrl.lead_distance = target
    ctrl.update_target_gap(25., 2, True)
    self.assertFalse(ctrl.lead_following)

  def test_lead_data_canfd_carries_target_gap(self):
    ctrl = LeadDataCarController(make_carparams(HyundaiFlags.CANFD))
    ctrl.lead_visible = True
    ctrl.lead_distance = 40.
    ctrl.update_target_gap(25., 2, True)
    ld = ctrl.lead_data
    self.assertAlmostEqual(ld.target_gap, ctrl.target_gap)
    self.assertTrue(ld.lead_following)
