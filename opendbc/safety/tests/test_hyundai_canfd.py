#!/usr/bin/env python3
from opendbc.testing import parameterized_class
import unittest

from opendbc.car.hyundai.values import HyundaiSafetyFlags
from opendbc.sunnypilot.car.hyundai.values import HyundaiSafetyFlagsSP
from opendbc.car.structs import CarParams
import opendbc.safety.tests.common as common
from opendbc.safety.tests.libsafety import libsafety_py
import opendbc.safety.tests.hyundai_common as hyundai_common

# All combinations of radar/camera-SCC and gas/hybrid/EV cars
ALL_GAS_EV_HYBRID_COMBOS = [
  # Radar SCC
  {"GAS_MSG": ("ACCELERATOR_BRAKE_ALT", "ACCELERATOR_PEDAL_PRESSED"), "SCC_BUS": 0, "EXTRA_SAFETY_PARAM": 0},
  {"GAS_MSG": ("ACCELERATOR", "ACCELERATOR_PEDAL"), "SCC_BUS": 0, "EXTRA_SAFETY_PARAM": HyundaiSafetyFlags.EV_GAS},
  {"GAS_MSG": ("ACCELERATOR_ALT", "ACCELERATOR_PEDAL"), "SCC_BUS": 0, "EXTRA_SAFETY_PARAM": HyundaiSafetyFlags.HYBRID_GAS},
  # Camera SCC
  {"GAS_MSG": ("ACCELERATOR_BRAKE_ALT", "ACCELERATOR_PEDAL_PRESSED"), "SCC_BUS": 2, "EXTRA_SAFETY_PARAM": HyundaiSafetyFlags.CAMERA_SCC},
  {"GAS_MSG": ("ACCELERATOR", "ACCELERATOR_PEDAL"), "SCC_BUS": 2, "EXTRA_SAFETY_PARAM": HyundaiSafetyFlags.EV_GAS | HyundaiSafetyFlags.CAMERA_SCC},
  {"GAS_MSG": ("ACCELERATOR_ALT", "ACCELERATOR_PEDAL"), "SCC_BUS": 2, "EXTRA_SAFETY_PARAM": HyundaiSafetyFlags.HYBRID_GAS | HyundaiSafetyFlags.CAMERA_SCC},
]


class TestHyundaiCanfdBase(hyundai_common.HyundaiButtonBase, common.CarSafetyTest, common.DriverTorqueSteeringSafetyTest, common.SteerRequestCutSafetyTest):

  DBC = "hyundai_canfd_generated"
  SAFETY_MODEL = CarParams.SafetyModel.hyundaiCanfd

  TX_MSGS = [[0x50, 0], [0x1CF, 1], [0x2A4, 0]]
  STANDSTILL_THRESHOLD = 12  # 0.375 kph
  FWD_BLACKLISTED_ADDRS = {2: [0x50, 0x2a4]}

  MAX_RATE_UP = 10
  MAX_RATE_DOWN = 10
  MAX_TORQUE_LOOKUP = [0], [409]

  MAX_RT_DELTA = 325

  DRIVER_TORQUE_ALLOWANCE = 200
  DRIVER_TORQUE_FACTOR = 2

  # Safety around steering req bit
  MIN_VALID_STEERING_FRAMES = 89
  MAX_INVALID_STEERING_FRAMES = 2

  PT_BUS = 0
  SCC_BUS = 2
  STEER_BUS = 0
  STEER_MSG = ""
  GAS_MSG = ("", "")
  BUTTONS_TX_BUS = 1

  def _torque_driver_msg(self, torque):
    values = {"MDPS_StrTqSnsrVal": torque}
    return self.packer.make_can_msg_safety("MDPS", self.PT_BUS, values)

  def _torque_cmd_msg(self, torque, steer_req=1):
    values = {"StrTqReqVal": torque, "ActToiSta": steer_req}
    return self.packer.make_can_msg_safety(self.STEER_MSG, self.STEER_BUS, values)

  def _speed_msg(self, speed):
    values = {f"WHL_Spd{pos}Val": speed * 0.03125 for pos in ("FL", "FR", "RL", "RR")}
    return self.packer.make_can_msg_safety("WHEEL_SPEEDS", self.PT_BUS, values)

  def _user_brake_msg(self, brake):
    values = {"DriverBraking": brake}
    return self.packer.make_can_msg_safety("TCS", self.PT_BUS, values)

  def _user_gas_msg(self, gas):
    values = {self.GAS_MSG[1]: gas}
    return self.packer.make_can_msg_safety(self.GAS_MSG[0], self.PT_BUS, values)

  def _pcm_status_msg(self, enable):
    values = {"ACCMode": 1 if enable else 0}
    return self.packer.make_can_msg_safety("SCC_CONTROL", self.SCC_BUS, values)

  def _button_msg(self, buttons, main_button=0, bus=None):
    if bus is None:
      bus = self.PT_BUS
    values = {
      "CRUISE_BUTTONS": buttons,
      "ADAPTIVE_CRUISE_MAIN_BTN": main_button,
    }
    return self.packer.make_can_msg_safety("CRUISE_BUTTONS", bus, values)

  def _acc_state_msg(self, enable):
    values = {"MainMode_ACC": enable}
    return self.packer.make_can_msg_safety("SCC_CONTROL", self.SCC_BUS, values)

  def test_other_gas_msgs_ignored(self):
    # the gas messages share one RX slot, but only the configured one is parsed
    for msg, sig in (("ACCELERATOR", "ACCELERATOR_PEDAL"), ("ACCELERATOR_ALT", "ACCELERATOR_PEDAL"),
                     ("ACCELERATOR_BRAKE_ALT", "ACCELERATOR_PEDAL_PRESSED")):
      if msg != self.GAS_MSG[0]:
        self._reset_safety_hooks()
        self.assertTrue(self._rx(self.packer.make_can_msg_safety(msg, self.PT_BUS, {sig: 1})))
        self.assertFalse(self.safety.get_gas_pressed_prev())
        if self.GAS_MSG[0] == "ACCELERATOR_BRAKE_ALT":
          self.assertTrue(self._rx(self._user_gas_msg(1)))
          self.assertTrue(self.safety.get_gas_pressed_prev())

  def test_cruise_engaged_prev(self):
    super().test_cruise_engaged_prev()
    # driver override is engaged
    self._rx(self.packer.make_can_msg_safety("SCC_CONTROL", self.SCC_BUS, {"ACCMode": 2}))
    self.assertTrue(self.safety.get_cruise_engaged_prev())

  def _lkas_button_msg(self, enabled):
    values = {"LDA_BTN": enabled}
    return self.packer.make_can_msg_safety("CRUISE_BUTTONS", self.PT_BUS, values)

  def _main_cruise_button_msg(self, enabled):
    return self._button_msg(0, enabled)
class TestHyundaiCanfdLFASteeringBase(TestHyundaiCanfdBase):

  TX_MSGS = [[0x12A, 0], [0x1A0, 1], [0x1CF, 0], [0x1E0, 0], [0x1FA, 0]]
  RELAY_MALFUNCTION_ADDRS = {0: (0x12A, 0x1E0, 0x1FA)}  # LFA, LFAHDA_CLUSTER, FR_CMR_02_100ms
  FWD_BLACKLISTED_ADDRS = {2: [0x12A, 0x1E0, 0x1FA]}

  STEER_MSG = "LFA"
  BUTTONS_TX_BUS = 2
  EXTRA_SAFETY_PARAM: int

  @classmethod
  def setUpClass(cls):
    super().setUpClass()
    if cls.__name__ in ("TestHyundaiCanfdLFASteering", "TestHyundaiCanfdLFASteeringAltButtons"):
      raise unittest.SkipTest

  @property
  def SAFETY_PARAM(self):
    return self.EXTRA_SAFETY_PARAM
@parameterized_class(ALL_GAS_EV_HYBRID_COMBOS)
class TestHyundaiCanfdLFASteering(TestHyundaiCanfdLFASteeringBase):
  pass
class TestHyundaiCanfdLFASteeringAltButtonsBase(TestHyundaiCanfdLFASteeringBase):

  EXTRA_SAFETY_PARAM: int

  @property
  def SAFETY_PARAM(self):
    return HyundaiSafetyFlags.CANFD_ALT_BUTTONS | self.EXTRA_SAFETY_PARAM

  def _button_msg(self, buttons, main_button=0, bus=1):
    values = {
      "CRUISE_BUTTONS": buttons,
      "ADAPTIVE_CRUISE_MAIN_BTN": main_button,
    }
    return self.packer.make_can_msg_safety("CRUISE_BUTTONS_ALT", self.PT_BUS, values)

  def _lkas_button_msg(self, enabled):
    values = {"LDA_BTN": enabled}
    return self.packer.make_can_msg_safety("CRUISE_BUTTONS_ALT", self.PT_BUS, values)

  def _acc_cancel_msg(self, cancel, accel_raw=0, accel_val=0):
    values = {"ACCMode": 4 if cancel else 0, "aReqRaw": accel_raw, "aReqValue": accel_val}
    return self.packer.make_can_msg_safety("SCC_CONTROL", self.PT_BUS, values)

  def test_button_sends(self):
    """
      No button send allowed with alt buttons.
    """
    for enabled in (True, False):
      for btn in range(8):
        self.safety.set_controls_allowed(enabled)
        self.assertFalse(self._tx(self._button_msg(btn)))

  def test_acc_cancel(self):
    # FIXME: the CANFD_ALT_BUTTONS cars are the only ones that use SCC_CONTROL to cancel, why can't we use buttons?
    for enabled in (True, False):
      self.safety.set_controls_allowed(enabled)
      self.assertTrue(self._tx(self._acc_cancel_msg(True)))
      self.assertFalse(self._tx(self._acc_cancel_msg(True, accel_raw=1)))
      self.assertFalse(self._tx(self._acc_cancel_msg(True, accel_val=1)))
      self.assertFalse(self._tx(self._acc_cancel_msg(False)))
@parameterized_class(ALL_GAS_EV_HYBRID_COMBOS)
class TestHyundaiCanfdLFASteeringAltButtons(TestHyundaiCanfdLFASteeringAltButtonsBase):
  pass
class TestHyundaiCanfdLKASteeringEV(TestHyundaiCanfdBase):

  SAFETY_PARAM = HyundaiSafetyFlags.CANFD_LKA_STEER_MSG | HyundaiSafetyFlags.EV_GAS

  TX_MSGS = [[0x50, 0], [0x1CF, 1], [0x2A4, 0]]
  RELAY_MALFUNCTION_ADDRS = {0: (0x50, 0x2a4)}  # LKAS, CAM_0x2A4
  FWD_BLACKLISTED_ADDRS = {2: [0x50, 0x2a4]}

  PT_BUS = 1
  SCC_BUS = 1
  STEER_MSG = "LKAS"
  GAS_MSG = ("ACCELERATOR", "ACCELERATOR_PEDAL")
# TODO: Handle ICE and HEV configurations once we see cars that use the new messages
class TestHyundaiCanfdLKASteeringAltEV(TestHyundaiCanfdBase):

  SAFETY_PARAM = HyundaiSafetyFlags.CANFD_LKA_STEER_MSG | HyundaiSafetyFlags.EV_GAS | HyundaiSafetyFlags.CANFD_LKA_STEER_MSG_ALT

  TX_MSGS = [[0x110, 0], [0x1CF, 1], [0x362, 0]]
  RELAY_MALFUNCTION_ADDRS = {0: (0x110, 0x362)}  # LKAS_ALT, CAM_0x362
  FWD_BLACKLISTED_ADDRS = {2: [0x110, 0x362]}

  PT_BUS = 1
  SCC_BUS = 1
  STEER_MSG = "LKAS_ALT"
  GAS_MSG = ("ACCELERATOR", "ACCELERATOR_PEDAL")
class HyundaiCanfdLKASteeringAltButtonsMixin:
  packer: common.CANPackerSafety
  PT_BUS: int

  def _button_msg(self, buttons, main_button=0, bus=None):
    values = {
      "CRUISE_BUTTONS": buttons,
      "ADAPTIVE_CRUISE_MAIN_BTN": main_button,
    }
    return self.packer.make_can_msg_safety("CRUISE_BUTTONS_ALT", self.PT_BUS if bus is None else bus, values)

  def _lkas_button_msg(self, enabled):
    values = {"LDA_BTN": enabled}
    return self.packer.make_can_msg_safety("CRUISE_BUTTONS_ALT", self.PT_BUS, values)
class TestHyundaiCanfdLKASteeringAltButtonsHybrid(HyundaiCanfdLKASteeringAltButtonsMixin, TestHyundaiCanfdLKASteeringEV):

  SAFETY_PARAM = HyundaiSafetyFlags.CANFD_LKA_STEER_MSG | HyundaiSafetyFlags.HYBRID_GAS | HyundaiSafetyFlags.CANFD_ALT_BUTTONS

  TX_MSGS = [[0x50, 0], [0x1CF, 1], [0x2A4, 0], [0x1AA, 1]]
  GAS_MSG = ("ACCELERATOR_ALT", "ACCELERATOR_PEDAL")
class TestHyundaiCanfdLKASteeringAltAltButtonsHybrid(HyundaiCanfdLKASteeringAltButtonsMixin, TestHyundaiCanfdLKASteeringAltEV):

  SAFETY_PARAM = HyundaiSafetyFlags.CANFD_LKA_STEER_MSG | HyundaiSafetyFlags.HYBRID_GAS | HyundaiSafetyFlags.CANFD_LKA_STEER_MSG_ALT | \
                 HyundaiSafetyFlags.CANFD_ALT_BUTTONS

  TX_MSGS = [[0x110, 0], [0x1CF, 1], [0x362, 0], [0x1AA, 1]]
  GAS_MSG = ("ACCELERATOR_ALT", "ACCELERATOR_PEDAL")
class TestHyundaiCanfdLKASteeringLongEV(hyundai_common.HyundaiLongitudinalBase, TestHyundaiCanfdLKASteeringEV):

  SAFETY_PARAM = HyundaiSafetyFlags.CANFD_LKA_STEER_MSG | HyundaiSafetyFlags.LONG | HyundaiSafetyFlags.EV_GAS

  TX_MSGS = [[0x50, 0], [0x1CF, 1], [0x2A4, 0], [0x51, 0], [0x730, 1], [0x12a, 1], [0x160, 1],
             [0x1e0, 1], [0x1fa, 1], [0x1a0, 1], [0x1ea, 1], [0x200, 1], [0x345, 1], [0x1da, 1]]

  RELAY_MALFUNCTION_ADDRS = {0: (0x50, 0x2a4), 1: (0x1a0,)}  # LKAS, CAM_0x2A4, SCC_CONTROL

  DISABLED_ECU_UDS_MSG = (0x730, 1)

  STEER_MSG = "LFA"
  GAS_MSG = ("ACCELERATOR", "ACCELERATOR_PEDAL")
  STEER_BUS = 1

  def _accel_msg(self, accel, aeb_req=False, aeb_decel=0, accel_value=None):
    values = {
      "aReqRaw": accel,
      "aReqValue": accel if accel_value is None else accel_value,
    }
    return self.packer.make_can_msg_safety("SCC_CONTROL", self.PT_BUS, values)

  def test_accel_signals_checked_independently(self):
    self.safety.set_controls_allowed(True)
    self.assertTrue(self._tx(self._accel_msg(0, accel_value=0)))
    self.assertFalse(self._tx(self._accel_msg(0, accel_value=5.0)))
    self.assertFalse(self._tx(self._accel_msg(5.0, accel_value=0)))

  def _tx_acc_state_msg(self, enable):
    values = {"MainMode_ACC": enable}
    return self.packer.make_can_msg_safety("SCC_CONTROL", self.PT_BUS, values)
# Tests longitudinal for ICE, hybrid, EV cars with LFA steering
class TestHyundaiCanfdLFASteeringLongBase(hyundai_common.HyundaiLongitudinalBase, TestHyundaiCanfdLFASteeringBase):

  DISABLED_ECU_UDS_MSG = (0x7D0, 0)

  @property
  def SAFETY_PARAM(self):
    return HyundaiSafetyFlags.LONG | self.EXTRA_SAFETY_PARAM

  @classmethod
  def setUpClass(cls):
    # Radar SCC disables the radar and sends its own ADRV_0x160. Camera SCC disables no ECU,
    # so the camera's ADRV_0x160 (stock FCA) is forwarded untouched
    cls.camera_scc = bool(getattr(cls, "EXTRA_SAFETY_PARAM", 0) & HyundaiSafetyFlags.CAMERA_SCC)
    adrv_0x160 = () if cls.camera_scc else (0x160,)
    # subclasses that define their own lists (ccNC) keep them; lists set here are marked so they don't count
    own_lists = any("FWD_BLACKLISTED_ADDRS" in c.__dict__ and "_auto_fwd_lists" not in c.__dict__
                    for c in cls.__mro__[:cls.__mro__.index(TestHyundaiCanfdLFASteeringLongBase)])
    if not own_lists:
      cls._auto_fwd_lists = True
      cls.FWD_BLACKLISTED_ADDRS = {2: [0x12a, 0x1e0, 0x1fa, 0x1a0, *adrv_0x160]}
      # LFA, LFAHDA_CLUSTER, FR_CMR_02_100ms, SCC_CONTROL, (radar SCC) ADRV_0x160
      cls.RELAY_MALFUNCTION_ADDRS = {0: (0x12A, 0x1E0, 0x1FA, 0x1a0, *adrv_0x160)}
    super().setUpClass()

  def test_adrv_0x160_fwd(self):
    if self.camera_scc:
      self.assertEqual(0, self.safety.safety_fwd_hook(2, 0x160))
      self.assertFalse(self._tx(common.make_msg(0, 0x160, 16)))
    else:
      self.assertEqual(-1, self.safety.safety_fwd_hook(2, 0x160))
      self.assertTrue(self._tx(common.make_msg(0, 0x160, 16)))

  def _accel_msg(self, accel, aeb_req=False, aeb_decel=0, accel_value=None):
    values = {
      "aReqRaw": accel,
      "aReqValue": accel if accel_value is None else accel_value,
    }
    return self.packer.make_can_msg_safety("SCC_CONTROL", self.PT_BUS, values)

  def _tx_acc_state_msg(self, enable):
    values = {"MainMode_ACC": enable}
    return self.packer.make_can_msg_safety("SCC_CONTROL", self.PT_BUS, values)

  def test_accel_signals_checked_independently(self):
    self.safety.set_controls_allowed(True)
    self.assertTrue(self._tx(self._accel_msg(0, accel_value=0)))
    self.assertFalse(self._tx(self._accel_msg(0, accel_value=5.0)))
    self.assertFalse(self._tx(self._accel_msg(5.0, accel_value=0)))

  def test_tester_present_allowed(self, ecu_disable: bool = True):
    super().test_tester_present_allowed(ecu_disable=not self.EXTRA_SAFETY_PARAM & HyundaiSafetyFlags.CAMERA_SCC)
@parameterized_class(ALL_GAS_EV_HYBRID_COMBOS)
class TestHyundaiCanfdLFASteeringLong(TestHyundaiCanfdLFASteeringLongBase):
  @classmethod
  def setUpClass(cls):
    super().setUpClass()
    if cls.__name__ == "TestHyundaiCanfdLFASteeringLong":
      raise unittest.SkipTest
@parameterized_class(ALL_GAS_EV_HYBRID_COMBOS)
class TestHyundaiCanfdLFASteeringLongAltButtons(TestHyundaiCanfdLFASteeringLongBase, TestHyundaiCanfdLFASteeringAltButtonsBase):
  @classmethod
  def setUpClass(cls):
    super().setUpClass()
    if cls.__name__ == "TestHyundaiCanfdLFASteeringLongAltButtons":
      raise unittest.SkipTest

  @property
  def SAFETY_PARAM(self):
    return HyundaiSafetyFlags.LONG | HyundaiSafetyFlags.CANFD_ALT_BUTTONS | self.EXTRA_SAFETY_PARAM

  def test_acc_cancel(self):
    # Alt buttons does not use SCC_CONTROL to cancel if longitudinal
    pass
class TestHyundaiCanfdLFASteeringPrecond(TestHyundaiCanfdLFASteeringBase):
  """GV60-style camera harness (LFA steering, camera SCC, EV) with battery preconditioning TX enabled."""

  TX_MSGS = TestHyundaiCanfdLFASteeringBase.TX_MSGS + [[0xC7, 0]]
  GAS_MSG = ("ACCELERATOR", "ACCELERATOR_PEDAL")
  SCC_BUS = 2
  EXTRA_SAFETY_PARAM = HyundaiSafetyFlags.EV_GAS | HyundaiSafetyFlags.CAMERA_SCC
  SAFETY_PARAM_SP = HyundaiSafetyFlagsSP.PRECOND

  REQUEST = b"\x00\x00\x00\x40\x03\x00\x00\x00"
  CANCEL = b"\x00\x00\x00\x00\x00\x00\x00\x00"
  IDLE = b"\x00\x00\x00\xe0\x07\x00\x00\x00"

  def setUp(self):
    super().setUp()
    self.safety.set_current_safety_param_sp(self.SAFETY_PARAM_SP)
    self.safety.set_safety_hooks(self.SAFETY_MODEL, self.SAFETY_PARAM)
    self.safety.init_tests()

  def _precond_msg(self, dat, bus=0):
    return libsafety_py.make_CANPacket(0xC7, bus, dat)

  def test_precond_allowed_frames(self):
    for controls_allowed in (True, False):
      self.safety.set_controls_allowed(controls_allowed)
      for dat in (self.REQUEST, self.CANCEL, self.IDLE):
        self.assertTrue(self._tx(self._precond_msg(dat)))
        for bus in (1, 2):
          self.assertFalse(self._tx(self._precond_msg(dat, bus)))

  def test_precond_rejects_other_payloads(self):
    for i in range(8):
      for val in (0x01, 0x40, 0x80, 0xff):
        dat = bytearray(self.REQUEST)
        if dat[i] == val:
          continue
        dat[i] = val
        self.assertFalse(self._tx(self._precond_msg(bytes(dat))), f"byte {i} = {val:#x}")
    # mixed request/idle halves
    self.assertFalse(self._tx(self._precond_msg(b"\x00\x00\x00\x40\x07\x00\x00\x00")))
    self.assertFalse(self._tx(self._precond_msg(b"\x00\x00\x00\xe0\x03\x00\x00\x00")))

  def test_precond_blocked_without_flag(self):
    self.safety.set_current_safety_param_sp(0)
    self.safety.set_safety_hooks(self.SAFETY_MODEL, self.SAFETY_PARAM)
    for dat in (self.REQUEST, self.CANCEL, self.IDLE):
      self.assertFalse(self._tx(self._precond_msg(dat)))


class TestHyundaiCanfdLFASteeringParkProbe(TestHyundaiCanfdLFASteeringPrecond):
  """GV60 test branch: parked-only parking-assist path probe (UDS to the parking ECU, then SPAS1 / SPAS2)."""

  DIAG_ADDRS = list(range(0x780, 0x7C0))
  TX_MSGS = TestHyundaiCanfdLFASteeringPrecond.TX_MSGS + [[0x165, 0], [0x16A, 0]] + \
            [[a, b] for a in DIAG_ADDRS for b in (0, 1)]
  SAFETY_PARAM_SP = HyundaiSafetyFlagsSP.PRECOND | HyundaiSafetyFlagsSP.PARK_PROBE

  UDS_OK = (b"\x02\x10\x03", b"\x02\x10\x01", b"\x03\x28\x83\x01", b"\x02\x3e\x80", b"\x02\x11\x01")

  @staticmethod
  def _spas1_dat(state, angle_deg, b3=0x4B):
    dat = bytearray(24)
    dat[3] = b3
    dat[11] = (state & 7) << 2
    dat[12:14] = int(round(angle_deg * 10)).to_bytes(2, "little", signed=True)
    dat[14] = 0x02
    return dat

  def _spas1(self, state, angle_deg, bus=0):
    return libsafety_py.make_CANPacket(0x165, bus, bytes(self._spas1_dat(state, angle_deg)))

  def _spas2(self, b16=0, bus=0):
    dat = bytearray(32)
    dat[3:8] = b"\x1a\x41\x15\x04\x05"
    dat[14], dat[15], dat[16], dat[20] = 0x02, 0x15, b16, 0x50
    return libsafety_py.make_CANPacket(0x16A, bus, bytes(dat))

  def _uds(self, addr, payload, bus=1):
    return libsafety_py.make_CANPacket(addr, bus, payload.ljust(8, b"\x00"))

  def _set_driver_torque(self, torque):
    for _ in range(6):
      self._rx(self._torque_driver_msg(torque))

  def test_spas1_parked(self):
    self._rx(self._speed_msg(0))
    self._set_driver_torque(0)
    for controls_allowed in (True, False):
      self.safety.set_controls_allowed(controls_allowed)
      for state in (3, 4, 5):
        for angle in (-15.0, -5.0, 0.0, 5.0, 15.0):
          self.assertTrue(self._tx(self._spas1(state, angle)), (state, angle))
      for angle in (-15.1, 15.1, 30.0, -344.9):
        for state in (4, 5, 6, 7):
          self.assertFalse(self._tx(self._spas1(state, angle)), (state, angle))
        self.assertTrue(self._tx(self._spas1(3, angle)))  # ready / idle frames carry no request
      for bus in (1, 2):
        self.assertFalse(self._tx(self._spas1(5, 0.0, bus=bus)))

  def test_spas_blocked_when_moving(self):
    self._set_driver_torque(0)
    self._rx(self._speed_msg(100))
    for state in (3, 5):
      self.assertFalse(self._tx(self._spas1(state, 0.0)))
    self.assertFalse(self._tx(self._spas2()))
    for payload in self.UDS_OK:
      self.assertFalse(self._tx(self._uds(0x7B1, payload)))

  def test_spas1_blocked_hands_on(self):
    self._rx(self._speed_msg(0))
    for torque in (151, -151, 500):
      self._set_driver_torque(torque)
      self.assertFalse(self._tx(self._spas1(5, 5.0)))
      self.assertTrue(self._tx(self._spas1(3, 0.0)))
    self._set_driver_torque(100)
    self.assertTrue(self._tx(self._spas1(5, 5.0)))

  def test_spas2_never_gear(self):
    self._rx(self._speed_msg(0))
    for b16 in (0x00, 0x20, 0x60, 0x80, 0xE0):  # turn signal request only, as the real parking unit sends
      self.assertTrue(self._tx(self._spas2(b16)), hex(b16))
    for b16 in (0x01, 0x04, 0x08, 0x0F, 0x10, 0x11, 0x84, 0x88, 0xFF):  # any gear request (or the unused bit 4)
      self.assertFalse(self._tx(self._spas2(b16)), hex(b16))
    self.assertFalse(self._tx(self._spas2(0, bus=1)))

  def test_uds(self):
    self._rx(self._speed_msg(0))
    for addr in (0x780, 0x7B1, 0x7BF):
      for bus in (0, 1):
        for payload in self.UDS_OK:
          self.assertTrue(self._tx(self._uds(addr, payload, bus)), (hex(addr), bus, payload))
        for payload in (b"\x02\x10\x02", b"\x03\x28\x03\x01", b"\x03\x28\x80\x00", b"\x02\x11\x02",
                        b"\x02\x11\x03", b"\x03\x11\x01\x00", b"\x02\x3e\x00", b"\x03\x22\xf1\x00", b"\x02\x10\x03\x01"):
          self.assertFalse(self._tx(self._uds(addr, payload, bus)), (hex(addr), bus, payload))
      self.assertFalse(self._tx(self._uds(addr, b"\x02\x10\x03", bus=2)))
    for addr in (0x77F, 0x7C0, 0x7C4, 0x7D1, 0x7D4, 0x7DF, 0x7E0):
      self.assertFalse(self._tx(self._uds(addr, b"\x02\x10\x03")), hex(addr))

  def test_blocked_without_flag(self):
    self.safety.set_current_safety_param_sp(HyundaiSafetyFlagsSP.PRECOND)
    self.safety.set_safety_hooks(self.SAFETY_MODEL, self.SAFETY_PARAM)
    self._rx(self._speed_msg(0))
    self.assertFalse(self._tx(self._spas1(3, 0.0)))
    self.assertFalse(self._tx(self._spas2()))
    for payload in self.UDS_OK:
      self.assertFalse(self._tx(self._uds(0x7B1, payload)))


CAMERA_SCC_COMBOS = [c for c in ALL_GAS_EV_HYBRID_COMBOS if c["SCC_BUS"] == 2]


@parameterized_class(CAMERA_SCC_COMBOS)
class TestHyundaiCanfdLFASteeringCCNC(TestHyundaiCanfdLFASteeringBase):

  TX_MSGS = [[0x12A, 0], [0x1E0, 0], [0x1FA, 0], [0x1CF, 2], [0x161, 0], [0x162, 0], [0xEA, 2]]
  RELAY_MALFUNCTION_ADDRS = {0: (0x12A, 0x1E0, 0x1FA, 0x161, 0x162), 2: (0xEA,)}
  FWD_BLACKLISTED_ADDRS = {0: [0xEA], 2: [0x12A, 0x1E0, 0x1FA, 0x161, 0x162]}

  @classmethod
  def setUpClass(cls):
    super().setUpClass()
    if cls.__name__ == "TestHyundaiCanfdLFASteeringCCNC":
      raise unittest.SkipTest

  def setUp(self):
    self._safety_param_sp = HyundaiSafetyFlagsSP.CCNC
    libsafety_py.libsafety.set_current_safety_param_sp(self._safety_param_sp)
    super().setUp()

  def tearDown(self):
    self.safety.set_current_safety_param_sp(0)

  def test_ccnc_tx_msgs(self):
    for msg, bus in (("CCNC_0x161", 0), ("CCNC_0x162", 0), ("MDPS", 2)):
      self.assertTrue(self._tx(self.packer.make_can_msg_safety(msg, bus, {})))


@parameterized_class(CAMERA_SCC_COMBOS)
class TestHyundaiCanfdLFASteeringCCNCLong(TestHyundaiCanfdLFASteeringLongBase, TestHyundaiCanfdLFASteeringCCNC):

  TX_MSGS = [[0x12A, 0], [0x1E0, 0], [0x1FA, 0], [0x1CF, 2], [0x1A0, 0], [0x161, 0], [0x162, 0], [0xEA, 2]]
  RELAY_MALFUNCTION_ADDRS = {0: (0x12A, 0x1E0, 0x1FA, 0x1A0, 0x161, 0x162), 2: (0x1CF, 0xEA)}
  FWD_BLACKLISTED_ADDRS = {0: [0x1CF, 0xEA], 2: [0x12A, 0x1E0, 0x1FA, 0x1A0, 0x161, 0x162]}

  @classmethod
  def setUpClass(cls):
    super().setUpClass()
    if cls.__name__ == "TestHyundaiCanfdLFASteeringCCNCLong":
      raise unittest.SkipTest

  def test_button_sends(self):
    for btn in range(8):
      for main_btn in (0, 1):
        self.assertTrue(self._tx(self._button_msg(btn, main_button=main_btn, bus=self.BUTTONS_TX_BUS)))


RADAR_SCC_COMBOS = [c for c in ALL_GAS_EV_HYBRID_COMBOS if c["SCC_BUS"] == 0]


@parameterized_class(RADAR_SCC_COMBOS)
class TestHyundaiCanfdLFASteeringCCNCRadarLong(TestHyundaiCanfdLFASteeringLongBase):

  @classmethod
  def setUpClass(cls):
    super().setUpClass()
    if cls.__name__ == "TestHyundaiCanfdLFASteeringCCNCRadarLong":
      raise unittest.SkipTest

  def setUp(self):
    self._safety_param_sp = HyundaiSafetyFlagsSP.CCNC
    libsafety_py.libsafety.set_current_safety_param_sp(self._safety_param_sp)
    super().setUp()

  def tearDown(self):
    self.safety.set_current_safety_param_sp(0)

if __name__ == "__main__":
  unittest.main()
