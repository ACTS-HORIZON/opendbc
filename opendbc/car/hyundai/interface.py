from opendbc.car import Bus, get_safety_config, structs, uds
from opendbc.car.hyundai.hyundaicanfd import CanBus
from opendbc.car.hyundai.values import HyundaiFlags, CAR, DBC, HyundaiSafetyFlags
from opendbc.car.hyundai.radar_interface import RADAR_START_ADDR
from opendbc.car.interfaces import CarInterfaceBase
from opendbc.car.lateral import FRICTION_THRESHOLD, apply_center_deadzone
from opendbc.car.disable_ecu import disable_ecu
from opendbc.car.hyundai.carcontroller import CarController
from opendbc.car.hyundai.carstate import CarState
from opendbc.car.hyundai.radar_interface import RadarInterface

from opendbc.sunnypilot.car.hyundai.escc import ESCC_MSG
from opendbc.sunnypilot.car.hyundai.longitudinal.helpers import get_longitudinal_tune
from opendbc.sunnypilot.car.hyundai.values import HyundaiFlagsSP, HyundaiSafetyFlagsSP

import numpy as np
from opendbc.sunnypilot.car.interfaces import LatControlInputs

ButtonType = structs.CarState.ButtonEvent.Type
Ecu = structs.CarParams.Ecu

# Cancel button can sometimes be ACC pause/resume button, main button can also enable on some cars
ENABLE_BUTTONS = (ButtonType.accelCruise, ButtonType.decelCruise, ButtonType.cancel, ButtonType.mainCruise)


class CarInterface(CarInterfaceBase):
  CarState = CarState
  CarController = CarController
  RadarInterface = RadarInterface

  DRIVABLE_GEARS = (structs.CarState.GearShifter.sport, structs.CarState.GearShifter.manumatic)

  # GV60: measured open-loop, joystick route 0000003c, 2026-08
  GV60_LAF_BP = [5.0, 9.0, 13.0, 17.0, 30.0]   # m/s
  GV60_LAF_V  = [2.70, 3.30, 3.30, 3.60, 3.80]

  @staticmethod
  def torque_from_lateral_accel_gv60(latcontrol_inputs, torque_params, gravity_adjusted):
    laf = float(np.interp(latcontrol_inputs.vego, CarInterface.GV60_LAF_BP, CarInterface.GV60_LAF_V))
    lat_accel = latcontrol_inputs.lateral_acceleration
    if gravity_adjusted:
      lat_accel -= torque_params.latAccelOffset
    return lat_accel / laf

  def torque_from_lateral_accel_in_torque_space(self):
    if self.CP.carFingerprint == CAR.GENESIS_GV60_EV_1ST_GEN:
      return self.torque_from_lateral_accel_gv60
    return self.torque_from_lateral_accel_linear_in_torque_space

  # GV60: speed-aware steering friction compensation.
  # Measured from 10 h of engaged rlogs (2026-11-07..12-02): the torque band the wheel sits in without moving
  # (Coulomb half-width, in steer-torque units) is ~0.10 below 25 mph, ~0.045 at 25-60 mph and ~0.035 on the
  # highway, and pulling away from a stop it takes 0.2-0.3. The stock scheme uses one friction number and only
  # applies all of it once the lateral accel error reaches FRICTION_THRESHOLD (0.2 m/s^2). In steering wheel
  # degrees that is 1 deg at 70 mph, 3.3 deg at 33 mph and over 100 deg at walking pace, so the compensation
  # that makes highway tracking tight is absent at low speed: the wheel sticks, the error builds, then it
  # breaks free and jumps (the drift toward the left line on launches, the 25-45 mph wobble).
  # Here the friction level follows the measurement (kept under it, since over-compensating is what causes
  # oscillation) and the error needed for full compensation is defined in steering wheel degrees.
  # Above ~51 mph both tables resolve to exactly the stock behaviour.
  GV60_FRICTION_BP = [0.0, 2.0, 4.0, 6.0, 11.0, 14.0]          # m/s
  GV60_FRICTION_SCALE_V = [2.3, 1.8, 1.4, 1.15, 1.15, 1.0]      # x torque_params.friction (0.06 tuned => 0.14 .. 0.06)
  GV60_FRICTION_ANGLE_BP = [0.0, 1.5, 3.0, 6.0, 10.0, 13.0]     # m/s
  GV60_FRICTION_ANGLE_V = [8.0, 5.0, 3.0, 2.5, 2.0, 1.5]        # steering wheel deg of error for full compensation
  # Below walking-to-jogging pace the scheme is only used while pulling away. Holding a steady crawl the
  # steering has very little damping and the closed-loop simulation loses margin there, so that case keeps
  # the stock behaviour.
  GV60_FRICTION_FULL_SPEED_BP = [2.0, 3.0]                      # m/s, blend in regardless of acceleration
  GV60_FRICTION_LAUNCH_ACCEL_BP = [0.2, 0.6]                    # m/s^2, blend in when accelerating from low speed
  # Steering friction also grows with how hard the steering is loaded: route logs show the torque needed to move the
  # wheel rising from ~0.045 near zero steering torque to ~0.09 at 0.2 and ~0.12-0.15 at 0.3-0.45 of torque, at every
  # speed from 15 to 80 mph. With flat compensation the wheel sticks for ~0.7 s when a corner starts to unwind and then
  # lets go in a burst. The extra below is about 60% of the measured rise. The error needed for full compensation grows
  # by the same factor, so the gain around zero error (and with it straight-line behaviour) is unchanged.
  GV60_FRICTION_LOAD_GAIN = 0.2                                 # extra friction per unit of steering load torque
  GV60_FRICTION_LOAD_DEADZONE = 0.10                            # load torque below which friction is flat (straight-line torque stays under it)
  GV60_FRICTION_LOAD_MAX = 0.08                                 # most extra friction, torque units
  GV60_FRICTION_LOAD_SPEED_BP = [4.0, 7.0]                      # m/s, fade in (no cornering-load data below ~10 mph)

  @staticmethod
  def friction_gv60(friction_input: float, lateral_accel_deadzone: float, v_ego: float, a_ego: float,
                    lat_accel_per_steer_deg: float, torque_params: structs.CarParams.LateralTorqueTuning,
                    load_torque: float = 0.0) -> float:
    CI = CarInterface
    friction_input = apply_center_deadzone(friction_input, lateral_accel_deadzone)

    # load_torque: feedforward steering torque holding the current lateral accel (0 = load compensation off)
    load_scale = 1.0
    if torque_params.friction > 1e-3:
      extra = float(np.clip(CI.GV60_FRICTION_LOAD_GAIN * (abs(load_torque) - CI.GV60_FRICTION_LOAD_DEADZONE), 0.0, CI.GV60_FRICTION_LOAD_MAX))
      extra *= float(np.interp(v_ego, CI.GV60_FRICTION_LOAD_SPEED_BP, [0.0, 1.0]))
      load_scale = 1.0 + extra / torque_params.friction
    return load_scale * CI._friction_gv60_unloaded(friction_input / load_scale, v_ego, a_ego, lat_accel_per_steer_deg, torque_params)

  @staticmethod
  def _friction_gv60_unloaded(friction_input: float, v_ego: float, a_ego: float, lat_accel_per_steer_deg: float,
                              torque_params: structs.CarParams.LateralTorqueTuning) -> float:
    CI = CarInterface
    stock = float(np.interp(friction_input, [-FRICTION_THRESHOLD, FRICTION_THRESHOLD],
                            [-torque_params.friction, torque_params.friction]))

    weight = max(float(np.interp(v_ego, CI.GV60_FRICTION_FULL_SPEED_BP, [0.0, 1.0])),
                 float(np.interp(a_ego, CI.GV60_FRICTION_LAUNCH_ACCEL_BP, [0.0, 1.0])))
    if weight <= 0.0:
      return stock

    friction = torque_params.friction * float(np.interp(v_ego, CI.GV60_FRICTION_BP, CI.GV60_FRICTION_SCALE_V))
    angle_threshold = float(np.interp(v_ego, CI.GV60_FRICTION_ANGLE_BP, CI.GV60_FRICTION_ANGLE_V))
    threshold = float(np.clip(angle_threshold * lat_accel_per_steer_deg, 1e-4, FRICTION_THRESHOLD))
    speed_aware = float(np.interp(friction_input, [-threshold, threshold], [-friction, friction]))
    return (1.0 - weight) * stock + weight * speed_aware

  def friction_in_torque_space(self):
    if self.CP.carFingerprint == CAR.GENESIS_GV60_EV_1ST_GEN:
      return self.friction_gv60
    return None

  @staticmethod
  def _get_params(ret: structs.CarParams, candidate, fingerprint, car_fw, alpha_long, is_release, docs) -> structs.CarParams:
    ret.brand = "hyundai"

    if ret.flags & HyundaiFlags.CANFD:
      # Shared configuration for CAN-FD cars

      # "LKA steering" if LKAS or LKAS_ALT messages are seen coming from the camera.
      # Generally means our LKAS message is forwarded to another ECU (commonly ADAS ECU)
      # that finally retransmits our steering command in LFA or LFA_ALT to the MDPS.
      # "LFA steering" if camera directly sends LFA to the MDPS
      cam_can = CanBus(None, fingerprint).CAM
      lka_steering = 0x50 in fingerprint[cam_can] or 0x110 in fingerprint[cam_can]
      CAN = CanBus(None, fingerprint, lka_steering)

      ret.alphaLongitudinalAvailable = not (ret.flags & HyundaiFlags.CANFD_NO_RADAR_DISABLE)
      if lka_steering and Ecu.adas not in [fw.ecu for fw in car_fw]:
        # this needs to be figured out for cars without an ADAS ECU
        ret.alphaLongitudinalAvailable = False

      if 0x1ba in fingerprint[CAN.ECAN]:
        ret.flags |= HyundaiFlags.HAS_BSM.value

      # Check if the car is hybrid. Only HEV/PHEV cars have 0xFA on E-CAN.
      if 0xFA in fingerprint[CAN.ECAN]:
        ret.flags |= HyundaiFlags.HYBRID.value

      if lka_steering:
        # detect LKA steering
        ret.flags |= HyundaiFlags.CANFD_LKA_STEER_MSG.value
        if 0x110 in fingerprint[CAN.CAM]:
          ret.flags |= HyundaiFlags.CANFD_LKA_STEER_MSG_ALT.value
      else:
        # no LKA steering
        if 0x1cf not in fingerprint[CAN.ECAN]:
          ret.flags |= HyundaiFlags.CANFD_ALT_BUTTONS.value
        if not ret.flags & HyundaiFlags.CANFD_RADAR_SCC:
          ret.flags |= HyundaiFlags.CANFD_CAMERA_SCC.value

      # Some LKA steering cars have alternative messages for gear checks
      # ICE cars do not have 0x130; GEARS message on 0x40 or 0x70 instead
      if 0x130 not in fingerprint[CAN.ECAN]:
        if 0x40 not in fingerprint[CAN.ECAN]:
          ret.flags |= HyundaiFlags.CANFD_ALT_GEARS_2.value
        else:
          ret.flags |= HyundaiFlags.CANFD_ALT_GEARS.value

      cfgs = [get_safety_config(structs.CarParams.SafetyModel.hyundaiCanfd), ]
      if CAN.ECAN >= 4:
        cfgs.insert(0, get_safety_config(structs.CarParams.SafetyModel.noOutput))
      ret.safetyConfigs = cfgs

      if ret.flags & HyundaiFlags.CANFD_LKA_STEER_MSG:
        ret.safetyConfigs[-1].safetyParam |= HyundaiSafetyFlags.CANFD_LKA_STEER_MSG.value
        if ret.flags & HyundaiFlags.CANFD_LKA_STEER_MSG_ALT:
          ret.safetyConfigs[-1].safetyParam |= HyundaiSafetyFlags.CANFD_LKA_STEER_MSG_ALT.value
      if ret.flags & HyundaiFlags.CANFD_ALT_BUTTONS:
        ret.safetyConfigs[-1].safetyParam |= HyundaiSafetyFlags.CANFD_ALT_BUTTONS.value
      if ret.flags & HyundaiFlags.CANFD_CAMERA_SCC:
        ret.safetyConfigs[-1].safetyParam |= HyundaiSafetyFlags.CAMERA_SCC.value

    else:
      # Shared configuration for non CAN-FD cars
      ret.alphaLongitudinalAvailable = not (ret.flags & (HyundaiFlags.LEGACY | HyundaiFlags.UNSUPPORTED_LONGITUDINAL))
      if 0x58b in fingerprint[0]:
        ret.flags |= HyundaiFlags.HAS_BSM.value

      # Send LFA message on cars with HDA
      if 0x485 in fingerprint[2]:
        ret.flags |= HyundaiFlags.SEND_LFA.value

      # These cars use the FCA11 message for the AEB and FCW signals, all others use SCC12
      if 0x38d in fingerprint[0] or 0x38d in fingerprint[2]:
        ret.flags |= HyundaiFlags.USE_FCA.value

      if ret.flags & HyundaiFlags.LEGACY:
        # these cars require a special panda safety mode due to missing counters and checksums in the messages
        ret.safetyConfigs = [get_safety_config(structs.CarParams.SafetyModel.hyundaiLegacy)]
      else:
        ret.safetyConfigs = [get_safety_config(structs.CarParams.SafetyModel.hyundai, 0)]

      if ret.flags & HyundaiFlags.CAMERA_SCC:
        ret.safetyConfigs[0].safetyParam |= HyundaiSafetyFlags.CAMERA_SCC.value

      # These cars have the LFA button on the steering wheel
      if 0x391 in fingerprint[0]:
        ret.flags |= HyundaiFlags.HAS_LDA_BUTTON.value

    # Common lateral control setup

    ret.centerToFront = ret.wheelbase * 0.4
    ret.steerActuatorDelay = 0.15
    ret.steerLimitTimer = 0.4
    CarInterfaceBase.configure_torque_tune(candidate, ret.lateralTuning)

    if ret.flags & HyundaiFlags.ALT_LIMITS:
      ret.safetyConfigs[-1].safetyParam |= HyundaiSafetyFlags.ALT_LIMITS.value

    if ret.flags & HyundaiFlags.ALT_LIMITS_2:
      ret.safetyConfigs[-1].safetyParam |= HyundaiSafetyFlags.ALT_LIMITS_2.value

      # see https://github.com/commaai/opendbc/pull/1137/
      ret.dashcamOnly = True

    # Common longitudinal control setup

    ret.radarUnavailable = RADAR_START_ADDR not in fingerprint[1] or Bus.radar not in DBC[ret.carFingerprint]
    ret.openpilotLongitudinalControl = alpha_long and ret.alphaLongitudinalAvailable
    ret.pcmCruise = not ret.openpilotLongitudinalControl
    ret.longitudinalActuatorDelay = 0.5

    if ret.openpilotLongitudinalControl:
      ret.safetyConfigs[-1].safetyParam |= HyundaiSafetyFlags.LONG.value
    if ret.flags & HyundaiFlags.HYBRID:
      ret.safetyConfigs[-1].safetyParam |= HyundaiSafetyFlags.HYBRID_GAS.value
    elif ret.flags & HyundaiFlags.EV:
      ret.safetyConfigs[-1].safetyParam |= HyundaiSafetyFlags.EV_GAS.value
    elif ret.flags & HyundaiFlags.FCEV:
      ret.safetyConfigs[-1].safetyParam |= HyundaiSafetyFlags.FCEV_GAS.value

    # Car specific configuration overrides

    if candidate == CAR.KIA_OPTIMA_G4_FL:
      ret.steerActuatorDelay = 0.2

    # Dashcam cars are missing a test route, or otherwise need validation
    # TODO: Optima Hybrid 2017 uses a different SCC12 checksum
    if candidate in (CAR.KIA_OPTIMA_H,):
      ret.dashcamOnly = True

    return ret

  @staticmethod
  def _get_params_sp(stock_cp: structs.CarParams, ret: structs.CarParamsSP, candidate, fingerprint: dict[int, dict[int, int]],
                     car_fw: list[structs.CarParams.CarFw], alpha_long: bool, is_release_sp: bool, docs: bool) -> structs.CarParamsSP:
    # identical logic used in _get_params
    # "LKA steering" if LKAS or LKAS_ALT messages are seen coming from the camera.
    # Generally means our LKAS message is forwarded to another ECU (commonly ADAS ECU)
    # that finally retransmits our steering command in LFA or LFA_ALT to the MDPS.
    # "LFA steering" if camera directly sends LFA to the MDPS
    cam_can = CanBus(None, fingerprint).CAM
    lka_steering = 0x50 in fingerprint[cam_can] or 0x110 in fingerprint[cam_can]
    CAN = CanBus(None, fingerprint, lka_steering)

    if not stock_cp.flags & HyundaiFlags.CANFD:
      # TODO-SP: add route with ESCC message for process replay
      if ESCC_MSG in fingerprint[0]:
        ret.flags |= HyundaiFlagsSP.ENHANCED_SCC.value

    if ret.flags & HyundaiFlagsSP.ENHANCED_SCC:
      ret.safetyParam |= HyundaiSafetyFlagsSP.ESCC
      stock_cp.radarUnavailable = False

    if stock_cp.flags & HyundaiFlags.HAS_LDA_BUTTON:
      ret.safetyParam |= HyundaiSafetyFlagsSP.HAS_LDA_BUTTON

    if stock_cp.flags & (HyundaiFlags.CANFD_CAMERA_SCC | HyundaiFlags.CAMERA_SCC):
      stock_cp.radarUnavailable = False

    if stock_cp.flags & HyundaiFlags.ALT_LIMITS_2:
      stock_cp.dashcamOnly = False

    if stock_cp.flags & HyundaiFlags.CANFD:
      if 0x1fa in fingerprint[CAN.ECAN]:
        ret.flags |= HyundaiFlagsSP.SPEED_LIMIT_AVAILABLE.value

      if any(0x161 in fingerprint[b] and 0x162 in fingerprint[b] for b in (CAN.ECAN, CAN.CAM)):
        ret.flags |= HyundaiFlagsSP.CCNC.value
    else:
      # Detect smartMDPS, which bypasses EPS low-speed lockout, allowing sunnypilot to send steering commands down to 0
      if 0x2AA in fingerprint[0]:
        stock_cp.minSteerSpeed = 0.0
        stock_cp.flags &= ~HyundaiFlags.MIN_STEER_32_MPH.value

      if 0x544 in fingerprint[0]:
        ret.flags |= HyundaiFlagsSP.SPEED_LIMIT_AVAILABLE.value

      if 0x53E in fingerprint[2]:
        ret.flags |= HyundaiFlagsSP.HAS_LKAS12.value

    if ret.flags & HyundaiFlagsSP.CCNC and not lka_steering:
      ret.safetyParam |= HyundaiSafetyFlagsSP.CCNC

      # the front radar of ccNC cars without HDA II is on a private bus with the camera, which sends SCC
      if stock_cp.flags & HyundaiFlags.CANFD_RADAR_SCC:
        stock_cp.flags = (stock_cp.flags & ~HyundaiFlags.CANFD_RADAR_SCC.value) | HyundaiFlags.CANFD_CAMERA_SCC.value
        stock_cp.safetyConfigs[-1].safetyParam |= HyundaiSafetyFlags.CAMERA_SCC.value
        stock_cp.radarUnavailable = False

    if ret.flags & HyundaiFlagsSP.CCNC and lka_steering:
      # this needs to be figured out for ccNC cars with an ADAS Driving ECU
      stock_cp.alphaLongitudinalAvailable = False
      stock_cp.openpilotLongitudinalControl = False
      stock_cp.pcmCruise = True
      stock_cp.safetyConfigs[-1].safetyParam &= ~HyundaiSafetyFlags.LONG.value

      if 0x1cf not in fingerprint[CAN.ECAN]:
        stock_cp.flags |= HyundaiFlags.CANFD_ALT_BUTTONS.value
        stock_cp.safetyConfigs[-1].safetyParam |= HyundaiSafetyFlags.CANFD_ALT_BUTTONS.value

    if ret.flags & HyundaiFlagsSP.NON_SCC:
      stock_cp.alphaLongitudinalAvailable = False
      stock_cp.openpilotLongitudinalControl = False
      stock_cp.pcmCruise = True
      ret.safetyParam |= HyundaiSafetyFlagsSP.NON_SCC

    # untested non-SCC platforms, need user validations
    if stock_cp.carFingerprint in (CAR.HYUNDAI_BAYON_1ST_GEN_NON_SCC, CAR.KIA_FORTE_2021_NON_SCC,
                                   CAR.KIA_SELTOS_2023_NON_SCC, CAR.GENESIS_G70_2021_NON_SCC):
      stock_cp.dashcamOnly = True

    ret.intelligentCruiseButtonManagementAvailable = not (stock_cp.flags & HyundaiFlags.CANFD_ALT_BUTTONS)

    # horizonpilot: allow battery preconditioning requests (0xC7) on the GV60 camera harness, where E-CAN is bus 0.
    # The request is only sent on explicit user command; panda limits it to the known request/cancel/idle frames.
    if stock_cp.carFingerprint == CAR.GENESIS_GV60_EV_1ST_GEN and stock_cp.flags & HyundaiFlags.CANFD and \
       not lka_steering and CAN.ECAN == 0:
      ret.safetyParam |= HyundaiSafetyFlagsSP.PRECOND
      # horizonpilot test branch: parked-only parking-assist path probe (UDS to the parking ECU, then 0x165 / 0x16A).
      # Sent only on explicit command; panda allows it only at standstill, a steering request only hands off with
      # |angle| <= 15 deg, and never a gear or turn signal request.
      ret.safetyParam |= HyundaiSafetyFlagsSP.PARK_PROBE

    return ret

  @staticmethod
  def _get_longitudinal_tuning_sp(stock_cp: structs.CarParams, ret: structs.CarParamsSP) -> structs.CarParamsSP:
    if ret.flags & (HyundaiFlagsSP.LONG_TUNING_DYNAMIC | HyundaiFlagsSP.LONG_TUNING_PREDICTIVE):
      get_longitudinal_tune(stock_cp)

    return ret

  @staticmethod
  def init(CP, CP_SP, can_recv, can_send, communication_control=None):
    # 0x80 silences response
    if communication_control is None:
      communication_control = bytes([uds.SERVICE_TYPE.COMMUNICATION_CONTROL, 0x80 | uds.CONTROL_TYPE.DISABLE_RX_DISABLE_TX, uds.MESSAGE_TYPE.NORMAL])

    if CP.openpilotLongitudinalControl and not ((CP.flags & (HyundaiFlags.CANFD_CAMERA_SCC | HyundaiFlags.CAMERA_SCC)) or
                                                (CP_SP.flags & HyundaiFlagsSP.ENHANCED_SCC)):
      addr, bus = 0x7d0, CanBus(CP).ECAN if CP.flags & HyundaiFlags.CANFD else 0
      if CP.flags & HyundaiFlags.CANFD_LKA_STEER_MSG.value:
        addr, bus = 0x730, CanBus(CP).ECAN
      disable_ecu(can_recv, can_send, bus=bus, addr=addr, com_cont_req=communication_control)

    # for blinkers
    if CP.flags & HyundaiFlags.CANFD_ENABLE_BLINKERS:
      disable_ecu(can_recv, can_send, bus=CanBus(CP).ECAN, addr=0x7B1, com_cont_req=communication_control)

  @staticmethod
  def deinit(CP, can_recv, can_send):
    communication_control = bytes([uds.SERVICE_TYPE.COMMUNICATION_CONTROL, 0x80 | uds.CONTROL_TYPE.ENABLE_RX_ENABLE_TX, uds.MESSAGE_TYPE.NORMAL])
    CarInterface.init(CP, can_recv, can_send, communication_control)
