"""
Copyright (c) 2021-, Haibin Wen, sunnypilot, and a number of other contributors.

This file is part of sunnypilot and is licensed under the MIT License.
See the LICENSE.md file in the root directory for more details.
"""
from abc import ABC, abstractmethod

import numpy as np

from opendbc.car import DT_CTRL, structs
from opendbc.car.common.filter_simple import FirstOrderFilter
from opendbc.car.hyundai.values import HyundaiFlags

# openpilot's follow distance, mirrored from selfdrive/controls/lib/longitudinal_mpc_lib/long_mpc.py
# (get_T_FOLLOW, desired_follow_distance). hudControl.leadDistanceBars = personality + 1.
T_FOLLOW_BY_BARS = {1: 1.25, 2: 1.45, 3: 1.75}
STOP_DISTANCE = 6.0
COMFORT_BRAKE = 2.5

# SCC_CONTROL NEW_SIGNAL_15 is the target gap the cluster draws as the bar behind the lead car (route 00000254).
# Stock sends its max, 204.6 m, while SCC is off.
TARGET_GAP_NONE = 204.6
TARGET_GAP_RC = 0.5  # s. Raw jitter on route 254 was 0.56 m RMS; 0.5 s takes it to 0.08 m
# Stock draws the lead car white (SCC_ObjSta 2) once the gap is within about 10 m of its target, grey (1) beyond.
FOLLOW_MARGIN_ON = 10.0
FOLLOW_MARGIN_OFF = 12.0


def desired_follow_distance(v_ego: float, v_lead: float, t_follow: float) -> float:
  return (v_ego ** 2 - v_lead ** 2) / (2 * COMFORT_BRAKE) + t_follow * v_ego + STOP_DISTANCE


class LeadData(ABC):
  def __init__(self, object_gap: int, lead_distance: float, lead_rel_speed: float, lead_visible: bool,
               target_gap: float = TARGET_GAP_NONE, lead_following: bool = False):
    self.object_gap = object_gap
    self.lead_distance = lead_distance
    self.lead_rel_speed = lead_rel_speed
    self.lead_visible = lead_visible
    self.target_gap = target_gap
    self.lead_following = lead_following

  @property
  @abstractmethod
  def object_rel_gap(self) -> int:
    raise NotImplementedError("Subclasses must implement this method")


class CanLeadData(LeadData):
  @property
  def object_rel_gap(self) -> int:
    return 0 if self.lead_distance == 0 else 2 if self.lead_rel_speed < -0.2 else 1


class CanFdLeadData(LeadData):
  @property
  def object_rel_gap(self) -> int:
    return 0 if not self.lead_visible else 2 if self.lead_rel_speed < 0 else 1


def _hysteresis_update(current, new_value, counter, threshold):
  """
  Updates a value based on a hysteresis threshold mechanism. This function
  compares a new value against the current value and uses a counter to detect
  when a transition should occur, avoiding rapid oscillations between states.
  A new value will only be adopted if it differs from the current value and
  the counter reaches the specified threshold.

  :param current: The current value being tracked.
  :param new_value: The potential new value to compare against the current.
  :param counter: The count of consecutive different values encountered.
  :param threshold: The minimum count required before switching to the new value.
  :return: A tuple containing:
           - The updated current value, which is either the original current
             value or the new value if the hysteresis condition was met.
           - The updated counter, reset to 0 if the new value was adopted,
             or incremented by 1 otherwise.
  """
  if new_value == current:
    return current, 0
  counter += 1
  return (new_value, 0) if counter >= threshold else (current, counter)


class LeadDataCarController:
  # Hysteresis parameters
  LEAD_HYSTERESIS_FRAMES: int = 50

  def __init__(self, CP: structs.CarParams):
    self.CP = CP

    self.lead_one = {}
    self.lead_two = {}

    self._lead_on_counter = 0
    self._lead_off_counter = 0
    self.lead_visible = False
    self.gap_counter = 0
    self.object_gap = 0
    self.lead_distance = 0
    self.lead_rel_speed = 0

    self.target_gap = TARGET_GAP_NONE
    self.lead_following = False
    self._target_gap_filter = FirstOrderFilter(TARGET_GAP_NONE, TARGET_GAP_RC, DT_CTRL, initialized=False)

  def _update_object_gap(self, lead_distance: float | None):
    new_gap = 5  # Default gap value if no lead distance is provided
    if lead_distance is None or lead_distance == 0:
      new_gap = 0
    elif lead_distance < 20:
      new_gap = 2
    elif lead_distance < 25:
      new_gap = 3
    elif lead_distance < 30:
      new_gap = 4

    self.object_gap, self.gap_counter = _hysteresis_update(self.object_gap, new_gap, self.gap_counter, self.LEAD_HYSTERESIS_FRAMES)

  def _update_lead_visible_hysteresis(self, raw_lead_visible: bool):
    counter = self._lead_on_counter if raw_lead_visible else self._lead_off_counter
    self.lead_visible, counter = _hysteresis_update(self.lead_visible, raw_lead_visible, counter, self.LEAD_HYSTERESIS_FRAMES)

    if raw_lead_visible:
      self._lead_on_counter = counter
      self._lead_off_counter = 0  # reset opposite counter
    else:
      self._lead_off_counter = counter
      self._lead_on_counter = 0  # reset opposite counter

  def update(self, CC_SP: structs.CarControlSP) -> None:
    self.lead_one = CC_SP.leadOne
    self.lead_two = CC_SP.leadTwo

    self.lead_distance = self.lead_one.dRel
    self.lead_rel_speed = self.lead_one.vRel
    self._update_lead_visible_hysteresis(self.lead_one.status)
    self._update_object_gap(self.lead_distance)

  def update_target_gap(self, v_ego: float, lead_distance_bars: int, enabled: bool) -> None:
    """openpilot's target following distance (the same number its MPC holds to), smoothed for the cluster bar,
    and whether the lead is close enough to that target to count as followed."""
    if not enabled:
      self.target_gap = TARGET_GAP_NONE
      self.lead_following = False
      self._target_gap_filter.initialized = False
      return

    t_follow = T_FOLLOW_BY_BARS.get(lead_distance_bars, T_FOLLOW_BY_BARS[2])
    v_lead = max(v_ego + self.lead_rel_speed, 0.) if self.lead_visible else v_ego
    raw_gap = float(np.clip(desired_follow_distance(v_ego, v_lead, t_follow), 0., TARGET_GAP_NONE))
    self.target_gap = float(self._target_gap_filter.update(raw_gap))  # seeds itself on the first sample

    margin = FOLLOW_MARGIN_OFF if self.lead_following else FOLLOW_MARGIN_ON
    self.lead_following = self.lead_visible and self.lead_distance < self.target_gap + margin

  @property
  def lead_data(self) -> CanLeadData | CanFdLeadData:
    if self.CP.flags & HyundaiFlags.CANFD:
      return CanFdLeadData(self.object_gap, self.lead_distance, self.lead_rel_speed, self.lead_visible,
                           self.target_gap, self.lead_following)

    return CanLeadData(self.object_gap, self.lead_distance, self.lead_rel_speed, self.lead_visible)
