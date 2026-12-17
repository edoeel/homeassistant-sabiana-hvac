# Copyright (c) 2026 Edoardo Mistretta

"""Tests for the Sabiana HVAC binary sensors."""

from unittest.mock import Mock

import pytest

from custom_components.sabiana_hvac import api
from custom_components.sabiana_hvac.binary_sensor import (
    SabianaActionBinarySensor,
    async_setup_entry,
)
from custom_components.sabiana_hvac.const import DOMAIN

from .frames import FLAGS_ON, build_frame
from .test_climate import FRAME_500D_HEATING, _cloud_device

FRAME_IDLE = build_frame(model="500D", mode=1, fan=4, flags=FLAGS_ON, t1=292)


def _coordinator(raw: str = FRAME_500D_HEATING) -> Mock:
    coordinator = Mock()
    coordinator.data = {"device1": _cloud_device(lastData=raw)}
    coordinator.realtime_connected = True
    return coordinator


def test_heating_on_with_thermostat_request() -> None:
    """The sun of the app: on while the thermostat requests heat."""
    coordinator = _coordinator()
    device = coordinator.data["device1"]
    heating = SabianaActionBinarySensor(coordinator, device, "heating")
    cooling = SabianaActionBinarySensor(coordinator, device, "cooling")
    assert heating.is_on is True
    assert cooling.is_on is False
    assert heating.unique_id == "device1_heating"
    assert heating.available


def test_heating_off_when_setpoint_reached() -> None:
    """No thermostat request: both sensors are off."""
    coordinator = _coordinator(FRAME_IDLE)
    device = coordinator.data["device1"]
    assert SabianaActionBinarySensor(coordinator, device, "heating").is_on is False


def test_unavailable_when_realtime_down() -> None:
    """Same availability rule as the climate entity."""
    coordinator = _coordinator()
    coordinator.realtime_connected = False
    sensor = SabianaActionBinarySensor(
        coordinator, coordinator.data["device1"], "heating"
    )
    assert not sensor.available


@pytest.mark.asyncio
async def test_setup_skips_rvu() -> None:
    """RVU units get no sensors."""
    coordinator = _coordinator()
    rvu = api.SabianaDevice(id="rvu1", name="RVU", model_type="rvu")
    hass = Mock()
    hass.data = {
        DOMAIN: {
            "e": {
                "device_coordinator": coordinator,
                "devices": [coordinator.data["device1"], rvu],
            }
        }
    }
    add = Mock()
    await async_setup_entry(hass, Mock(entry_id="e"), add)
    assert [e.unique_id for e in add.call_args.args[0]] == [
        "device1_heating",
        "device1_cooling",
    ]
