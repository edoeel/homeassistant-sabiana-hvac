# Copyright (c) 2026 Edoardo Mistretta

"""Binary sensors for Sabiana fancoils.

They show what the unit is doing, as the sun (heating) and snowflake (cooling)
icons of the app: on while the thermostat requests heat or cold, off once the
setpoint is reached.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .climate import SabianaHvacClimateEntity
from .const import DOMAIN

if TYPE_CHECKING:
    from homeassistant.config_entries import ConfigEntry
    from homeassistant.core import HomeAssistant
    from homeassistant.helpers.entity_platform import AddEntitiesCallback

    from .coordinator import SabianaDeviceCoordinator
    from .models import SabianaDevice, SabianaDeviceState


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up the binary sensors of the fancoils."""
    entry_data = hass.data[DOMAIN][entry.entry_id]
    coordinator = entry_data["device_coordinator"]

    entities: list[SabianaActionBinarySensor] = []
    for device in entry_data["devices"]:
        if device.is_rvu:
            continue
        entities.append(SabianaActionBinarySensor(coordinator, device, "heating"))
        if device.state is None or not device.state.is_door_curtain:
            # The Meltemi air curtain does not cool.
            entities.append(SabianaActionBinarySensor(coordinator, device, "cooling"))
    async_add_entities(entities)


class SabianaActionBinarySensor(CoordinatorEntity, BinarySensorEntity):
    """On while the unit is heating or cooling (hvac_action)."""

    _attr_has_entity_name = True

    def __init__(
        self,
        coordinator: SabianaDeviceCoordinator,
        device: SabianaDevice,
        action: str,
    ) -> None:
        """Initialize the sensor.

        Args:
            coordinator: Coordinator holding the device records.
            device: The device record found at setup.
            action: "heating" or "cooling".

        """
        super().__init__(coordinator)
        self._device = device
        self._action = action
        self._attr_unique_id = f"{device.id}_{action}"
        self._attr_name = action.capitalize()
        self._attr_device_class = (
            BinarySensorDeviceClass.HEAT
            if action == "heating"
            else BinarySensorDeviceClass.COLD
        )
        self._attr_device_info = SabianaHvacClimateEntity._build_device_info(device)  # noqa: SLF001

    @property
    def _cloud_device(self) -> SabianaDevice | None:
        if not self.coordinator.data:
            return None
        return self.coordinator.data.get(self._device.id)

    @property
    def _state(self) -> SabianaDeviceState | None:
        device = self._cloud_device
        return device.state if device is not None else None

    @property
    def available(self) -> bool:
        """Return whether the device reports valid data (as the climate entity)."""
        device = self._cloud_device
        return (
            self.coordinator.realtime_connected
            and device is not None
            and device.controllable
        )

    @property
    def is_on(self) -> bool | None:
        """Return whether the unit is doing the action now."""
        state = self._state
        if state is None:
            return None
        return state.hvac_action == self._action
