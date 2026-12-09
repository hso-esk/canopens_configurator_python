"""CAN frame format: CANopen identifiers stay 11-bit, control plane is 29-bit."""
from types import SimpleNamespace

from spsec_configurator.core.can_interface import channel_send_appdata
from spsec_configurator.core.messages import AppData


class _Bus:
    def __init__(self):
        self.sent = []

    def send(self, frame):
        self.sent.append(frame)


def _send(address):
    bus = _Bus()
    assert channel_send_appdata(SimpleNamespace(bus=bus), AppData(address, b"\x01\x02")) == 0
    return bus.sent[0]


def test_data_plane_ids_are_standard_frames():
    for address in (0x181, 0x1F8, 0x1F9, 0x7FF):
        frame = _send(address)
        assert frame.arbitration_id == address
        assert not frame.is_extended_id


def test_control_plane_ids_are_extended_frames():
    for address in (0x800, 0x1EFF0000 | 0x78, 0x1E000000 | 0x05):
        frame = _send(address)
        assert frame.arbitration_id == address
        assert frame.is_extended_id
