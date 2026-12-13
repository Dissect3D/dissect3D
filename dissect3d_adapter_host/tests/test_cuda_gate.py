import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from dissect3d_adapter_host import gate


DEVICE_UUID = UUID("0a1b2c3d-0000-1111-2222-333344445555")
GRANTED_DEVICE = f"GPU-{DEVICE_UUID}"


def cuda_driver(visible_count):
    driver = Mock(spec=["cuInit", "cuDeviceGetCount", "cuDeviceGet", "cuDeviceGetUuid_v2"])
    driver.cuInit.return_value = 0

    def count_devices(count):
        count._obj.value = visible_count
        return 0

    def get_device(device, ordinal):
        device._obj.value = ordinal
        return 0

    def read_uuid(raw, device):
        raw[:] = DEVICE_UUID.bytes
        return 0

    driver.cuDeviceGetCount.side_effect = count_devices
    driver.cuDeviceGet.side_effect = get_device
    driver.cuDeviceGetUuid_v2.side_effect = read_uuid
    return driver


class CudaGateTests(unittest.TestCase):
    def test_accepts_one_visible_device_matching_the_grant(self):
        driver = cuda_driver(1)
        with patch.object(gate, "_load_cuda_driver", return_value=driver):
            gate.verify_granted_device(GRANTED_DEVICE, gate.cuda_driver_visible_uuid)
        driver.cuDeviceGetCount.assert_called_once()
        driver.cuDeviceGet.assert_called_once()
        self.assertEqual(driver.cuDeviceGet.call_args.args[1], 0)
        driver.cuDeviceGetUuid_v2.assert_called_once()

    def test_rejects_extra_visible_device_even_when_device_zero_matches(self):
        driver = cuda_driver(2)
        with patch.object(gate, "_load_cuda_driver", return_value=driver):
            with self.assertRaisesRegex(gate.DeviceVerificationError,
                                        "^granted device verification failed$"):
                gate.verify_granted_device(GRANTED_DEVICE, gate.cuda_driver_visible_uuid)
        driver.cuDeviceGetCount.assert_called_once()
        driver.cuDeviceGet.assert_not_called()
        driver.cuDeviceGetUuid_v2.assert_not_called()

