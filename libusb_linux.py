"""Drop-in replacement for libusb0_dji.py using pyusb (Linux).

Provides the same Libusb0 class interface so n3_file.py and spawn_shell.py
work without changes. The 'handle' returned by open() is the pyusb Device
object itself.
"""
import usb.core
import usb.util
import usb.control
import ctypes


class _DllShim:
    """Mimics the dll.usb_* calling convention n3_file.py uses."""

    def usb_bulk_write(self, dev, ep, data, length, timeout):
        try:
            if isinstance(data, ctypes.Array):
                data = bytes(data)
            elif not isinstance(data, (bytes, bytearray)):
                data = bytes(data)
            return dev.write(ep, data[:length], timeout=timeout)
        except usb.core.USBError:
            return -1

    def usb_bulk_read(self, dev, ep, buf, length, timeout):
        try:
            ret = dev.read(ep, length, timeout=timeout)
            for i, b in enumerate(ret):
                buf[i] = b
            return len(ret)
        except usb.core.USBTimeoutError:
            return -1
        except usb.core.USBError:
            return -1

    def usb_claim_interface(self, dev, iface):
        try:
            if dev.is_kernel_driver_active(iface):
                dev.detach_kernel_driver(iface)
        except (usb.core.USBError, NotImplementedError):
            pass
        try:
            usb.util.claim_interface(dev, iface)
            return 0
        except usb.core.USBError:
            return -1

    def usb_set_configuration(self, dev, config):
        try:
            dev.set_configuration(config)
            return 0
        except usb.core.USBError:
            return -1

    def usb_get_descriptor(self, dev, desc_type, desc_index, buf, length):
        try:
            ret = usb.control.get_descriptor(dev, length, desc_type, desc_index)
            for i, b in enumerate(ret[:length]):
                buf[i] = b
            return len(ret)
        except usb.core.USBError:
            return -1


class Libusb0:
    def __init__(self, path=None):
        self.dll = _DllShim()

    def scan(self):
        out = []
        for dev in usb.core.find(find_all=True):
            out.append(dict(
                dev=dev,
                busname=str(dev.bus),
                filename='0x%04x:0x%04x' % (dev.idVendor, dev.idProduct),
                devnum=dev.address or 0,
                vid=dev.idVendor,
                pid=dev.idProduct,
                bcd=dev.bcdDevice,
                cfgcount=dev.bNumConfigurations,
                sane=True,
            ))
        return out

    def err(self, rc):
        return 'error %d' % rc

    def open(self, dev):
        return dev

    def claim(self, dev, iface):
        try:
            if dev.is_kernel_driver_active(iface):
                dev.detach_kernel_driver(iface)
        except (usb.core.USBError, NotImplementedError):
            pass
        dev.set_configuration(1)
        usb.util.claim_interface(dev, iface)

    def write(self, dev, ep, data, timeout=500):
        return dev.write(ep, data, timeout=timeout)

    def read(self, dev, ep, n=512, timeout=200):
        try:
            ret = dev.read(ep, n, timeout=timeout)
            return bytes(ret)
        except usb.core.USBTimeoutError:
            return None
        except usb.core.USBError:
            return None

    def close(self, dev):
        try:
            usb.util.dispose_resources(dev)
        except Exception:
            pass


def main():
    lib = Libusb0()
    devs = lib.scan()
    print('devices:', len(devs))
    for d in devs:
        if d['vid'] == 0x2CA3:
            print('  DJI %04x:%04x bus=%s dev=%d' %
                  (d['vid'], d['pid'], d['busname'], d['devnum']))


if __name__ == '__main__':
    main()
