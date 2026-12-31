#pragma once

#include <IOKit/IOLib.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/usb/USB.h>
#include <IOKit/usb/IOUSBHostDevice.h>
#include <IOKit/usb/IOUSBHostInterface.h>
#include <kern/clock.h>
#include "bt/vendors/intel/be200.hpp"

namespace bt::intel {

// Darwin USB Bluetooth transport exposing Control, Interrupt IN, Bulk IN, and Bulk OUT pipes
// with wMaxPacketSize-aligned reads and HCI event reassembly for USB 1.1 Full Speed BE200.
struct USB {
    IOService *client;
    IOUSBHostDevice *device;
    Details *details{};
    IOUSBHostInterface *interface{};
    IOUSBHostPipe *intrIn{};
    IOUSBHostPipe *bulkIn{};
    IOUSBHostPipe *bulkOut{};
    IOLock *lock{};
    IOBufferMemoryDescriptor *intrBuf{};
    IOBufferMemoryDescriptor *bulkInBuf{};
    IOBufferMemoryDescriptor *bulkOutBuf{};
    EventAssembler intrAsm{};
    EventAssembler bulkAsm{};
    uint16_t intrMaxPkt = 16;
    uint16_t bulkInMaxPkt = 64;
    bool intrPrepared{}, bulkInPrepared{}, bulkOutPrepared{}, completed{}, intrInFlight{};
    uint32_t received{};
    IOReturn result{};

    bool live() const {
        return !client->isInactive() && !device->isInactive() &&
               (!interface || !interface->isInactive());
    }
    bool open() {
        if (!device->open(client)) return false;
        device->setProperty("FirmwareLoaded", false);
        return true;
    }

    struct Endpoints {
        uint8_t intrInAddr = 0;
        uint8_t bulkInAddr = 0;
        uint8_t bulkOutAddr = 0;
        uint16_t intrMaxPkt = 16;
        uint16_t bulkInMaxPkt = 64;
        bool valid() const { return intrInAddr && bulkInAddr && bulkOutAddr; }
    };

    static Endpoints findEndpoints(IOUSBHostInterface *port) {
        Endpoints eps{};
        auto *cfg = port->getConfigurationDescriptor();
        auto *desc = port->getInterfaceDescriptor();
        if (!cfg || !desc || desc->bInterfaceClass != 0xe0 ||
            desc->bInterfaceSubClass != 1 || desc->bInterfaceProtocol != 1) {
            return eps;
        }
        const StandardUSB::EndpointDescriptor *ep = nullptr;
        while ((ep = StandardUSB::getNextEndpointDescriptor(cfg, desc, ep))) {
            const bool isIn = StandardUSB::getEndpointDirection(ep) == kUSBIn;
            const auto type = StandardUSB::getEndpointType(ep);
            const uint8_t addr = StandardUSB::getEndpointAddress(ep);
            const uint16_t mps = ep->wMaxPacketSize & 0x07ffu;
            if (type == kUSBInterrupt && isIn) {
                eps.intrInAddr = addr;
                if (mps >= 8u && mps <= 4096u) eps.intrMaxPkt = mps;
            }
            if (type == kUSBBulk && isIn) {
                eps.bulkInAddr = addr;
                if (mps >= 8u && mps <= 4096u) eps.bulkInMaxPkt = mps;
            }
            if (type == kUSBBulk && !isIn) eps.bulkOutAddr = addr;
        }
        return eps;
    }

    bool configure() {
        auto *desc = device->getDeviceDescriptor();
        if (!desc || !desc->bNumConfigurations) return false;
        auto *cfg = device->getConfigurationDescriptor(0);
        if (!cfg || device->setConfiguration(cfg->bConfigurationValue) != kIOReturnSuccess) {
            return false;
        }
        OSIterator *iter = device->getChildIterator(gIOServicePlane);
        if (!iter) return false;
        while (auto *child = iter->getNextObject()) {
            auto *port = OSDynamicCast(IOUSBHostInterface, child);
            if (!port) continue;
            const auto eps = findEndpoints(port);
            if (!eps.valid()) continue;
            if (port->open(client)) {
                port->retain();
                interface = port;
                intrMaxPkt = eps.intrMaxPkt;
                bulkInMaxPkt = eps.bulkInMaxPkt;
                intrIn = port->copyPipe(eps.intrInAddr);
                bulkIn = port->copyPipe(eps.bulkInAddr);
                bulkOut = port->copyPipe(eps.bulkOutAddr);
            }
            break;
        }
        iter->release();
        if (!intrIn || !bulkIn || !bulkOut || !(lock = IOLockAlloc())) return false;
        intrBuf = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, kIODirectionIn, 4096);
        bulkInBuf = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, kIODirectionIn, 4096);
        bulkOutBuf = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, kIODirectionOut, 512);
        intrPrepared = intrBuf && intrBuf->prepare(kIODirectionIn) == kIOReturnSuccess;
        bulkInPrepared = bulkInBuf && bulkInBuf->prepare(kIODirectionIn) == kIOReturnSuccess;
        bulkOutPrepared = bulkOutBuf && bulkOutBuf->prepare(kIODirectionOut) == kIOReturnSuccess;
        return intrPrepared && bulkInPrepared && bulkOutPrepared;
    }

    void close() {
        if (intrInFlight && intrIn) {
            intrIn->abort(IOUSBHostIOSource::kAbortSynchronous);
            intrInFlight = false;
        }
        if (intrPrepared) intrBuf->complete(kIODirectionIn);
        if (bulkInPrepared) bulkInBuf->complete(kIODirectionIn);
        if (bulkOutPrepared) bulkOutBuf->complete(kIODirectionOut);
        if (intrBuf) intrBuf->release();
        if (bulkInBuf) bulkInBuf->release();
        if (bulkOutBuf) bulkOutBuf->release();
        if (lock) IOLockFree(lock);
        if (intrIn) intrIn->release();
        if (bulkIn) bulkIn->release();
        if (bulkOut) bulkOut->release();
        if (interface) {
            interface->close(client);
            interface->release();
        }
        device->close(client);
    }

    static uint64_t ms() {
        uint64_t t, ns;
        clock_get_uptime(&t);
        absolutetime_to_nanoseconds(t, &ns);
        return ns / 1000000;
    }
    static void delay(unsigned n) { IOSleep(n); }

    bool command(uint8_t *p, uint16_t n, unsigned timeout) {
        StandardUSB::DeviceRequest setup{0x20, 0, 0, 0, n};
        uint32_t got = 0;
        return interface->deviceRequest(setup, p, got, timeout) == kIOReturnSuccess && got == n;
    }

    bool bulkWrite(const uint8_t *p, uint16_t n, unsigned timeout) {
        if (n > 512) return false;
        memcpy(bulkOutBuf->getBytesNoCopy(), p, n);
        uint32_t sent = 0;
        auto rc = bulkOut->io(bulkOutBuf, n, sent, timeout);
        if (rc == kIOUSBPipeStalled && bulkOut->clearStall(true) == kIOReturnSuccess) {
            rc = bulkOut->io(bulkOutBuf, n, sent, timeout);
        }
        return rc == kIOReturnSuccess && sent == n;
    }

    bool bulkRead(uint8_t *p, unsigned &n, uint64_t until) {
        if (bulkAsm.pop(p, n)) return true;
        for (;;) {
            if (!live()) return false;
            const uint64_t now = ms();
            if (now >= until) return false;
            const uint32_t timeout = uint32_t(until - now);
            uint32_t got = 0;
            auto rc = bulkIn->io(bulkInBuf, bulkInMaxPkt, got, timeout);
            if (rc == kIOUSBPipeStalled && bulkIn->clearStall(true) == kIOReturnSuccess) {
                rc = bulkIn->io(bulkInBuf, bulkInMaxPkt, got, timeout);
            }
            if (rc != kIOReturnSuccess) return false;
            if (got > 0 && !bulkAsm.push(static_cast<const uint8_t *>(bulkInBuf->getBytesNoCopy()), got)) {
                return false;
            }
            if (bulkAsm.pop(p, n)) return true;
        }
    }

    static void complete(void *owner, void *, IOReturn rc, uint32_t bytes) {
        auto &u = *static_cast<USB *>(owner);
        IOLockLock(u.lock);
        u.received = bytes;
        u.result = rc;
        u.completed = true;
        IOLockWakeup(u.lock, &u.completed, true);
        IOLockUnlock(u.lock);
    }

    bool submitIntr() {
        IOUSBHostCompletion cb{this, complete, nullptr};
        IOLockLock(lock);
        completed = false;
        received = 0;
        result = kIOReturnError;
        IOLockUnlock(lock);
        auto rc = intrIn->io(intrBuf, intrMaxPkt, &cb, 0);
        if (rc == kIOUSBPipeStalled && intrIn->clearStall(true) == kIOReturnSuccess) {
            rc = intrIn->io(intrBuf, intrMaxPkt, &cb, 0);
        }
        intrInFlight = (rc == kIOReturnSuccess);
        return intrInFlight;
    }

    bool submit() {
        if (intrAsm.hasEvent()) return true;
        return submitIntr();
    }

    bool wait(uint8_t *p, unsigned &n, uint64_t until) {
        if (intrAsm.pop(p, n)) return true;
        for (;;) {
            const auto now = ms();
            uint64_t deadline;
            clock_interval_to_deadline(now < until ? unsigned(until - now) : 0,
                                       kMillisecondScale, &deadline);
            IOLockLock(lock);
            while (!completed) {
                if (IOLockSleepDeadline(lock, &completed, deadline, THREAD_UNINT) == THREAD_TIMED_OUT) {
                    break;
                }
            }
            const bool done = completed;
            const IOReturn rc = result;
            const uint32_t got = received;
            IOLockUnlock(lock);
            if (!done) return false;
            intrInFlight = false;
            if (rc != kIOReturnSuccess) return false;
            if (got > 0 && !intrAsm.push(static_cast<const uint8_t *>(intrBuf->getBytesNoCopy()), got)) {
                return false;
            }
            if (intrAsm.pop(p, n)) return true;
            if (!live() || ms() >= until || !submitIntr()) return false;
        }
    }

    void cancel() {
        if (intrInFlight) {
            intrIn->abort(IOUSBHostIOSource::kAbortSynchronous);
            intrInFlight = false;
        }
        intrAsm.reset();
    }

    void publish(const Report &r);
};

} // namespace bt::intel
