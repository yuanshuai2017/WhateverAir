#include "bt/vendors/intel/usb.hpp"
#include "bt/vendors/intel/be200.hpp"
#include <pexpert/pexpert.h>
#include "image.hpp"

class WhateverBTIntel : public IOService {
    OSDeclareDefaultStructors(WhateverBTIntel)
public:
    bool start(IOService *) override;
    void stop(IOService *) override;
};
OSDefineMetaClassAndStructors(WhateverBTIntel, IOService)

void bt::intel::USB::publish(const bt::Report &r) {
    client->setProperty("ChipID", r.chip, 32);
    client->setProperty("ChipRevision", r.revision, 32);
    client->setProperty("FirmwareVersion", btOpName);
    client->setProperty("ResetCount", r.resets, 32);
    client->setProperty("RetryCount", r.retries, 32);
    client->setProperty("SkippedSections", r.skipped, 32);
    client->setProperty("DownloadedBlocks", r.blocks, 32);
    client->setProperty("LastCommand", r.lastCommand, 16);
    client->setProperty("Stage", r.stage);
    if (r.loaded) {
        client->setProperty("fw_name", btOpName);
        device->setName("Bluetooth USB Host Controller");
    }
    client->setProperty("FirmwareLoaded", r.loaded);
    device->setProperty("FirmwareLoaded", r.loaded);
}

bool WhateverBTIntel::start(IOService *provider) {
    auto *device = OSDynamicCast(IOUSBHostDevice, provider);
    if (!device || !IOService::start(provider)) return false;
    auto off = bt::disabled([](const char *arg) {
        int value = 0;
        return PE_parse_boot_argn(arg, &value, sizeof(value));
    });
    bt::intel::USB usb{this, device};
    const bt::intel::Bundle bundle{
        {bt_iml_image, btImlSize},
        {bt_op_image, btOpSize},
        {bt_ddc_image, btDdcSize},
    };
    const auto r = bt::intel::load(usb, bundle, off);
#ifdef WBT_DEBUG
    IOLog("WhateverBTIntel: %s chip=%x rev=%x resets=%u blocks=%u opcode=%x\n",
          r.stage, r.chip, r.revision, r.resets, r.blocks, unsigned(r.lastCommand));
#endif
    if (!r.loaded) IOService::stop(provider);
    return r.loaded;
}

void WhateverBTIntel::stop(IOService *provider) {
    setProperty("FirmwareLoaded", false);
    IOService::stop(provider);
}
