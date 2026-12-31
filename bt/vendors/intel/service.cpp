#include "bt/vendors/intel/usb.hpp"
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
    const uint8_t variant = details ? details->hwVariant : 0;
    const uint8_t imgType = details ? details->imgType : 0;
    const uint8_t sbeType = details ? details->sbeType : 0;

    client->setProperty("ChipID", r.chip, 32);
    client->setProperty("ChipRevision", r.revision, 32);
    client->setProperty("FirmwareVersion", btOpName);
    client->setProperty("ResetCount", r.resets, 32);
    client->setProperty("RetryCount", r.retries, 32);
    client->setProperty("SkippedSections", r.skipped, 32);
    client->setProperty("DownloadedBlocks", r.blocks, 32);
    client->setProperty("LastCommand", r.lastCommand, 16);
    client->setProperty("Stage", r.stage);
    client->setProperty("Variant", variant, 8);
    client->setProperty("ImgType", imgType, 8);
    client->setProperty("SbeType", sbeType, 8);
    client->setProperty("IntrMaxPkt", intrMaxPkt, 16);
    client->setProperty("BulkInMaxPkt", bulkInMaxPkt, 16);

    // Persist diagnostics on the parent IOUSBHostDevice so failures remain visible after unload.
    device->setProperty("WBTStage", r.stage);
    device->setProperty("WBTLastCommand", r.lastCommand, 16);
    device->setProperty("WBTChipID", r.chip, 32);
    device->setProperty("WBTChipRevision", r.revision, 32);
    device->setProperty("WBTBlocks", r.blocks, 32);
    device->setProperty("WBTResets", r.resets, 32);
    device->setProperty("WBTVariant", variant, 8);
    device->setProperty("WBTImgType", imgType, 8);
    device->setProperty("WBTSbeType", sbeType, 8);
    device->setProperty("WBTIntrMaxPkt", intrMaxPkt, 16);
    device->setProperty("WBTBulkInMaxPkt", bulkInMaxPkt, 16);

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
    bt::intel::Details details{};
    auto *usb = static_cast<bt::intel::USB *>(IOMallocZero(sizeof(bt::intel::USB)));
    if (!usb) {
        IOService::stop(provider);
        return false;
    }
    usb->client = this;
    usb->device = device;
    usb->details = &details;
    usb->intrMaxPkt = 16;
    usb->bulkInMaxPkt = 64;
    const bt::intel::Bundle bundle{
        {nullptr, 0},
        {bt_op_image, btOpSize},
        {bt_ddc_image, btDdcSize},
    };
    const auto r = bt::intel::load(*usb, bundle, off, &details);
#ifdef WBT_DEBUG
    IOLog("WhateverBTIntel: %s chip=%x rev=%x var=%x img=%x sbe=%x resets=%u blocks=%u opcode=%x mps=%u/%u\n",
          r.stage, r.chip, r.revision, unsigned(details.hwVariant), unsigned(details.imgType),
          unsigned(details.sbeType), r.resets, r.blocks, unsigned(r.lastCommand),
          unsigned(usb->intrMaxPkt), unsigned(usb->bulkInMaxPkt));
#endif
    IOFree(usb, sizeof(bt::intel::USB));
    if (!r.loaded) IOService::stop(provider);
    return r.loaded;
}

void WhateverBTIntel::stop(IOService *provider) {
    setProperty("FirmwareLoaded", false);
    IOService::stop(provider);
}
