#pragma once

#include "frontends/apple/tahoe/native.hpp"
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSString.h>
#include <libkern/version.h>
#include <pexpert/pexpert.h>

static bool supportedBuild() {
    int off = 0;
    return version_major == 25 && !PE_parse_boot_argn("-waoff", &off, sizeof(off));
}

static void publishNative(IOService &service, const wa::tahoe::NativeTrace &t) {
    service.setProperty("WANativeLayout", t.layout, 32);
    service.setProperty("WANativeQueue", t.queue, 32);
    service.setProperty("WANativeCapture", t.capture, 32);
    service.setProperty("WANativeController", t.controller, 32);
    service.setProperty("WANativeGate", t.gate, 32);
    service.setProperty("WANativeGateChecks", t.gateChecks, 32);
    service.setProperty("WANativeInfra", t.infra, 32);
    service.setProperty("WANativePool", t.pool, 32);
    service.setProperty("WANativeQueues", t.queues, 32);
    service.setProperty("WANativeRegistered", t.registered, 32);
    service.setProperty("WANativePair", t.pair, 32);
    service.setProperty("WANativeLinked", t.linked, 32);
    service.setProperty("WANativeDeregistered", t.deregistered, 32);
    service.setProperty("WANativeUnlinked", t.unlinked, 32);
    service.setProperty("WANativeReleased", t.released, 32);
    service.setProperty("WANativeHeld", t.held, 32);
    service.setProperty("WANativeRegistration", t.registration, 32);
    service.setProperty("WANativeRemoval", t.removal, 32);
    service.setProperty("WANativeStep", t.step);
}
