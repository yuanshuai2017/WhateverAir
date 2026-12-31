"""Only register vendors with a complete build and test pipeline."""

from importlib import import_module

NAMES = {"mediatek": "MediaTek", "intel": "Intel"}
DEFAULT = "mediatek"


def selected(vendor):
    return tuple(NAMES) if vendor == "all" else (vendor,)


def module(vendor, name):
    return import_module(f"tools.vendors.{vendor}.{name}")


def archive_name(vendor, version, config):
    return f"WhateverAir-{NAMES[vendor]}-v{version}-{config.upper()}.zip"
