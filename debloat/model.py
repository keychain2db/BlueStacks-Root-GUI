"""The complete set of cleanup candidates. A match still needs device evidence."""
from __future__ import annotations

from dataclasses import dataclass

FOLDERS = ("topbar", "Promotions", "Onboardings", "nowBux", "Flyers")
LAUNCHER3 = "com.uncube.launcher3"


@dataclass(frozen=True)
class Package:
    name: str
    label: str
    group: str
    directory: str

    @property
    def home(self) -> bool:
        return self.group == "Home"

    @property
    def sensitive(self) -> bool:
        return self.group in ("Accounts", "Billing")

    @property
    def essential(self) -> bool:
        return self.group == "Promotions"


def _candidate(name: str, label: str, group: str, folder: str = "") -> Package:
    parent = "priv-downloads" if group == "Billing" else "downloads"
    return Package(name, label, group, "/data/" + parent + "/" + (folder or name))


# A package name alone must never be used to derive an arbitrary deletion path.
# In particular, the billing service has a different on-disk component name.
CATALOG = {
    item.name: item for item in (
        _candidate("com.bluestacks.piggy", "Piggy", "Promotions"),
        _candidate("com.bluestacks.quest", "Quests", "Promotions"),
        _candidate("com.bluestacks.gamecenter", "Game Center", "Promotions"),
        _candidate("com.bluestacks.nowgg", "now.gg", "Optional"),
        _candidate("com.bluestacks.bsxlauncher", "BlueStacks X", "Home"),
        _candidate("com.bluestacks.home", "BlueStacks Home", "Home"),
        _candidate(LAUNCHER3, "Launcher 3", "Home"),
        _candidate("gg.now.ads.service", "Ads service", "Promotions"),
        _candidate("gg.now.accounts", "now.gg accounts", "Accounts"),
        _candidate("com.bluestacks.billing.service", "BlueStacks billing", "Billing"),
        _candidate("gg.now.billing.interceptor", "Billing interceptor", "Billing"),
        _candidate("gg.now.billing.service", "now.gg billing", "Billing", "now.gg.billing.service"),
        _candidate("gg.now.billing.service2", "now.gg billing 2", "Billing"),
    )
}
ESSENTIAL = tuple(p.name for p in CATALOG.values() if p.essential)
