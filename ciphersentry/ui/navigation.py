"""Stable page identifiers for the desktop shell (M7-B.1).

This module is deliberately Qt-free so the page registry can be tested on its own.

Compatibility contract: the page stack keeps its historical insertion order so
existing numeric callers keep their meaning (0 overview, 1 file_activity,
2 simulation, 3 settings, 4 alerts). Pages added in M7 are appended (5, 6).
The sidebar's *visual* order follows the approved design and is independent of
the stack index. Presentation only: navigation never starts, stops or
authorises anything.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

PLANNED_DESCRIPTION = "Planned — not yet implemented"


@dataclass(frozen=True)
class PageGroup:
    key: str
    label: str
    accent: str


@dataclass(frozen=True)
class PageSpec:
    key: str
    label: str
    group: str
    icon: str           # bundled design icon name (ui/assets/icons/<icon>.svg)
    fallback_icon: str  # painted icon used if the bundled asset is unavailable
    stack_index: int
    title: str
    subtitle: str
    implemented: bool = True
    planned_stage: str = ""
    planned_body: str = ""


GROUPS: tuple[PageGroup, ...] = (
    PageGroup("monitor", "MONITOR", "monitor"),
    PageGroup("investigate", "INVESTIGATE", "investigate"),
    PageGroup("learn", "LEARN", "learn"),
    PageGroup("configure", "CONFIGURE", "configure"),
)

# Visual (sidebar) order, as in the approved Design System v1.0 mockups.
PAGES: tuple[PageSpec, ...] = (
    PageSpec("overview", "Overview", "monitor", "overview", "grid", 0,
             "Overview", "Understand what is happening to your files."),
    PageSpec("file_activity", "File Activity", "monitor", "file_activity", "activity", 1,
             "File Activity", "Explore observed file changes and their associated assessments."),
    PageSpec("alerts", "Security Alerts", "monitor", "security_alerts", "shield", 4,
             "Security Alerts", "Understand suspicious assessments and decide what to review next."),
    PageSpec("investigation", "Investigation", "investigate", "investigation", "file", 5,
             "Investigation", "Planned for M7-C.1. Not yet implemented.",
             implemented=False, planned_stage="M7-C.1",
             planned_body=("The five-tab investigation workspace is planned for M7-C.1. Until then, stored "
                           "evidence for a record can be opened from File Activity (double-click a row), and "
                           "alert evidence is shown in Security Alerts.")),
    PageSpec("learning", "Learning Centre", "learn", "learning_centre", "file", 6,
             "Learning Centre", "Planned for M7-C.2. Not yet implemented.",
             implemented=False, planned_stage="M7-C.2",
             planned_body=("Six lessons and a knowledge check are planned for M7-C.2. No lesson content, "
                           "progress or quiz results are shown yet.")),
    PageSpec("simulation", "Simulation Lab", "learn", "simulation_lab", "flask", 2,
             "Simulation Lab", "Observe behavioural evidence in a controlled experiment."),
    PageSpec("settings", "Settings", "configure", "settings", "settings", 3,
             "Settings", "Configure experimental rules and a separate response policy."),
)

PAGE_BY_KEY = MappingProxyType({page.key: page for page in PAGES})
PAGE_BY_INDEX = MappingProxyType({page.stack_index: page for page in PAGES})
GROUP_BY_KEY = MappingProxyType({group.key: group for group in GROUPS})
# Historical numeric meaning of navigate(index) before M7, preserved unchanged.
LEGACY_INDEX = MappingProxyType({0: "overview", 1: "file_activity", 2: "simulation", 3: "settings", 4: "alerts"})


def pages_in_stack_order() -> tuple[PageSpec, ...]:
    return tuple(sorted(PAGES, key=lambda page: page.stack_index))


def accent_for(page: PageSpec) -> str:
    return GROUP_BY_KEY[page.group].accent


def resolve_page_key(target: object) -> str:
    """Return a registered page key, failing closed on anything unknown.

    Accepts a registered key or a valid stack index (the historical numeric
    contract). ``bool`` is rejected even though it is an ``int`` subclass.
    """
    if isinstance(target, bool):
        raise ValueError(f"Not a page identifier: {target!r}")
    if isinstance(target, str):
        if target in PAGE_BY_KEY:
            return target
        raise ValueError(f"Unknown page key: {target!r}")
    if isinstance(target, int):
        page = PAGE_BY_INDEX.get(target)
        if page is None:
            raise ValueError(f"Unknown page index: {target!r}")
        return page.key
    raise ValueError(f"Not a page identifier: {target!r}")


def _validate() -> None:
    keys = [page.key for page in PAGES]
    indices = sorted(page.stack_index for page in PAGES)
    if len(set(keys)) != len(keys) or indices != list(range(len(PAGES))):
        raise RuntimeError("Page registry keys and stack indices must be unique and contiguous")
    if any(PAGE_BY_INDEX[index].key != key for index, key in LEGACY_INDEX.items()):
        raise RuntimeError("Historical page indices must keep their meaning")
    if any(page.group not in GROUP_BY_KEY for page in PAGES):
        raise RuntimeError("Every page must belong to a registered group")


_validate()
