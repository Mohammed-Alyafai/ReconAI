"""Navigate the same contextual controls that an examiner uses."""


def open_view(page, name):
    menu = page.locator("#shell-nav-toggle")
    if menu.count() and menu.is_visible() and page.locator("#shell-navigation").is_hidden():
        menu.click()
    if name in {"Overview", "AI Analysis", "AI Investigation", "LLM response"}:
        key = "overview" if name == "Overview" else "ai"
        page.locator(f'[data-primary="{key}"]').click()
    elif name in {"History", "Reports"}:
        page.locator(f'[data-utility="{name.lower()}"]').click()
    else:
        if name in {"Digital Footprint", "Assets", "Services", "Vulnerabilities", "Findings"}:
            group, label = "surface", name
        elif name in {"Paths", "Explorer", "3D Explorer", "2D Explorer"}:
            group, label = "paths", "3D Explorer" if name == "Explorer" else name
        else:
            group, label = "remediation", "Prioritized Fixes" if name == "Fixes" else name
        page.locator(f'[data-primary="{group}"]').click()
        page.get_by_role("tab", name=label, exact=True).click()
