"""Navigate the same contextual controls that an examiner uses."""


def open_view(page, name):
    workspace = page.get_by_role("navigation", name="Domain workspace")
    if workspace.is_visible():
        sections = {
            "AI Analysis": "ai", "AI Investigation": "ai", "LLM response": "ai",
            "Digital Footprint": "footprint", "Fixes": "fixes",
            "Prioritized Fixes": "fixes", "Remediation": "fixes",
            "3D Explorer": "explorer", "2D Explorer": "explorer",
        }
        section = sections.get(name, name.lower())
        button = workspace.locator(f'[data-domain-nav="{section}"]')
        if button.count():
            more = workspace.locator("details.domain-more")
            if not button.is_visible() and more.is_visible() and not more.evaluate("(el) => el.open"):
                more.locator("summary").click()
            button.click()
            return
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
