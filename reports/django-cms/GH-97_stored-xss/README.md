# django-cms 3.1.5 PageSelectWidget Stored XSS Vulnerability

| Field | Value |
| --- | --- |
| Product | django-cms |
| Version | 3.1.5 |
| CVE | — |
| Vulnerability type | Stored XSS |
| Status | open |
| Original issue | [#97](https://github.com/Hebing123/cve/issues/97) |

---

## Summary

The `PageSelectWidget` component in django-cms 3.1.5 contains a stored cross-site scripting vulnerability. The issue exists in `cms/forms/utils.py` within the `update_site_and_page_choices()` function, where user-controlled page titles (`title.title`) are wrapped with `mark_safe()` and rendered directly into `<option>` tags **without HTML escaping**. Attackers with admin privileges can inject malicious scripts through page titles, which will execute in the browsers of other administrators when they load any form that uses `PageSelectWidget`.

**Affected versions**: django-cms 3.1.5 and all unpatched versions

---

## Detail

### Root Cause
Django's `mark_safe()` marks strings as "safe HTML" and bypasses the template engine's auto-escaping mechanism. When user-controlled data is wrapped with `mark_safe()`, any embedded HTML/JavaScript code will execute directly in the browser.

**Vulnerable code (cms/forms/utils.py#L45):**
```python
indent = u"&nbsp;&nbsp;" * (title.page.depth - 1)
page_title = mark_safe(u"%s%s" % (indent, title.title))  # title.title is user-controlled, not escaped
site_page_choices.append((title.page.pk, page_title))
```

The implicit nature of this vulnerability is worth emphasizing: unlike reflected XSS that requires crafted URLs, or stored XSS that relies on victims viewing the compromised content directly, here the payload is triggered indirectly through a widget that renders the malicious data in an unrelated workflow. The page title—originally intended as metadata—becomes an execution vector in a completely different administrative context (e.g., blog post authorship, plugin configuration). This cross-context propagation makes the vulnerability harder to identify during code review and more dangerous in practice.

### Affected Code Locations

| File | Function | Lines | Role |
|------|----------|-------|------|
| [`cms/forms/utils.py#L19-L65`](https://github.com/django-cms/django-cms/blob/7651c0127e3263fbe36ca4d410ac92c06fbe13d6/cms/forms/utils.py#L19-L65) | `update_site_and_page_choices()` | 45 | **Vulnerable point**: builds page choices with `mark_safe()` on unescaped titles |
| [`cms/forms/utils.py#L77-L83`](https://github.com/django-cms/django-cms/blob/7651c0127e3263fbe36ca4d410ac92c06fbe13d6/cms/forms/utils.py#L77-L83) | `get_page_choices()` | 77-83 | Retrieves cached page choices (including malicious data) |
| [`cms/forms/widgets.py#L19-L129`](https://github.com/django-cms/django-cms/blob/7651c0127e3263fbe36ca4d410ac92c06fbe13d6/cms/forms/widgets.py#L19-L129) | `PageSelectWidget.render()` | 39-43 | Renders the widget with unsafe choices from cache |

**Call Chain:**
1. `PageSelectWidget.render()` (widgets.py#L37-43) calls `get_page_choices()`
2. `get_page_choices()` (utils.py#L77-83) retrieves from cache or calls `update_site_and_page_choices()`
3. `update_site_and_page_choices()` (utils.py#L45) creates unsafe `mark_safe()` title and caches it
4. The unsafe title is rendered in the select widget (widgets.py#L42-43)

### Technical Root Cause
Django's `conditional_escape()` checks for the `__html__()` method and returns the value directly without escaping:

```python
# django/utils/html.py
def conditional_escape(text):
    if hasattr(text, "__html__"):
        return text.__html__()  # <-- returns directly, no escaping!
    else:
        return escape(text)
```

Since `mark_safe()` wraps the string as a `SafeData` object with `__html__()` defined, Django's auto-escaping is completely bypassed.

### Cache Amplification
The vulnerable data is cached for 24 hours (utils.py#L56-57), allowing exploitation even after the code is fixed if the cache is not cleared.

---

## Impact

### Attack Scenarios
- Stealing admin Session Cookies to gain unauthorized backend access
- Constructing forged requests via XSS to perform arbitrary admin operations (create/delete pages, modify configurations, etc.)
- On patched sites, if caches are not cleared, the vulnerability data can still be exploited within the 24-hour cache window

### Remediation
1. Apply the fix by adding `escape(title.title)` before `mark_safe()` in `update_site_and_page_choices()`
2. Clear the cache after applying the fix: `python manage.py shell -c "from django.core.cache import cache; cache.clear()"`

