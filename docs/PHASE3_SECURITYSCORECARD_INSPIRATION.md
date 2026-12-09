# Phase 3 design research — 2026-10-12

Reviewed current public help documentation before implementation. These are product concepts, not claims about proprietary algorithms.

| Public concept / source | ReconAI adaptation | Intentionally not copied |
| --- | --- | --- |
| [Digital Footprint review](https://support.securityscorecard.com/hc/en-us/articles/45103065176603-Review-your-Digital-Footprint) groups domains and associated IPs and exposes detection sources. | Persistent target inventory with explicit relationships and assessment-linked evidence. | Geolocation, scoring, global collection, proprietary feeds. |
| [Claim assets](https://support.securityscorecard.com/hc/en-us/articles/45104242514715-Claim-assets-associated-with-your-organization) distinguishes claiming from discovery. | Analyst confirmation is separate from deterministic attribution confidence. | Vendor claiming semantics, bulk uploads or score effects. |
| [Manage assets](https://support.securityscorecard.com/hc/en-us/articles/45103604591899-Manage-assets-or-request-their-removal) asks reviewers to examine attribution evidence. | Confirm, exclude and restore with actor, reason and durable history; excluded assets remain visible. | Support approval tickets, tenant/parked scoring exceptions and removal of historical evidence. |
| [Attribution Log](https://support.securityscorecard.com/hc/en-us/articles/21160026095515-Attribution-Log-Beta) explains inventory additions/removals and their reasons. | Lightweight discovery, relationship, confidence and review events. | Score impact, monitoring engine, vendor retention window. |
| [Registration and DNS attribution](https://support.securityscorecard.com/hc/en-us/articles/48883620427675-How-domain-registration-and-DNS-data-are-used-for-attribution) describes supporting attribution signals. | Use existing CT and DNS plus existing TLS SAN observations, with conservative deterministic rules. | New RDAP/WHOIS/NS collectors or assumptions that shared infrastructure proves ownership. |
| [Related domains](https://support.securityscorecard.com/hc/en-us/articles/4844262249627-Understanding-the-concept-of-related-domains) describes associations across domains. | Represent CNAME and certificate associations without treating them as authorization or ownership. | Automatically propagating findings or ownership across organizations. |
| [ASI data collection](https://support.securityscorecard.com/hc/en-us/articles/8528362400539-How-SecurityScorecard-collects-data-for-ASI) makes infrastructure context available for investigation. | Queryable evidence and relationship records independent of frontend rendering. | Internet-wide scanning, DAST, threat intelligence feeds, AI attribution or vendor UI. |

ReconAI remains a single-organization local application. Inventory association and analyst decisions never grant scan authorization. Existing approved scopes and public-IP pinning remain authoritative.
