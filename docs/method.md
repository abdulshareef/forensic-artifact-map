# Collection method

Follows the collect, examine, analyse, report cycle of NIST SP 800-86, the order of volatility in RFC 3227, and the handling principles of ISO/IEC 27037. These are the references the method is aligned to; none of them has reviewed or approved this project.

## 1. Before touching anything
- Written authority: systems, data types, time window, custodian.
- Record examiner, host, clock offset from a trusted time source, and tool versions.
- Personal data: collect only what the scope needs.

## 2. Pick the recipes
Look up the technique or risk (`python3 tools/fam.py T1190 LLM01:2026`), then collect in volatility order: 1 first.

## 3. Collect
- Run tools from trusted external media. Write output to external storage, never the evidence disk.
- Acquire memory before any live command where memory matters.
- Contain by network isolation where possible; powering off destroys volatile evidence.
- Keep a log of every command, its time and its result. An empty or failed collection is recorded, not ignored.

## 4. Preserve
- SHA-256 each item at collection and again after copying.
- Chain of custody: item ID, description, hash, who, when, where, why.
- Work on copies only.

## 5. Examine and report
- A technique mapping is a lead. Confirm with at least one independent source.
- State what was not collected and why.
- India: plan the Bharatiya Sakshya Adhiniyam 2023 section 63 certificate at collection time. Elsewhere, apply local evidence law.

## References
- [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final), Guide to Integrating Forensic Techniques into Incident Response
- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), Incident Response Recommendations
- [RFC 3227](https://www.rfc-editor.org/rfc/rfc3227), Guidelines for Evidence Collection and Archiving
- [ISO/IEC 27037:2012](https://www.iso.org/standard/44381.html), Identification, collection, acquisition and preservation of digital evidence
