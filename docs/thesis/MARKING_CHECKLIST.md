# Thesis marking checklist (IT8X99 CLP) - planning only, no thesis text

Source: `IT8099 Thesis Marking_CLP.xlsx`, `New 2025 Assessment Cover Sheet.docx` (template in its
Appendix 1) and three sample theses (Bayanah, Husain/SolarMap, Secure Remote Network Access).
Built 10 Dec 2026. The cover sheet is used as given, never edited.

## Hard rules from the cover sheet
- **Maximum 10,000 words, excluding appendices. Going over costs 5%.** Detail goes into appendices.
  (Appendices are not marked on their own, but they count toward each section's mark.)
- Must pass. Submitted on CLP Moodle. Late work is capped at 60%, and work more than 3 days late gets 0.
- APA 7 referencing, both in the text and in the list.
- The cover sheet says "generative AI tools strictly prohibited". Dr. Yusuf's email (10 Dec 2026)
  permits Claude under conditions. **Ask him how to declare it** (keep the email). The cover sheet
  stays unchanged.

## Word budget (proposed, about 9,400 words, leaving a margin)
| Section | Weight | Words |
|---|---|---|
| Abstract (max 300 words, else -1) | part of 5% | 250 |
| Introduction | 5% | 700 |
| Background (theory, technology, related work, market) | 20% | 2,400 |
| Requirements | 10% | 900 |
| Design | 10% | 1,000 |
| Implementation | 10% | 1,000 |
| Testing | 10% | 1,050 |
| Discussion and Conclusion | 20% | 2,100 |
| Tables, captions and front matter | - | not counted (confirm with Dr. Yusuf) |

## Section by section: what earns marks, and the ReconAI source for each
**1. Introductory contents (5%).** Each item missing or badly formatted costs -1.
- [ ] Cover sheet (as given)
- [ ] Title page ("A Thesis Submitted in (Partial) Fulfillment ... Bachelor of Science in ICT ... Bahrain Polytechnic, December 2026")
- [ ] Copyright page
- [ ] Declaration (template wording, plus signature, name and date)
- [ ] Abstract covering purpose, approach, results and conclusion, at most 300 words
- [ ] Acknowledgements
- [ ] Excellent international English throughout (otherwise -1)

**2. Listings (5%).** Each problem costs -0.5.
- [ ] Automatic table of contents, list of figures and list of tables, all with links (Word captions and fields)
- [ ] List of symbols (for example ≥, →, ×)
- [ ] List of abbreviations (CVE, CVSS, NVD, KEV, TLS, DMARC, SPF, DKIM, CT, EASM, LLM, API, CSRF, SQL, MITRE ATT&CK...)
- [ ] Every abbreviation spelled out the first time it is used in the main text

**3. Introduction (5%).** Each missing part costs -1, and poor format or English costs -2.
- [ ] (1) Problem and rationale: organisations do not know their external attack surface.
- [ ] (2) Overview of the approach
- [ ] (3) **SMART** objectives, both technical and general (each specific, measurable and dated)
- [ ] (4) How the solution meets each objective
- [ ] (5) Description of the report

**4. Background (20%, the largest section).** Each section that lacks alternatives or justification costs -1.
- [ ] (1) Related theory for a non-expert reader: attack surface, reconnaissance, CT logs, DNS,
      port scanning, TLS, email authentication, CVE/CVSS/NVD/KEV, attack graphs, MITRE ATT&CK, LLM grounding
- [ ] (2) **Every technology used, with the alternatives considered and the reason for each choice:**
      Python, Flask vs Django/FastAPI, Waitress, SQLite vs PostgreSQL, Nmap, subfinder, SSLyze,
      checkdmarc, NVD API, CISA KEV, 3d-force-graph, Ollama (local) vs NVIDIA Nemotron (cloud),
      ReportLab/PDF, pytest
- [ ] (3) Related work (scholarly papers on ASM, attack graphs and LLMs in security)
- [ ] Market research comparison table: Shodan, Censys, Microsoft Defender EASM, Tenable ASM,
      OWASP Amass, SpiderFoot, Nuclei. Compare cost, features, gaps and why ReconAI is still worth building.

**5a. Requirements (10%).** Five items, each scored 0, 0.5 or 1.
- [ ] (1) Elicitation method, explained with reasons: **the survey**, plus research and tool review
- [ ] (2) Functional requirements, categorised, prioritised (MoSCoW) and traceable (FR-01...)
      Missing a key one costs -0.5, so list everything a user can do: sign in, start a scan
      (safe/normal/full), cancel a job, see the overview, 3D map, findings, assets, attack paths,
      fix plan, AI analysis (provider choice), changes between scans, PDF reports, users and roles, audit
- [ ] (3) Non-functional requirements: security (CSRF, roles, private-IP block), performance
      (scan time), reliability (second opinion per step), usability, privacy (local AI option)
- [ ] (4) Constraints: single laptop, free APIs, NVD rate limits, scanning only approved targets, deadline
- [ ] (5) **Appendix 8.1: survey questions, analysis and charts**

**5b. Design (10%).** At least 2 elements explained in detail in the main body; the rest go to Appendix 8.2.
Every requirement from 5a must appear in the design.
- [ ] Design methodology (iterative/incremental), algorithm design steps, data structures with reasons
- [ ] UML: use case, class (models.py), sequence (one scan), activity
- [ ] Flowchart of the scan pipeline, ERD of the SQLite database, system architecture and deployment diagram
- [ ] Algorithms with pseudocode: risk score, attack-path search, second-opinion agreement, fix-plan ranking

**5c. Implementation (10%).** At least 2 elements in detail; the rest go to Appendix 8.3.
- [ ] Dev setup (venv, tools, .env), integration of Nmap/subfinder/NVD/AI, code segments, screenshots
- [ ] Steps detailed enough for a professional to repeat them

**5d. Testing and user documentation (10%).**
- [ ] (1) Test plan: unit tests (about 1,405 automated tests), integration tests, live accuracy
      tests on approved targets, usability and acceptance tests
- [ ] (2) **Participants**: how and why they were chosen, background, age range and gender statistics (**from the survey**)
- [ ] (3) Functionality tests linked to each FR, plus acceptance tests (pass or fail, with reflection)
- [ ] (4) Results: found, missed and wrong numbers from real scans; usability statistics
- [ ] (5) Appendix 8.4 (detailed results) and **8.5: two manuals** (User manual and Administrator/Configuration manual; docs/ADMIN_GUIDE.md and INSTALLATION.md are a starting point)

**6. Discussion and Conclusion (20%).** Each missing part costs -1, and critical reflection is what earns 5.
- [ ] (1) Reflection on system functionality
- [ ] (2) Each objective: met, partly met or not met, with evidence
- [ ] (3) Project issues with the action taken or proposed (crt.sh outages, CVE flood, Ollama speed, unreachable targets...)
- [ ] (4) **LESPI**: legal (authorisation to scan, Bahrain law: verify the sources), ethical, social, professional
- [ ] (5) Future work, (6) personal synopsis, (7) conclusion

**7. References (5%).** 30 or more APA references earn 5; 20 or more earn 4. Each formatting or citation error costs -0.5.
- [ ] **30+ real, recent, verified sources.** Every in-text citation must be in the list, and every list entry must be cited.

## Where the survey goes
One survey can feed three places, if it has these parts:
| Survey part | Thesis place |
|---|---|
| Consent line plus participant background (role, IT/security experience, age range, gender) | 3.4.2 Participants (and elicitation context) |
| Needs and current practice (which features matter, how they check exposure today) | 3.1.1 Requirements elicitation, then FR/NFR priorities |
| After trying ReconAI: SUS (the 10 standard questions) plus feature ratings and comments | 3.4.5 Usability results / acceptance tests |
| Full questions, raw counts and charts | Appendix 8.1 (requirements part) and 8.4 (usability part) |
