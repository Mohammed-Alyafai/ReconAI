# ReconAI survey: ready to copy into Google Forms or Microsoft Forms

**Form title:** ReconAI – Attack Surface Assessment Tool: User Needs and Usability Survey

**Form description (paste at the top):**
> This survey is part of my final-year project (Bachelor of ICT, Bahrain Polytechnic). ReconAI is a
> tool that finds an organisation's internet-facing systems, checks them for security weaknesses and
> explains the results with AI. The survey takes about 8 minutes. It is anonymous: no names, emails or
> organisation names are collected. Answers are used only for my thesis and are reported as totals.
> You may stop at any time.

How to run it:
- Participants first answer Sections 1–3.
- Then they try ReconAI (or watch you use it live) on the demo assessment `mtt-demo.gov.example` and do the tasks in Section 4.
- Then they answer Sections 4–6.

Aim for **10 or more** responses.

Legend: `(R)` = required. The `→` after each section shows where its answers go in the thesis.

---

## Section 1 – Consent → Ethics / LESPI
1. I have read the description above and agree to take part. `(R)`
   ○ Yes, I agree  ○ No (the form ends)

## Section 2 – About you → 3.4.2 Participants
2. Which best describes your role? `(R)`
   ○ Cybersecurity professional  ○ IT / network / system administrator  ○ Software developer
   ○ IT manager  ○ ICT student  ○ Lecturer / academic  ○ Other: ____
3. How many years of experience do you have in IT or cybersecurity? `(R)`
   ○ None (student)  ○ Less than 1  ○ 1–3  ○ 4–7  ○ More than 7
4. How would you rate your cybersecurity knowledge? `(R)`
   ○ Beginner  ○ Intermediate  ○ Advanced  ○ Expert
5. Age range `(R)`
   ○ 18–24  ○ 25–34  ○ 35–44  ○ 45 or over  ○ Prefer not to say
6. Gender `(R)`
   ○ Male  ○ Female  ○ Prefer not to say
7. What type of organisation do you work or study in?
   ○ Government  ○ Private company  ○ Bank / financial  ○ Education  ○ Not working  ○ Other: ____

## Section 3 – Current practice and needs → 3.1.1 Requirements elicitation, FR/NFR priorities
8. Does your organisation regularly check what it exposes to the internet (websites, servers, open ports)? `(R)`
   ○ Yes, continuously  ○ Yes, sometimes (e.g. yearly penetration test)  ○ No  ○ I don't know
9. Which tools or methods have you used for this? (tick all that apply)
   ☐ Nmap  ☐ Shodan / Censys  ☐ Commercial attack-surface platform (e.g. Tenable, Microsoft Defender EASM)
   ☐ Vulnerability scanner (e.g. Nessus, OpenVAS)  ☐ External penetration-test company  ☐ Manual checking
   ☐ None  ☐ Other: ____
10. What are the main problems with these methods? (tick all that apply)
   ☐ Too expensive  ☐ Too technical / hard to use  ☐ Too many results, hard to prioritise
   ☐ Results not explained clearly  ☐ False positives  ☐ Slow  ☐ Data sent to a third party
   ☐ No problems  ☐ Other: ____
11. How important is each feature to you? `(R)`
   *(grid; columns: 1 Not important · 2 · 3 · 4 · 5 Very important)*
   - Finding all subdomains / hosts of a domain
   - Finding open ports and services
   - Detecting software versions and matching known vulnerabilities (CVEs)
   - Highlighting vulnerabilities that are actively exploited (CISA KEV)
   - Checking TLS certificates (expired, wrong host, self-signed)
   - Checking email security (SPF, DMARC)
   - A visual map of how an attacker could move through the systems (attack paths)
   - A prioritised "fix these first" plan
   - Plain-language AI explanation of the results
   - Comparing two scans to see what was fixed
   - PDF reports for managers and technical staff
   - Confirming results with a second independent tool (e.g. Nmap)
12. If an AI explains the results, which do you prefer? `(R)`
   ○ Local AI on my own computer (private, slower)  ○ Cloud AI (faster, data leaves the computer)
   ○ Let me choose each time  ○ I don't want AI explanations
13. How important is it that the tool scans only targets you are authorised to scan, and blocks private/internal addresses? `(R)`
   ○ Not important  ○ Somewhat important  ○ Important  ○ Very important
14. What is the longest acceptable time for one domain scan? `(R)`
   ○ Under 2 minutes  ○ 2–5 minutes  ○ 5–15 minutes  ○ Longer is fine if results are better

## Section 4 – Trying ReconAI → 3.4.4 Acceptance tests
Tasks (on `mtt-demo.gov.example`, synthetic demo data):
- T1 Start a new scan (open the dialog and choose a mode)
- T2 Find the most dangerous finding
- T3 Open the 3D attack map and replay an attack path
- T4 Find the first item in the fix plan
- T5 Read the AI analyst summary
- T6 Use the Changes tab to see what was fixed
- T7 Download a PDF report

15. Which tasks could you complete **without help**? `(R)`
   ☐ T1  ☐ T2  ☐ T3  ☐ T4  ☐ T5  ☐ T6  ☐ T7
16. Which task was the hardest?
   ○ T1 ○ T2 ○ T3 ○ T4 ○ T5 ○ T6 ○ T7 ○ None were hard
17. Rate each part of ReconAI `(R)`
   *(grid; columns: 1 Very poor · 2 · 3 · 4 · 5 Excellent)*
   - Overview page
   - 3D attack map
   - Findings list and details
   - Attack paths
   - Fix plan
   - AI analyst explanation
   - Changes between scans
   - PDF report
18. "I trust the results ReconAI shows, because it shows the evidence and where tools disagree." `(R)`
   ○ Strongly disagree ○ Disagree ○ Neutral ○ Agree ○ Strongly agree
19. "The AI explanation helped me understand the risk better than the raw findings alone." `(R)`
   ○ Strongly disagree ○ Disagree ○ Neutral ○ Agree ○ Strongly agree

## Section 5 – System Usability Scale (SUS) → 3.4.5 Usability results
Brooke (1996), the standard 10 items. Do not change the wording or the order.
*(each 1 Strongly disagree · 2 · 3 · 4 · 5 Strongly agree)* `(R)`
20. I think that I would like to use this system frequently.
21. I found the system unnecessarily complex.
22. I thought the system was easy to use.
23. I think that I would need the support of a technical person to be able to use this system.
24. I found the various functions in this system were well integrated.
25. I thought there was too much inconsistency in this system.
26. I would imagine that most people would learn to use this system very quickly.
27. I found the system very cumbersome to use.
28. I felt very confident using the system.
29. I needed to learn a lot of things before I could get going with this system.

## Section 6 – Final comments → Discussion, Future work
30. How likely are you to recommend ReconAI to an organisation? `(R)`
   *(0 Not at all likely … 10 Extremely likely)*
31. What did you like most about ReconAI?
32. What should be improved or added?
33. Any other comments?

---

### Notes for the analysis (for later)
- **SUS score:** for odd items (20, 22, 24, 26, 28) take answer − 1. For even items (21, 23, 25, 27, 29) take 5 − answer. Add these up and multiply by 2.5, giving 0–100. About 68 is average.
- Q11 average importance ranks the requirements (MoSCoW).
- Q15 completion rate per task gives the acceptance pass rate.
- **Reference:** Brooke, J. (1996). SUS: A "quick and dirty" usability scale. In P. W. Jordan, B. Thomas,
  B. A. Weerdmeester & I. L. McClelland (Eds.), *Usability evaluation in industry* (pp. 189–194). Taylor & Francis.
  *(We still verify this reference together before using it.)*
