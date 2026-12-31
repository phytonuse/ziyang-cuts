# Tier 3: Manual Assistive Technology Sign-Off Sheet (PAC 2026 + NVDA)

- **Organization / Brand**: Agency Accessibility QA
- **Document**: Lone Star College 2026 Annual Security Report (Accessible 2-Page Sample)
- **Verification Target**: WCAG 2.1 Level AA & PDF/UA-1 (ISO 14289-1; add `veraPDF --flavour ua2` if contract requires PDF/UA-2)
- **Baseline Test Environment**: Windows 10/11 + **Adobe Acrobat Reader** + **NVDA 2026.3.3** (do NOT sign off using browser PDF previews alone; Chrome/Edge expose tags differently)
- **Out-of-Scope Note**: Dynamic XFA forms (LiveCycle / AEM Forms) require AEM development or HTML web-form migration. JAWS verification is performed only if licensed and scoped separately.

## 1. 10-Minute Human Walkthrough
- [ ] **0–2 min · PAC 2026**: Verify zero errors across `PDF/UA` & `WCAG` tabs; review `AI` tab warnings (advisory only) plus Logical Structure / Screenreader Preview.
- [ ] **2–4 min · Title, Flow & Language**: `NVDA+T` announces a meaningful title (`DisplayDocTitle = true`); multi-column flow reads logically without header/footer interruption; `/Lang` matches primary and embedded foreign phrases.
- [ ] **4–6 min · Structure**: `H` / `1`–`6` navigates complete heading outline with no skipped levels; lists, captions, and footnotes announce with proper semantics.
- [ ] **6–8 min · Tables, Alt & Contrast**: `T` enters complex tables with clear row/column headers; informative visuals carry concise conclusion Alt text; bitmap text meets contrast (checked via Colour Contrast Analyser).
- [ ] **8–9 min · Forms (if applicable)**: `F` announces every field meaningfully; `Tab` / `Shift+Tab`, Arrow keys, and `Space` match visual order and report required/validation cues.
- [ ] **9–10 min · Cross-Viewer & Mobile HTML**: Spot-check Chrome/Edge viewer differences (record in Known Viewer Differences) and confirm 375px mobile HTML companion has zero horizontal scroll.

## 2. Matterhorn 1.1 High-Frequency Human (H) Checks (8 Pitfalls)
- [ ] **Reading Order (`09-001`, `28-001`)**: Tag Tree order and annotation anchors match visual flow (not merely Acrobat visual Reading Order).
- [ ] **Alt vs. ActualText (`13-001`–`13-008`)**: No placeholder filenames (e.g. `image1.png`); text-as-image logos use `ActualText` (`13-008`); grouped graphics share one `<Figure>`.
- [ ] **Artifacts & Pagination (`01-001`, `01-002`, `18-001`, `18-002`)**: Decorative shapes and watermarks marked `/Artifact`; running headers/footers tagged with Header/Footer subtypes; no real body text swallowed.
- [ ] **Headings & Nesting (`14-001`, `14-004`, `14-005`, `09-002`, `09-003`)**: Real `<H1>`–`<H6>` tags (no all-`<P>` pseudo-headings or tables nested inside heading tags).
- [ ] **Tables (`15-001`, `15-002`, `15-004`, `15-005`)**: Data tables use `<TH>` with valid `/Scope` (or `ID`+`Headers` for merged/multi-tier tables); layout grids converted back to `<P>`.
- [ ] **Lists, Captions & Notes (`16-001`–`16-003`, `13-003`, `19-001`, `19-002`)**: Proper `<L>/<LI>/<Lbl>/<LBody>`, valid `ListNumbering`, `<Caption>`, and `<Note>/<Reference>`.
- [ ] **Natural Language (`11-007`)**: Document `/Lang` and `<Span>` overrides prevent wrong-language spelling.
- [ ] **Color, Title & OCR (`04-001`, CP 04)**: Meaning is not conveyed by color alone; OCR digits/names (e.g. `0` vs `O`) verified against source scan; metadata title is descriptive.

## 3. AcroForm 10-Point Check (Skip if No Interactive Fields)
- [ ] Unique, descriptive `/TU` Tooltip (meaning + required + format); never rely on internal Field Name `/T`.
- [ ] `/Tabs /S` set and widget sequence in Tag Tree matches `Tab` / `Shift+Tab` order.
- [ ] Every widget OBJR sits in its own `<Form>` tag; static prompt text stays outside.
- [ ] Non-radio `/T` internal field names are unique (prevents silent cross-page mirroring).
- [ ] `/Ff` flags set accurately (`Required` paired with text cue, `ReadOnly`, `Multiline`, `Password`).
- [ ] Radio groups share `/T` with distinct export values & per-option `/TU`; checkboxes stay independent.
- [ ] Choice fields (`/Ch` `/Opt`) use human-readable labels and an explicit empty default option.
- [ ] Static drawn underlines/boxes marked `/Artifact` to prevent double-reading.
- [ ] No focus-hijacking auto-tab, modal alert loops, flashing (CP 03), or key-speed scripts (CP 29).
- [ ] Acrobat Reader + NVDA baseline verified; Chrome/Edge & dynamic XFA limits documented.

## 4. DOJ 2026-04-20 IFR Scoping Boundary (91 FR 20902)
> Under DOJ's April 20, 2026 Interim Final Rule, proactive WCAG 2.1 Level AA deadlines are **April 26, 2027** (population 50,000+) or **April 26, 2028** (under 50,000 & special districts), while technical standards and existing obligations did **not** change.
> - **Active documents** (still used to apply for, access, or participate in a service, or updated/reposted post-deadline, or vendor-produced under contract per `28 CFR § 35.201(c)`) must conform regardless of upload year or folder name.
> - **Preexisting (`§ 35.201(b)`) & Archived (`§ 35.201(a)` / `§ 35.104`) exceptions** apply only to unaltered, inactive legacy items (archives must satisfy all 4 prongs in a dedicated, clearly labeled archive area).
> - **Ongoing duty (`28 CFR § 35.160`)**: Effective-communication obligations still require providing an accessible copy upon request even for exempt files.
> - *Disclaimer: Technical scoping guidance only, not legal advice; confirm final exception eligibility with your City Attorney / legal counsel.*

## Reviewer Sign-Off
- **Reviewer Name / Credential**: ________________________
- **Date**: ________________________
- **Result**: [ ] Approved for Publication   [ ] Returned for Revision
