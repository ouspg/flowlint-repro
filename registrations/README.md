# Preregistrations

Each registration froze a flowlint release before the datasets it names were opened. The
releases are tags of ouspg/flowlint; the tarball sums are those filed with the
registrations.

| Record | Date | flowlint | Commit | Tarball sha256 | Opened |
|---|---|---|---|---|---|
| osf.io/hq56k | 2 Nov 2026 | v1 | 306086e | 8f94f7cb10ada8f569a057e930e7ad731aaba1fc1be5fe9b2a5fc8e230a00033 | CSE-CIC-IDS2018 |
| osf.io/3xmbp | 3 Nov 2026 | v2 | 5a085e5 | 6481d1b611e7ee7141c6c35ac3a49e2234f76566146e6db509ca3cbbd302c4f3 | CIC-DDoS2019, InSDN, CIPMAIDS2023-1, CRCDDoS2022, CIC-IoT2023 |
| osf.io/qtynj | 4 Nov 2026 | v3-l2 | e8b1ab3 | 905805ebc4fc15697026e9a8be2123190d7601755a16fbf98cb17833a6d4bb0c | Level 2 on the above and Liu et al.'s releases |
| osf.io/r94pw | 5 Nov 2026 | v3-ntl | 6dad4e0 | e3fe96e523b921949b60aac4d50a57c55c7738fe1ee48404b6d8e22010875cc1 | BCCC-CIC-IDS2017 |
| osf.io/tbrxe | 10 Nov 2026 | v4.0 | f8b63fc | e19819fbb8a436f476c1778d986dc2456463d62c1f3b94fa52ef889140754b96 | CIC-IDS2017 captures re-extracted, BCCC-CSE-CIC-IDS2018, HIKARI-2021 |

Point releases between registrations (v1.0.1 311b6db, v2.0.1 ea817e1, v2.0.2 18f2599) fixed
readers and resource limits; the paper's supplement lists what each changed and which reruns
used them. v4.1 (tag `v4.1`, 2fafef1) is unregistered: the fixes found by osf.io/tbrxe, tested
afterward (`reports/v4.1/verdict-diff-vs-v4.0.txt`). v4.2 (tag `v4.2`, 2fa2c96) is unregistered too: fixes from code reviews and the new
check E13 (`reports/v4.2/verdict-diff-vs-v4.1.txt`).
