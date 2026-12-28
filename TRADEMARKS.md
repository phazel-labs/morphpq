# MorphPQ & Phazel Trademark Guidelines

**Owner:** Phazel Labs (`[Legal Entity — Pre-GA Registration]`)  
**Effective Notice:** Pre-GA Policy (formal trademark registrations planned in target jurisdictions prior to v1.0 General Availability)  
**Contact:** `licensing@morphpq.org`

---

## 1. Legal Basis & Additional Terms (AGPLv3 §7(e) and Apache-2.0 §6)

This repository's open-source licenses (`MIT`, `Apache-2.0`, and `AGPL-3.0-or-later`) grant copyright and patent permissions to inspect, modify, and redistribute code and specifications. **They do NOT grant any trademark, service mark, trade-name, logo, or certification rights.**

- **GNU AGPLv3 Section 7(e) Additional Term:** Pursuant to Section 7(e) of the GNU Affero General Public License v3.0 ([LICENSE-AGPL-3.0](LICENSE-AGPL-3.0)), Phazel Labs expressly **declines to grant any rights under trademark law** for use of Phazel Labs' trade names, trademarks, or service marks in connection with modified versions, forks, or third-party services.
- **Apache License 2.0 Section 6:** Pursuant to Section 6 of the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), no permission is granted to use the trade names, trademarks, service marks, or product names of Phazel Labs, except as required for reasonable and customary use in describing the origin of the work and reproducing the content of the [NOTICE](NOTICE) file.

---

## 2. Protected Marks

The following wordmarks, product names, certification designations, and associated logos (collectively, the **"Marks"**) are owned and controlled by Phazel Labs:

- **`MorphPQ`** (and `MorphPQ Protocol`, `MorphPQ-Suite-1` as a brand/certification identifier)
- **`Phazel`**
- **`Phazel Labs`**
- **`Phazel VPN`**
- **`MorphPQ Certified`**

---

## 3. Permitted Nominative & Interoperability Uses

You do **not** need a separate trademark license for truthful, non-misleading nominative use, including:

1. **Protocol Compatibility Statements:** Truthfully stating that an independent or open-source implementation conforms to the published wire specification (for example: *"Implements the MorphPQ-Suite-1 protocol specification"* or *"Compatible with MorphPQ v1.0"*), provided it does not imply official sponsorship, endorsement, or certification by Phazel Labs.
2. **Unmodified Source & Binary Attribution:** Retaining Phazel Labs' copyright notices and `NOTICE` attributions when redistributing **unmodified** upstream source code or packages strictly in accordance with `LICENSE-MIT`, `LICENSE-APACHE`, or `LICENSE-AGPL-3.0`.
3. **Academic, Audit, and Educational Reference:** Referencing `"MorphPQ"` or `"Phazel Labs"` in peer-reviewed research papers, security audits, benchmarks, technical articles, blog posts, or documentation.

---

## 4. Prohibited Uses & Mandatory Fork Renaming

Without an express written trademark license or certification agreement from Phazel Labs, you **MUST NOT**:

1. **Distribute Modified Forks Under the Marks:** If you modify the source code (including cryptographic primitives, wire shells, authentication logic, or defaults) and redistribute binaries or services, you **MUST** rename your product and remove all Phazel Labs branding so users are never misled into believing the modified version is an official Phazel Labs build.
2. **Market Commercial Services or Apps Under the Marks:** You may not launch or market a VPN app, proxy service, SDK, router firmware, or enterprise product named `"MorphPQ VPN"`, `"MorphPQ Pro"`, `"MorphPQ Enterprise"`, `"Phazel Proxy"`, or any confusingly similar variation on GitHub, Google Play, Apple App Store, domain names, social media, or package registries.
3. **Imply Certification or Official Endorsement:** You may not display `"MorphPQ Certified"`, `"Official MorphPQ"`, or Phazel Labs logos unless you hold a valid, active certification or commercial OEM license from Phazel Labs.
4. **Confuse Users Over Unaudited or Downgraded Implementations:** You may not use `"MorphPQ"` to advertise a protocol variant that introduces RSA into the core handshake, adds cipher-suite downgrade negotiation, or breaks `SPEC.md` security invariants.

---

## 5. "MorphPQ Certified" Conformance Program

Commercial VPN providers, hardware/router OEMs, and enterprise vendors who wish to display the **`MorphPQ Certified`** mark must:

1. Pass the official `MorphPQ-Suite-1` deterministic test-vector suite (`test-vectors/suite1_vectors.json`) and interoperability conformance suite without security downgrades;
2. Maintain compliance with the applicable open-source or commercial license ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)); and
3. Hold an active written trademark/certification authorization from Phazel Labs.

---

## 6. Enforcement & Inquiries

If you discover unauthorized or confusing use of the Marks, or wish to request a written trademark license or `"MorphPQ Certified"` review, contact:

- **Licensing & Trademarks:** `licensing@morphpq.org`
- **Security Impersonation / Malicious Builds:** `security@morphpq.org`
