# MorphPQ Individual & Corporate Contributor License Agreement (CLA v1.0)

**Project:** MorphPQ (`https://morphpq.org` · `https://github.com/phazel-labs/morphpq`)  
**Steward / Project Owner:** Phazel Labs (`licensing@morphpq.org`)  
**Model:** Harmony-Style Contributor License Agreement (`HA-CLA-I` / `HA-CLA-E`, Outbound Relicensing Grant — **Not** a Copyright Assignment)

---

## Why MorphPQ Uses a Contributor License Agreement

MorphPQ uses a **Hybrid Open-Core License Architecture** ([LICENSE](LICENSE)):
- **Layer 1 (`morphpq-core`, `morphpq-auth`, `SPEC.md`, `test-vectors/`, `formal-proofs/`):** Permissively licensed under **`MIT OR Apache-2.0`** (with any future Linux kernel module distributed under `GPL-2.0-only`).
- **Layer 2 (`morphpq-wire`, `morphpq-cli`, `morphpq-ffi`):** Dual-licensed under **`AGPL-3.0-or-later`** for the Free and Open Source Software (FOSS) community **OR** a separate **`LicenseRef-MorphPQ-Commercial`** license ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)) for proprietary OEM/App Store integrations.

Under international copyright law, offering a dual-licensed codebase under both `AGPL-3.0-or-later` and a Commercial License requires that the Project Owner hold explicit permission from every contributor to distribute their contributions under both licensing tracks. **Under this CLA, you retain 100% ownership of your copyright** while granting Phazel Labs a non-exclusive license to distribute your Contribution under MorphPQ's open-source and commercial licenses.

---

## Part I — Individual Contributor License Agreement (ICLA)

By submitting a Contribution (including any pull request, patch, source code, formal proof, test vector, or documentation) to a MorphPQ repository maintained by Phazel Labs, and signing via the automated GitHub CLA check or sending a signed statement to `licensing@morphpq.org`, **You** accept and agree to the following terms:

### 1. Definitions
- **"You" (or "Your")** means the copyright owner or legal entity authorized by the copyright owner that is entering into this Agreement with Phazel Labs ("Project Owner").
- **"Contribution"** means any original work of authorship, including any modifications or additions to an existing work, intentionally submitted by You to the Project Owner for inclusion in, or documentation of, any MorphPQ product or repository.
- **"Submitted"** means any form of electronic, verbal, or written communication sent to the Project Owner or its representatives, including GitHub pull requests, issues, mailing lists, and code review systems.

### 2. Retention of Ownership & Grant of Copyright License
You retain full copyright ownership of Your Contributions. Subject to the terms and conditions of this Agreement, You hereby grant to Phazel Labs (and its successors and assigns) and to recipients of software distributed by Phazel Labs a **perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license** to:
1. Reproduce, prepare derivative works of, publicly display, publicly perform, distribute, and sublicense Your Contributions and such derivative works; and
2. Distribute and relicense Your Contributions as part of MorphPQ under:
   - Free and Open Source Software licenses, including **`MIT`**, **`Apache-2.0`**, **`AGPL-3.0-or-later`**, and (for kernel-space implementations) **`GPL-2.0-only`**; **AND**
   - Phazel Labs' proprietary or commercial licenses (`LicenseRef-MorphPQ-Commercial`).

**Inbound / Outbound FOSS Guarantee:** For any Contribution merged into the public MorphPQ FOSS repository, Phazel Labs commits that the merged Contribution will always remain available to the public under an OSI- and FSF-approved Free and Open Source Software license (`MIT OR Apache-2.0` for Layer 1; `AGPL-3.0-or-later` for Layer 2).

### 3. Grant of Patent License
Subject to the terms and conditions of this Agreement, You hereby grant to Phazel Labs and to recipients of software distributed by Phazel Labs a **perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable (except as stated in this section) patent license** to make, have made, use, offer to sell, sell, import, and otherwise transfer the Contribution, where such license applies only to those patent claims licensable by You that are necessarily infringed by Your Contribution(s) alone or by combination of Your Contribution(s) with the MorphPQ work to which such Contribution(s) were submitted. If any entity institutes patent litigation against You or any other entity (including a cross-claim or counterclaim in a lawsuit) alleging that Your Contribution, or the Work to which You have contributed, constitutes direct or contributory patent infringement, then any patent licenses granted to that entity under this Agreement for that Contribution or Work shall terminate as of the date such litigation is filed.

### 4. Representations
You represent that:
1. You are legally entitled to grant the above copyright and patent licenses.
2. Each of Your Contributions is Your original creation (or You have verified that any third-party material included is clearly identified and licensed under `MIT`, `Apache-2.0`, `BSD-3-Clause`, or `ISC` terms compatible with both Layer 1 and Layer 2).
3. **Employer Rights:** If Your employer(s) hold rights to intellectual property that You create (such as through an employment agreement or applicable work-for-hire law), You represent that You have received written permission to submit Contributions on behalf of that employer, that Your employer has waived such rights for Your Contributions to MorphPQ, or that Your employer has executed a Corporate CLA (Part II below).

### 5. Disclaimer of Warranty & No Support Obligation
You are not expected to provide support for Your Contributions, except to the extent You desire to provide support. Unless required by applicable law or agreed to in writing, You provide Your Contributions on an **"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND**, either express or implied, including, without limitation, any warranties or conditions of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A PARTICULAR PURPOSE.

---

## Part II — Corporate / Entity Contributor License Agreement (CCLA)

When an employee or contractor submits Contributions authored within the scope of employment or contract for a company, university, foundation, or other legal entity:

1. An authorized officer or legal representative of the entity must execute this Agreement on behalf of the entity by sending a signed CCLA Schedule listing the entity's legal name, registered address, point of contact, and authorized GitHub usernames/email domains to **`licensing@morphpq.org`**.
2. Upon execution, the terms of Sections 1 through 5 of Part I apply directly to the Legal Entity and cover all Contributions submitted by its designated employees and agents.

---

## How to Sign Off a Pull Request

1. Add a standard DCO sign-off trailer to every commit (`git commit -s`):
   ```text
   Signed-off-by: Full Name <email@example.com>
   ```
2. On your first pull request to `morphpq`, add the following comment (or complete the automated CLA check prompt):
   ```text
   I have read the MorphPQ Contributor License Agreement (CLA.md) and I hereby sign and agree to its terms (ICLA v1.0).
   ```
