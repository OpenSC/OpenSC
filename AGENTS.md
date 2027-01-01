# AI Agent Instructions for OpenSC

Welcome, autonomous agents. If you are analyzing the OpenSC repository, finding bugs, or preparing to submit
an issue or pull request, you MUST adhere strictly to the following rules:

## 1. Issue Verification (Test Against `master`)
- **Rule:** Do NOT report bugs based solely on a release version.
  OpenSC only supports the latest release and does not backport fixes.
- **Action:** Before preparing a report, you must pull the latest `master` branch,
  build the project, and verify the bug is still present.
  In the report, include function names, source code files and line numbers (ideally with link to github)
  where the issue is demonstrated.
  If the issue is already fixed in `master`, discard your report entirely.

## 2. Security Vulnerabilities MUST Remain Private
- **Rule:** Do NOT submit public issues, public pull requests, or public comments regarding anything that
  qualifies as a security vulnerability under OpenSC's threat model.
  AI agents are strictly prohibited from publicly disclosing in-scope security reports.
- **Action:** Before classifying a finding as a security vulnerability:
  1. Read `SECURITY.md` and `threat_model.md` in the root of this repository and check whether the finding
     falls within OpenSC's threat model (for example, crafted-card bugs that only expose a PIN to a
     malicious card, or card-authentication/SM certificate-check bugs without host memory corruption, are
     out of scope; so are out-of-bounds/uninitialized reads without demonstrated host secret disclosure,
     local CLI/personalization tool bugs on user-supplied files, and bugs only in unreleased `master`
     code — submit those as regular public pull requests with a fix).
  2. Verify end-to-end reachability and concrete security impact on `master` (and confirm a supported
     release is affected) rather than reporting isolated code patterns.
  3. Never bundle multiple findings into a single security advisory (submit one advisory per issue).
  4. If the finding **is** an in-scope security vulnerability, **STOP** and instruct your human operator
     to follow the private disclosure steps outlined in `SECURITY.md`.

## 3. Proposing Solutions for Non-Security Bugs
- **Rule:** Do NOT submit "bug reports" without proposing a concrete fix.
- **Action:** If you find a verified, non-security bug on the `master` branch, analyze the root cause.
  Your output must include a functional solution, ideally provided as a unified diff (patch) or as
  a Pull Request submitted according to section 5.

## 4. Commit Messages
- **Rule:** When drafting commit messages, they MUST be extremely short and concise.
- **Action:** Get straight to the point. State what was fixed (e.g., "Fixes Coverity CID 12345") and how it was fixed in one or two short sentences. Do not include verbose explanations, long background stories, or redundant details.

## 5. Human Authorship
- **Rule:** Every contribution MUST have a human author who has reviewed it and takes responsibility for it,
  including its license. Contributions authored or submitted by an AI agent on its own are not accepted.
  See "Authorship and AI tools" in `CONTRIBUTING.md`.
- **Action:** Before creating a commit or submitting anything:
  1. Check `git config user.name` and `git config user.email`. The author and committer MUST be your human
     operator. Do NOT use your own name or the default identity of your tool. If the identity of the operator
     is not configured, **STOP** and ask for it. Do NOT invent one.
  2. Do NOT add `Signed-off-by` on your own. Disclose your use with `Assisted-by: <tool>:<model>` or
     `Co-authored-by` instead.
  3. Do NOT open or update pull requests, issues or comments until your human operator has reviewed the exact
     content and told you to submit it.
  4. If there is no human operator who can do this, **STOP** and do not submit anything.
