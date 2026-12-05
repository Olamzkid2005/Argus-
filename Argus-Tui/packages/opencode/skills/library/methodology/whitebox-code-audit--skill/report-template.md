# Vulnerability Report

---

## Report Header

**Target Repository:** [name / URL]
**Classification:** [Systems/Kernel | Browser/Sandbox | Native | Distributed | Proxy/Gateway | Web App | Java | .NET | CLI | PowerShell | CI/CD | Container | Cloud | Parsers | Serialization | Sandbox]
**Audit Date:** [YYYY-MM-DD]
**Scope:** [full repo | specific component | specific commit range]
**Methodology:** [list of loaded reference files]

---

## Summary

[Write 2-4 sentences in natural prose explaining what the target does, what you found, and why it matters. This should read like the opening paragraph of a bug bounty report, not a list of bullet points. Be specific about the vulnerability class and its real-world impact.]

---

## Root Cause Analysis

[Explain the root cause in flowing natural language. Describe what the code does, where the assumption breaks, and how the flaw manifests. Use an ASCII diagram if it helps illustrate the architecture or data flow, but keep the surrounding explanation in prose.]

[Then walk through the exploit path as a numbered list. Each step should reference exact file paths and line numbers. Write each step as a complete sentence that a human can follow.]

1. [First thing that happens, with file:line reference]
2. [Next step in the chain, with file:line reference]
3. [Continue until the vulnerability manifests]

---

## Proof of Concept

This section must contain real, runnable exploit code. No pseudocode. No theoretical walkthroughs. The reader must be able to copy-paste every command and script, execute them in order, and see the vulnerability trigger on the first attempt.

### Environment Setup

[Provide exact commands to get the vulnerable target running. Include clone, build, and run commands. If the exploit requires auxiliary infrastructure (a malicious server, a database, a container), provide the complete, runnable setup code here.]

**Building the target:**
```bash
[Exact clone + build commands, e.g.:]
[git clone https://github.com/org/repo.git && cd repo]
[./gradlew build -x test  OR  mvn package -DskipTests  OR  npm install && npm run build]
```

**Setting up auxiliary infrastructure (if needed):**
[If the exploit requires a malicious server, a mock service, a crafted config file, or similar, provide the COMPLETE runnable code. Example: a Python HTTP server that sends a malicious response, a Docker Compose file that spins up the required services, a shell script that creates the attack environment.]

```python
# malicious_server.py  (or whatever is needed)
[Complete, runnable script — not a skeleton or pseudocode]
```

### Exploit Payload / Code

[Provide the actual exploit. This is the malicious input, crafted request, exploit script, or attack program that triggers the vulnerability. It must be complete and runnable.]

```
[The actual exploit code, payload, crafted input file, or attack script]
```

### Steps to Reproduce

[Numbered steps. Each step is an exact command or action. After each command, show the expected output and annotate what just happened and why the next step works.]

**Step 1: [Setup action]**
[Brief explanation of what this step does]
```bash
[Exact command]
```
Expected output:
```
[What the user should see]
```

**Step 2: [Trigger action]**
[Brief explanation, including what is happening internally at this point in the code path]
```bash
[Exact command]
```
Expected output:
```
[What the user should see]
```

**Step 3: [Verify exploitation]**
[Explain what observable proof confirms the exploit succeeded]
```bash
[Exact verification command]
```
Expected output:
```
[The concrete evidence: overwritten file contents, leaked secret, smuggled response, privilege escalation, etc.]
```

[After the steps, write a short paragraph explaining what the user observed and why it confirms the vulnerability. Reference the code path from the Root Cause Analysis to connect the dots.]

---

## Real-World Attack Scenarios

[Do not just describe impact abstractly. Write at least one concrete, realistic attack scenario showing how this would be weaponized in production. Walk through the full chain: attacker position, exploit trigger, what happens next, final impact.]

### Scenario A: [Descriptive name]

[Walk through a realistic production attack chain in numbered steps. If the vulnerability can be chained with common adjacent issues (CRLF injection, SSRF, config injection, supply chain compromise), describe the full chain with specifics. Include the attacker's starting position and capabilities.]

1. [Attacker does X]
2. [This causes Y in the vulnerable component]
3. [Which results in Z impact to the victim]

### Scenario B: [Descriptive name] (if applicable)

[Second realistic scenario, different attacker position or chain]

---

## Impact

[Write 1-2 paragraphs in natural prose describing the real-world impact based on the scenarios above. Describe concrete damage, not abstract CIA triad ratings.]

**Impact Summary:**
- [One-line impact 1]
- [One-line impact 2]
- [One-line impact 3]

---

## Remediation

[Describe the recommended fix in natural language. If a code-level patch is clear, provide it as a diff.]

```diff
[Patch diff here]
```

[If there are short-term mitigations or long-term architectural recommendations, describe them in prose below the diff.]

---

## Validation Checklist

- [ ] Attacker input comes from a genuinely untrusted, externally accessible source (not config/env/classpath/admin)
- [ ] Full code path traced from that untrusted input to vulnerable sink
- [ ] No hidden mitigations found that would block exploitation
- [ ] Preconditions verified as realistic in default/standard deployment
- [ ] Precondition Power Test passed: precondition does NOT already grant equal/greater access than the exploit
- [ ] If target is a library: finding is exploitable through realistic caller usage, not hypothetical misuse
- [ ] PoC is real, runnable exploit code (not theoretical steps)
- [ ] Expected output documented at each step
- [ ] At least one real-world attack scenario with concrete chain
- [ ] Finding meets bug bounty rewardable bar (High/Critical)

---

## Limitations

[Document any assumptions made during analysis, areas not fully covered, and anything that warrants further investigation. Write in plain sentences.]
