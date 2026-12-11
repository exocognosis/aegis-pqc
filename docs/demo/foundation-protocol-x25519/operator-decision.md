# Operator decision on the escalation (result 1)

The agent stopped after result 1 and named three options (escalation-note.md). The operator chose the third:
change the re-scan so a key-agreement item is not judged on another item's signature sites. This is an engine bug, not
a patch problem: the flagged site (fp/core/cryptor.py:55, Ed25519SignerVerifier.sign) belongs to work item wi-e305e9d5,
and no X25519 patch can clear it.

- Fix: aegis-pqc commit 7c1e3d2 ("post-patch re-scan judges signature work items only"), with a regression test.
- Action: the engine checkout in this run (aegis-src, editable install) moved from 92fd25b to 7c1e3d2, and the agent's
  submission 1 was resubmitted unchanged as attempt 2 by the operator, not by the agent. No model was called.
