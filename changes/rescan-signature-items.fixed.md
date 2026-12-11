- The post-patch re-scan judges signature work items only. A key-agreement (X25519) item was held on an untouched
  Ed25519 signer in the same file, which belongs to another work item and which no X25519 patch can clear (found in a
  live run on FoundationAgents/foundation-protocol). Signature items keep the same check.
