- Patch requests now list the lines in a work item's directory that hard-code a classical artifact size:
  `len(sig) != 64`, `[64]byte`, `[u8; 64]`, `make([]byte, 64)`, `"64s"` pack formats, `sig[:64]`, and
  the library constants `ed25519.SignatureSize` / `SIGNATURE_LENGTH`. A cookie set in a file that signs
  is also listed, since a hybrid signature in base64 exceeds the 4 KiB per-cookie limit. The model is
  told to fix each one in the same patch, or to keep the hybrid artifact out of an external limit. This
  is a line-level heuristic, not cross-file data flow. Prompts with no such lines are byte-identical.
