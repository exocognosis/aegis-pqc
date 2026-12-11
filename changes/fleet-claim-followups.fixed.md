- Fleet claims: closing a claim (`code_shipped` / `hold`) is idempotent and is repaired on the next
  `aegis_fleet_claim` after a crash; a claim is not written if the service was shipped or held at the same head
  meanwhile; a resumed claim lists only the items still without a result (plus `done`); status marks expired claims;
  the recorded bundle hash is of exactly the bytes written.
