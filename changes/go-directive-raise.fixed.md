- A Go dependency Aegis adds itself may raise go.mod's `go` directive when the module requires it (every circl release
  with ML-DSA needs go >= 1.22; a live run on cristalhq/jwt at go 1.19 was refused by Aegis's own manifest rules).
  Only one directive moved up is accepted, only for Aegis's own `go get` (a model's diff is checked without it), and
  `GOTOOLCHAIN=local` keeps it at or below the sandbox image's toolchain. The change is in the signed dependency record.
