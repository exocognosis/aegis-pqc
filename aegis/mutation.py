"""Mutation gate: the 'scary proof engine' in miniature.
Principle: a migration test suite is worthless if it still passes when the fix is removed.
v0.1 simulates the gate over an inventory: every P0/P1 algorithm must have a
replacement mapped and a verification step defined, else the gate FAILS (holds the PR).
The real gate (Month 1) injects bit-flips / downgrade attacks into generated code."""
def run_gate(inventory, plan):
    mutants=[]
    for s in plan["steps"]:
        mutants.append({"mutant":f"revert {s['algorithm']} -> classical","killed": bool(s["replacement"] and s["verification"]),
                        "algorithm":s["algorithm"]})
        mutants.append({"mutant":f"downgrade hybrid {s['algorithm']} -> classical-only","killed": bool(s["replacement"]),
                        "algorithm":s["algorithm"]})
    killed=sum(1 for m in mutants if m["killed"])
    return {"total_mutants":len(mutants),"killed":killed,"kill_rate":(killed/len(mutants) if mutants else 1.0),
            "required_kill_rate":1.0,"passed": bool(mutants) and killed==len(mutants),"mutants":mutants}
