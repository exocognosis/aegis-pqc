//! Exhaustive (bounded) model check of the classical -> hybrid -> PQC transition state machine (ADR 0001 Phase 2).
//!
//! Endpoint phases, in rollout order. Each phase fixes what an endpoint offers (in preference order) and accepts:
//!   0 C   classical            offer [c]      accept {c}
//!   1 H1  hybrid-preferred     offer [h, c]   accept {h, c}
//!   2 H2  hybrid-required      offer [h]      accept {h}
//!   3 P1  pqc-preferred        offer [p, h]   accept {p, h}
//!   4 P2  pqc-required         offer [p]      accept {p}
//! Key-establishment kinds: c (classical), h (hybrid), p (pure ML-KEM). h and p are both quantum-safe.
//!
//! Negotiation: the server picks, in its own preference order, the first kind that the client offered and the
//! server accepts; the client accepts the result only if it is in its own accept set. An active attacker may strip
//! any non-empty subset of the client's offer. The server authenticates the transcript (TLS 1.3 CertificateVerify /
//! Finished; SSH exchange-hash signature), so tampering is detected unless the attacker can forge the server's
//! signature: a quantum attacker against classical authentication.
//!
//! Properties (all checked exhaustively; the counterexample sets are part of the expected result):
//!   P1 agreement      every completed run selects a kind both endpoints accept.
//!   P2 downgrade      a completed run selects a weaker kind than the honest run would IFF the attacker is quantum,
//!                     authentication is classical, and both endpoints still accept classical. With PQC
//!                     authentication, or once either side stops accepting c, no downgrade exists.
//!   P3 rollout        for a fleet of 2 clients x 2 servers starting all-C, under the "accept before require" rule
//!                     (a step is allowed only if every client/server pair keeps a common accepted kind) every
//!                     reachable state is deadlock-free and all-P2 is reachable. Without the rule a deadlocked state
//!                     is reachable (a shortest counterexample trace is reported).

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize)]
pub enum Kind {
    C,
    H,
    P,
}

impl Kind {
    pub fn quantum_safe(self) -> bool {
        self != Kind::C
    }
}

pub const PHASES: [&str; 5] = ["C", "H1", "H2", "P1", "P2"];

pub fn offer(phase: usize) -> &'static [Kind] {
    match phase {
        0 => &[Kind::C],
        1 => &[Kind::H, Kind::C],
        2 => &[Kind::H],
        3 => &[Kind::P, Kind::H],
        _ => &[Kind::P],
    }
}

pub fn accepts(phase: usize, k: Kind) -> bool {
    offer(phase).contains(&k)
}

fn server_pick(server: usize, client_offer: &[Kind]) -> Option<Kind> {
    offer(server).iter().copied().find(|k| client_offer.contains(k))
}

/// Honest negotiation (no attacker).
pub fn honest(client: usize, server: usize) -> Option<Kind> {
    server_pick(server, offer(client)).filter(|k| accepts(client, *k))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
pub enum Attacker {
    None,
    Classical,
    Quantum,
}

#[derive(Serialize, Debug, PartialEq, Eq, Clone)]
pub struct Downgrade {
    pub client: &'static str,
    pub server: &'static str,
    pub auth_pq: bool,
    pub attacker: Attacker,
    pub honest: Option<Kind>,
    pub forced: Kind,
}

/// All outcomes an attacker can force for one configuration: Some(kind) completed runs (undetected), None aborted.
fn attacked_outcomes(client: usize, server: usize, auth_pq: bool, att: Attacker) -> BTreeSet<Option<Kind>> {
    let full = offer(client);
    let mut out = BTreeSet::new();
    for mask in 1u32..(1 << full.len()) {
        let sent: Vec<Kind> = full.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0).map(|(_, k)| *k).collect();
        let tampered = sent.len() != full.len();
        let detected = tampered && match att {
            Attacker::None => unreachable!(),
            Attacker::Classical => true,
            Attacker::Quantum => auth_pq,
        };
        let r = server_pick(server, &sent).filter(|k| accepts(client, *k));
        out.insert(if detected { None } else { r });
    }
    out
}

#[derive(Serialize, Debug)]
pub struct Rollout {
    pub rule: &'static str,
    pub states_explored: usize,
    pub deadlocked_states: usize,
    pub all_pqc_required_reachable: bool,
    pub shortest_deadlock_trace: Option<Vec<String>>,
}

type Fleet = [usize; 4]; // clients 0,1 ; servers 2,3

fn fleet_ok(f: &Fleet) -> bool {
    (0..2).all(|c| (2..4).all(|s| honest(f[c], f[s]).is_some()))
}

fn fmt(f: &Fleet) -> String {
    format!("c1={} c2={} s1={} s2={}", PHASES[f[0]], PHASES[f[1]], PHASES[f[2]], PHASES[f[3]])
}

pub fn rollout(guarded: bool) -> Rollout {
    let start: Fleet = [0; 4];
    let mut prev: BTreeMap<Fleet, Option<Fleet>> = BTreeMap::from([(start, None)]);
    let mut q = VecDeque::from([start]);
    let mut first_dead: Option<Fleet> = None;
    while let Some(f) = q.pop_front() {
        if !fleet_ok(&f) {
            first_dead.get_or_insert(f);
            continue; // a deadlocked fleet is terminal for the check
        }
        for i in 0..4 {
            if f[i] == 4 {
                continue;
            }
            let mut g = f;
            g[i] += 1;
            if guarded && !fleet_ok(&g) {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(e) = prev.entry(g) {
                e.insert(Some(f));
                q.push_back(g);
            }
        }
    }
    let dead = prev.keys().filter(|f| !fleet_ok(f)).count();
    let trace = first_dead.map(|mut f| {
        let mut t = vec![fmt(&f)];
        while let Some(Some(p)) = prev.get(&f) {
            t.push(fmt(p));
            f = *p;
        }
        t.reverse();
        t
    });
    Rollout {
        rule: if guarded { "accept-before-require" } else { "unrestricted" },
        states_explored: prev.len(),
        deadlocked_states: dead,
        all_pqc_required_reachable: prev.contains_key(&[4; 4]),
        shortest_deadlock_trace: trace,
    }
}

#[derive(Serialize, Debug)]
pub struct ModelReport {
    pub tool: &'static str,
    pub check: &'static str,
    pub configurations: usize,
    pub distinct_outcomes: usize,
    pub p1_agreement: bool,
    pub p2_downgrade_iff_quantum_and_classical_auth: bool,
    pub p2_downgrades: Vec<Downgrade>,
    pub p3_guarded: Rollout,
    pub p3_unrestricted: Rollout,
    pub p3_holds: bool,
    pub all_properties_hold: bool,
    pub exit_code: i32,
}

pub fn check() -> ModelReport {
    let (mut configs, mut runs, mut p1, mut p2_iff) = (0, 0, true, true);
    let mut downgrades = Vec::new();
    for c in 0..5 {
        for s in 0..5 {
            let h = honest(c, s);
            if let Some(k) = h {
                p1 &= accepts(c, k) && accepts(s, k);
            }
            for auth_pq in [false, true] {
                for att in [Attacker::Classical, Attacker::Quantum] {
                    configs += 1;
                    let outs = attacked_outcomes(c, s, auth_pq, att);
                    runs += outs.len();
                    let mut downgraded = false;
                    for o in &outs {
                        if let Some(k) = o {
                            p1 &= accepts(c, *k) && accepts(s, *k);
                            let weaker = h.is_some_and(|hk| hk.quantum_safe() && !k.quantum_safe());
                            if weaker {
                                downgraded = true;
                                downgrades.push(Downgrade { client: PHASES[c], server: PHASES[s], auth_pq,
                                    attacker: att, honest: h, forced: *k });
                            }
                        }
                    }
                    let predicted = att == Attacker::Quantum && !auth_pq && accepts(c, Kind::C) && accepts(s, Kind::C)
                        && h.is_some_and(|k| k.quantum_safe());
                    p2_iff &= downgraded == predicted;
                }
            }
        }
    }
    let g = rollout(true);
    let u = rollout(false);
    let p3 = g.deadlocked_states == 0 && g.all_pqc_required_reachable && u.deadlocked_states > 0;
    let all = p1 && p2_iff && p3;
    ModelReport {
        tool: "aegis-core",
        check: "model-check",
        configurations: configs,
        distinct_outcomes: runs,
        p1_agreement: p1,
        p2_downgrade_iff_quantum_and_classical_auth: p2_iff,
        p2_downgrades: downgrades,
        p3_guarded: g,
        p3_unrestricted: u,
        p3_holds: p3,
        all_properties_hold: all,
        exit_code: if all { 0 } else { 1 },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_properties_hold() {
        let r = check();
        assert!(r.p1_agreement && r.p2_downgrade_iff_quantum_and_classical_auth && r.p3_holds, "{r:#?}");
        assert_eq!(r.configurations, 100);
    }

    #[test]
    fn downgrade_exists_only_in_the_hybrid_preferred_overlap() {
        let r = check();
        // Only H1 accepts both h and c, so the only downgradable pair is (H1, H1) with classical auth.
        assert!(!r.p2_downgrades.is_empty());
        assert!(r.p2_downgrades.iter().all(|d| d.client == "H1" && d.server == "H1" && !d.auth_pq
            && d.attacker == Attacker::Quantum && d.forced == Kind::C));
    }

    #[test]
    fn unguarded_rollout_deadlocks_and_guarded_does_not() {
        let u = rollout(false);
        let t = u.shortest_deadlock_trace.unwrap();
        assert_eq!(t.first().unwrap(), "c1=C c2=C s1=C s2=C");
        assert_eq!(t.len(), 3, "shortest: one side flips twice past the other: {t:?}");
        let g = rollout(true);
        assert_eq!(g.deadlocked_states, 0);
        assert!(g.all_pqc_required_reachable);
    }

    #[test]
    fn report_is_deterministic() {
        assert_eq!(serde_json::to_string(&check()).unwrap(), serde_json::to_string(&check()).unwrap());
    }
}
