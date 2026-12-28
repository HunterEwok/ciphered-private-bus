<!-- SPDX-License-Identifier: MPL-2.0 -->
# Models of the bus

| Directory | Model | Tool | Check | Status |
|---|---|---|---|---|
| [`bus/`](bus/README.md) | The bus: group states, the host and suspensions, epochs, the owner key updates the host keeps, group closure, sessions, the boot count a device keeps, the sequence numbers of packets, transfers, the receiver's thresholds, and an adversary that owns the network and may compromise any device. Proved for any size. | mypyvy with Z3 and with CVC4, each by itself | `sh check_bus.sh` | checked |
| [`keys/`](keys/README.md) | The keys and messages of the bus: what proves the origin of every message, and bootstrapping of a new device by a bootstrapping code. | Tamarin | `sh check_keys.sh` | checked |
| [`bus-ivy/`](bus-ivy/README.md) | A second, independent model of the rules of the bus, written from the specification. Proved for any size. | Ivy with Z3 | `python3 check_bus_ivy.py`, `python3 bus_ivy_controls.py` and `python3 bus_ivy_reachability.py` | checked |
| [`keys-proverif/`](keys-proverif/README.md) | A second, independent model of the keys and messages of the bus, written from the specification: origin, permission and secrecy of session announcements, pipes and packets, what the group owner and the host sign, evidence of a copied device key, and bootstrapping with a bootstrapping code, a short one included. Proved for any size. | ProVerif | `bash check_keys_proverif.sh` | checked |

The bus model takes the origin of messages as assumptions on the environment; the keys model
proves them as lemmas. The model in Ivy takes the origin of messages as assumptions too. Each
check of these four models prints one `PASS` or `FAIL` line per check and ends with `ALL PASS`.

## The goals and the properties

[`goals-trace.toml`](goals-trace.toml) ties every sentence of the goals
([`../docs/spec/goals.md`](../docs/spec/goals.md)) to the properties of the two models that bear on
it: proven by the properties named, wider in a model as its note says, met outside the models where
its note says, a definition with nothing to prove, or open. Every property of the models is named
by at least one sentence, save the inductive invariants of the bus model and the helper lemmas of the
keys model, which only its proof needs; the comment above every other lemma of the keys model quotes
its sentence. A sentence that says that a device or the group owner does something also names, in
`runs`, a run of a model in which it does it: a run the keys prover builds or a satisfiable trace of
the bus model. `python3 .github/scripts/check_goals_trace.py` checks the table in both directions,
and a sentence that changes leaves its row stale and fails the check. That a property says what
its sentence says is a judgment the check cannot make. 0 of the 225 sentences of the goals are
open; the check prints them on every run.

## Names in the models

The texts of the models use the terms of the specification, and so do the names of the lemmas and of
the variants of `keys.spthy`. The other names inside `bus.pyv` and `keys.spthy`, and the comments in
those two files, keep shorter or older words, so that the proved files stay as they were checked:

The recovery key is named `next_owner_key` in the code of the models of the keys.

| Term | `bus.pyv` | `keys.spthy` |
|---|---|---|
| group state certificate | `cstate` (sort), `l`, `the_l`, `has_l`, `take_cstate`; "certified group state" in comments | `cstate`, `CStateSigned`, `CStateTaken`; "certified group state" in comments |
| certificate packet | `state_packet`, `hstate_packet`, `acc_state`, `host_send_state`; "state packet" in comments | `SendStatePacket`, `ReceiveStatePacket`, `StatePacketSent`, `StatePacketTaken`; "state packet" in comments |
| key revocation | `l_copied`; a device held back by it is `marked`, `no_packet_to_or_from_a_device_with_a_revoked_key` | the same term |

## Tools, methods and references

### Programs

| Program | Institutions of the authors, year of the paper | Version | What it does here |
|---|---|---|---|
| Z3 [6] | Microsoft Research, 2008 | 5.5.0 | The solver mypyvy starts: answers every obligation of the proof; a run and a variant are asked of it as well. |
| CVC4 [10] | New York University and University of Iowa, 2011 | 1.8 | A second solver, asked every obligation of the proof and every question about a run or a variant once more. mypyvy starts it with finite model finding [11]; a question it does not answer so is also put to it with enumerative instantiation [18]. |
| Tamarin prover [1] | ETH Zurich and IMDEA Software Institute, 2013 | 1.12.0 | Reads `keys.spthy` and proves or refutes each lemma. |
| Maude [5] | Universidad Complutense de Madrid, Universidad de Malaga, SRI International and University of Illinois at Urbana-Champaign, 2007 | 3.5.1 | Started by Tamarin itself for unification of terms modulo the equations of the model. |
| ProVerif [17] | INRIA Paris, 2016 | 2.05 | Reads each part of `keys-proverif/` and answers each query for any number of sessions, with an attack trace where a query is false. |
| Ivy [8] | Tel Aviv University, Microsoft Research and University of California at Berkeley, 2016 | 1.8.26 | Reads `bus-ivy/bus.ivy`, writes the proof obligations and gives them to Z3, which it brings with it in version 5.5.0. |
| mypyvy [7] | University of Washington, Tel Aviv University and VMware Research, 2024 | commit cd80557 | Reads `bus.pyv`, writes the proof obligations and the queries for runs, and gives them to a solver. |

### Methods

The bus model:

- **Safety by an inductive invariant in first-order logic.** The properties, together with
  auxiliary facts, hold in the initial state and are preserved by every step, so they hold in every
  reachable state, for any number of devices, sessions and transfers. This is the method of Ivy [8];
  mypyvy [7] writes one obligation for every step and every fact, and a solver shows that its
  negation has no model.
- **Bounded model checking** [9]. A run given as a sequence of steps is unrolled from the initial
  state and the solver builds it or shows it impossible. It is used for the situations that must be
  reachable, for those that must not, and for the runs that break a property after a removal.
- **Mutation analysis** [12]. Every condition and every memory change of every step of the bus is
  removed in turn (steps of the adversary, ghost cells and the network are not varied); the proof
  must fail, or the removal must be one of the listed harmless ones.
- **A second solver.** The obligations of the proof are also given to CVC4, a solver written
  independently of Z3, and every question about a run or a variant of the model is answered by each
  of the two by itself.
- **Premises chosen by counterexamples** [19]. A solver wanders the longer, the more premises a
  question has that say nothing about it. Whether a step keeps a property is therefore asked first
  with that property alone as a premise; where the solver finds a state from which the step loses
  it, facts that are false in that state are added and the question is put again. Only the changes
  of the step that the property reads are given. What is left out can only make a proof fail, never
  succeed.
- **Restarts and a portfolio of solvers.** The time a solver takes on one question has a heavy tail
  [14]: under one random seed it answers in a second, under another it gives no answer in minutes. A
  question is therefore put again with a new seed and a longer limit, the remedy shown for
  randomized algorithms of this kind in [13]. Whether a step keeps a property is asked for a second at
  first, and after every four attempts without an answer for more than half as long again. For a run
  the limits are twenty seconds for two pairs of seeds, then two minutes for the same pairs, then four
  minutes for a new seed and twice the time for each new seed after it. Neither row is taken from the
  sequence of [13], because some questions are answered surely but slowly, and many short tries would
  only cut them off. A question about a run, or about a variant of the model, is put to Z3 and to CVC4
  beside it, at once for a run that is looked for and otherwise if Z3 has not answered in twenty
  seconds, and the first answer gives a first result, a portfolio of two solvers [15]; the other solver
  is then asked the same question from nothing, by several differing attempts at once where one gives no
  answer. A run that was found it looks for in a world of the size it was found in. Without CVC4 it is put to Z3 alone. The proof of the model itself is not shared so: each
  solver proves every obligation.

The keys model:

- **Symbolic model with a network adversary** [3]. Messages are terms; the adversary reads, drops
  and builds messages and computes with what it knows; cryptography is ideal.
- **Constraint solving over multiset rewriting**, the method of Tamarin [2], [1]. A lemma is proved
  for any number of devices and sessions; a lemma that fails comes with a run of the model.
- **Correspondence between events.** A lemma on the origin of a message says that an event of the
  receiver is preceded by the matching event of the sender, in the sense of the specifications
  ordered in [4].
- **Variants with one defect each**, in the manner of mutation analysis [12]: each must falsify the
  lemma named for it.
- **Longest check first.** The checks are separate runs of the prover, a fixed number at a time.
  Given the output of an earlier run, they are started from the longest to the shortest, the rule
  of [16] for jobs on identical machines: no long check is then left to end alone after the others.
  In [16] the times are known; here they are those of the earlier run, and a check with no time
  there is started first. The order changes no answer.

### References

1. S. Meier, B. Schmidt, C. Cremers, D. Basin. The TAMARIN Prover for the Symbolic Analysis of
   Security Protocols. Computer Aided Verification (CAV 2013), LNCS 8044, pp. 696-701.
   doi:10.1007/978-3-642-39799-8_48
2. B. Schmidt, S. Meier, C. Cremers, D. Basin. Automated Analysis of Diffie-Hellman Protocols and
   Advanced Security Properties. 2012 IEEE 25th Computer Security Foundations Symposium, pp. 78-94.
   doi:10.1109/CSF.2012.25
3. D. Dolev, A. Yao. On the security of public key protocols. IEEE Transactions on Information
   Theory 29(2), pp. 198-208, 1983. doi:10.1109/TIT.1983.1056650
4. G. Lowe. A hierarchy of authentication specifications. Proceedings 10th Computer Security
   Foundations Workshop, 1997, pp. 31-43. doi:10.1109/CSFW.1997.596782
5. M. Clavel, F. Duran, S. Eker, P. Lincoln, N. Marti-Oliet, J. Meseguer, C. Talcott. All About
   Maude - A High-Performance Logical Framework. Lecture Notes in Computer Science, Springer, 2007.
   doi:10.1007/978-3-540-71999-1
6. L. de Moura, N. Bjorner. Z3: An Efficient SMT Solver. Tools and Algorithms for the Construction
   and Analysis of Systems (TACAS 2008), LNCS 4963, pp. 337-340. doi:10.1007/978-3-540-78800-3_24
7. J. R. Wilcox, Y. M. Y. Feldman, O. Padon, S. Shoham. mypyvy: A Research Platform for
   Verification of Transition Systems in First-Order Logic. Computer Aided Verification (CAV 2024),
   Lecture Notes in Computer Science, pp. 71-85. doi:10.1007/978-3-031-65630-9_4
8. O. Padon, K. L. McMillan, A. Panda, M. Sagiv, S. Shoham. Ivy: safety verification by
   interactive generalization. Proceedings of the 37th ACM SIGPLAN Conference on Programming
   Language Design and Implementation (PLDI 2016), pp. 614-630. doi:10.1145/2908080.2908118
9. A. Biere, A. Cimatti, E. Clarke, Y. Zhu. Symbolic Model Checking without BDDs. Tools and
   Algorithms for the Construction and Analysis of Systems (TACAS 1999), Lecture Notes in Computer
   Science, pp. 193-207. doi:10.1007/3-540-49059-0_14
10. C. Barrett, C. L. Conway, M. Deters, L. Hadarean, D. Jovanovic, T. King, A. Reynolds,
    C. Tinelli. CVC4. Computer Aided Verification (CAV 2011), LNCS 6806, pp. 171-177.
    doi:10.1007/978-3-642-22110-1_14
11. A. Reynolds, C. Tinelli, A. Goel, S. Krstic. Finite Model Finding in SMT. Computer Aided
    Verification (CAV 2013), LNCS 8044, pp. 640-655. doi:10.1007/978-3-642-39799-8_42
12. R. A. DeMillo, R. J. Lipton, F. G. Sayward. Hints on Test Data Selection: Help for the
    Practicing Programmer. Computer 11(4), pp. 34-41, 1978. doi:10.1109/C-M.1978.218136
13. M. Luby, A. Sinclair, D. Zuckerman. Optimal speedup of Las Vegas algorithms. Information
    Processing Letters 47(4), pp. 173-180, 1993. doi:10.1016/0020-0190(93)90029-9
14. C. P. Gomes, B. Selman, N. Crato, H. Kautz. Heavy-Tailed Phenomena in Satisfiability and
    Constraint Satisfaction Problems. Journal of Automated Reasoning 24(1-2), pp. 67-100, 2000.
    doi:10.1023/A:1006314320276
15. C. P. Gomes, B. Selman. Algorithm portfolios. Artificial Intelligence 126(1-2), pp. 43-62,
    2001. doi:10.1016/S0004-3702(00)00081-3
16. R. L. Graham. Bounds on Multiprocessing Timing Anomalies. SIAM Journal on Applied Mathematics
    17(2), pp. 416-429, 1969. doi:10.1137/0117039
17. B. Blanchet. Modeling and Verifying Security Protocols with the Applied Pi Calculus and
    ProVerif. Foundations and Trends in Privacy and Security 1(1-2), pp. 1-135, 2016.
    doi:10.1561/3300000004
18. A. Reynolds, H. Barbosa, P. Fontaine. Revisiting Enumerative Instantiation. Tools and Algorithms
    for the Construction and Analysis of Systems (TACAS 2018), Lecture Notes in Computer Science,
    pp. 112-131. doi:10.1007/978-3-319-89963-3_7
19. G. Sutcliffe, Y. Puzis. SRASS - A Semantic Relevance Axiom Selection System. Automated Deduction
    (CADE-21, 2007), Lecture Notes in Computer Science 4603, pp. 295-310.
    doi:10.1007/978-3-540-73595-3_20
