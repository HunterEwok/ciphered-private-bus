# The Axioms as a Model

`axioms.als` states the axioms of the requirements specification (Section 1.4) as predicates over one
world of the bus and asks an Alloy solver four questions. It is the machine check that gate G0
requires (Section 14.3).

## What the Model Answers

1. **Consistency.** There is a world in which all the modelled axioms hold and the bus does what it
   exists for: the Root was changed, a publication was read by a reader the source named, a relay
   stores a publication it cannot read, a call was executed, a revoked device publishes in vain, two
   honest nodes have met, a device was stopped by a contradiction, and an adversary acts
   (`Witness`).
2. **Independence.** For every modelled axiom there is a world in which that axiom fails and all the
   others hold (`Without_A5` to `Without_A18`). No modelled axiom follows from the rest.
3. **Consequences.** Statements that are not axioms follow from the axioms: one membership between
   nodes that have met, one content of a publication for its readers, only the source lets read,
   only the Root changes membership, nothing unsigned is trusted, a revoked device publishes in
   vain, and a call is executed at most once by a target that permits its commander.
4. **Probes.** A check that passes proves nothing if its premise can never hold. Each probe is a
   world in which a consequence fails once the axiom it rests on is taken away. Every probe finds a
   world.

## Which Axioms the Model Expresses

| Axiom | In the model | Why |
| --- | --- | --- |
| A5 Authority | yes | |
| A6 Generation | yes | |
| A7 Direction of dependencies | yes | |
| A8 Intermediary | yes | |
| A10 Confidentiality | yes | Knowledge of content; the strength of the algorithms is the subject of the cryptographic models |
| A11 Authenticity | yes | |
| A12 Convergence | yes | |
| A13 Contradiction | yes | |
| A14 Damage limit | yes | Rights; quotas are numbers and are not modelled |
| A18 No dead ends | yes | As "what passes every check is accepted"; orders of arrival are the subject of the state machine model |
| A1 Determinism | no | A statement about the reaction table; `tools/spec/check_spec.py` checks that Table 12.3 has one reaction in every cell |
| A2 Safety by construction | no | A statement about all the others: it is what the consequences of this model and the models of gate G1 show |
| A3 Boundary | no | A criterion for what belongs to the bus, applied to the text |
| A4 Once | no | A criterion for the text: one mechanism per job |
| A9 Boundedness | no | Sizes and one byte representation; the schema and `tools/cddl` check them |
| A15 Host assumptions | no | The premises of the model: its frame takes them as given |
| A16 Upgradability | no | A property of the format |
| A17 Compatibility | no | A property of the format |

A world has no time: `held` is what a node has accepted and still has in force, `received` is
everything that reached it, and `met` says which nodes have had a link to each other.

## How to Run

Alloy 6.2.0 (`org.alloytools.alloy.dist-6.2.0.jar` from Maven Central) and Java 17 or later:

```
java -jar org.alloytools.alloy.dist-6.2.0.jar exec -f -o out models/axioms/axioms.als
```

The whole file runs in under a minute on one core.

## Expected Result

Every `run` finds a world (SAT) and every `check` finds no counterexample (UNSAT):

| Commands | Result |
| --- | --- |
| `Witness` | SAT |
| `Without_A5`, `Without_A6`, `Without_A7`, `Without_A8`, `Without_A10`, `Without_A11`, `Without_A12`, `Without_A13`, `Without_A14`, `Without_A18` | SAT |
| `OneMembership`, `OneContent`, `OnlyTheSourceLetsRead`, `OnlyTheRootChangesMembership`, `NothingUnsignedIsTrusted`, `RevokedPublishesInVain`, `ExecutedOnceAndPermitted` | UNSAT |
| `Probe_TwoMemberships`, `Probe_TwoContents`, `Probe_ReadWithoutGrant`, `Probe_ExecutedTwice` | SAT |

Scopes: the witness runs with 5 atoms of every kind, 15 objects, 2 generations, 3 numbers; the
independence runs with 4 atoms and 8 objects; the checks and probes with 5 atoms and 10 objects.
The scopes are large enough for two honest devices, a compromised one, a root change, and two
conflicting objects at once, which is every role the axioms name.
